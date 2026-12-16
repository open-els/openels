#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 OpenELS Contributors
#
# OpenELS Shared Container Guard Library
# Provides reusable, fail-closed container primitives across all OpenELS stacks:
#   - Structured stderr logging (openels_log_info / openels_log_warn / openels_log_err)
#   - Safe VAR / VAR_FILE secret loading (openels_file_env)
#   - Foreign-owned data-directory protection without blind recursive chown
#   - Minimal-surface privilege drop via util-linux setpriv (zero gosu/Go binary deps)
#   - Data-directory metadata stamp helpers (used for cross-version / glibc collation guards)

openels_log_info() {
  printf '%s [OpenELS] [INFO] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

openels_log_warn() {
  printf '%s [OpenELS] [WARN] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

openels_log_err() {
  printf '%s [OpenELS] [ERROR] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

# Usage: openels_file_env VAR [DEFAULT]
# Supports official Docker *_FILE secret conventions with strict mutual exclusion.
openels_file_env() {
  var="$1"
  file_var="${var}_FILE"
  def="${2:-}"

  case "$var" in
    ''|*[!A-Za-z0-9_]*|[0-9]*)
      openels_log_err "Invalid environment variable name: $var"
      exit 1
      ;;
  esac

  var_val=""
  file_val=""
  eval "var_val=\${$var:-}"
  eval "file_val=\${$file_var:-}"

  if [ -n "$var_val" ] && [ -n "$file_val" ]; then
    openels_log_err "Both $var and $file_var are set, but they are mutually exclusive."
    exit 1
  fi

  val="$def"
  if [ -n "$var_val" ]; then
    val="$var_val"
  elif [ -n "$file_val" ]; then
    if [ ! -r "$file_val" ]; then
      openels_log_err "Secret file referenced by $file_var is not readable: $file_val"
      exit 1
    fi
    val="$(cat "$file_val")"
  fi

  # shellcheck disable=SC2034
  export "$var=$val"
  unset "$file_var"
}

# Usage: openels_check_dir_ownership DIR TARGET_UID TARGET_GID [OVERRIDE_VAR]
# Fail-closed guard against blind recursive chown on foreign-owned mounted volumes.
openels_check_dir_ownership() {
  dir="$1"
  target_uid="$2"
  target_gid="$3"
  override_var="${4:-OPENELS_CHOWN_EXISTING_DATADIR}"

  case "$override_var" in
    ''|*[!A-Za-z0-9_]*|[0-9]*)
      openels_log_err "Invalid override environment variable name: $override_var"
      exit 1
      ;;
  esac

  allow_chown="0"
  eval "allow_chown=\${$override_var:-0}"

  if [ "$(id -u)" != "0" ]; then
    if [ ! -d "$dir" ] || [ ! -w "$dir" ]; then
      openels_log_err "Running as non-root ($(id -u):$(id -g)) and directory is not writable: $dir"
      exit 1
    fi
    return 0
  fi

  if [ ! -d "$dir" ]; then
    mkdir -p "$dir"
    chown "$target_uid:$target_gid" "$dir"
    return 0
  fi

  dir_uid="$(stat -c '%u' "$dir")"
  dir_gid="$(stat -c '%g' "$dir")"

  # Check whether directory has any existing entries (excluding lost+found)
  has_entries="$(find "$dir" -mindepth 1 -maxdepth 1 ! -name 'lost+found' -print -quit 2>/dev/null || true)"

  if [ -z "$has_entries" ]; then
    if [ "$dir_uid" != "$target_uid" ] || [ "$dir_gid" != "$target_gid" ]; then
      chown "$target_uid:$target_gid" "$dir"
    fi
    return 0
  fi

  foreign_entry="$(find "$dir" -mindepth 1 -maxdepth 1 ! -name 'lost+found' \( ! -uid "$target_uid" -o ! -gid "$target_gid" \) -print -quit 2>/dev/null || true)"

  if [ "$dir_uid" = "$target_uid" ] && [ "$dir_gid" = "$target_gid" ] && [ -z "$foreign_entry" ]; then
    return 0
  fi

  if [ "$allow_chown" = "1" ]; then
    openels_log_warn "$override_var=1 explicitly set; recursively updating ownership of $dir to ${target_uid}:${target_gid}."
    chown -R "$target_uid:$target_gid" "$dir"
    return 0
  fi

  openels_log_err "Refusing blind recursive chown on non-empty directory '$dir' (dir owner=${dir_uid}:${dir_gid}, expected=${target_uid}:${target_gid})."
  if [ -n "$foreign_entry" ]; then
    openels_log_err "Detected foreign-owned entry: $foreign_entry"
  fi
  openels_log_err "Remediation: back up '$dir' first, then either fix host ownership (chown -R ${target_uid}:${target_gid}), run with --user ${dir_uid}:${dir_gid}, or re-run with -e ${override_var}=1."
  exit 1
}

# Usage: openels_exec_as_user TARGET_UID TARGET_GID CMD [ARGS...]
# Drops root privileges cleanly using util-linux setpriv (no Go/gosu dependency).
openels_exec_as_user() {
  target_uid="$1"
  target_gid="$2"
  shift 2

  if [ "$(id -u)" = "0" ]; then
    exec setpriv --reuid="$target_uid" --regid="$target_gid" --init-groups -- "$@"
  fi
  exec "$@"
}

# Usage: openels_write_meta_stamp FILE PRODUCT SERIES
# Records OS distro and glibc version metadata inside an initialized data directory.
openels_write_meta_stamp() {
  stamp_file="$1"
  product="$2"
  series="$3"

  distro_id="unknown"
  if [ -r /etc/os-release ]; then
    distro_id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
    distro_ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
    if [ -n "$distro_ver" ]; then
      distro_id="${distro_id}-${distro_ver}"
    fi
  fi
  glibc_ver="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || echo unknown)"
  created_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  printf '{"schema_version":1,"product":"%s","series":"%s","distro_id":"%s","glibc_version":"%s","created_at":"%s"}\n' \
    "$product" "$series" "$distro_id" "$glibc_ver" "$created_at" > "$stamp_file"
}
