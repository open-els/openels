#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 OpenELS Contributors
#
# OpenELS Shared Container Guard Library
# Minimum runtime baseline: POSIX sh + GNU coreutils (stat, chown --no-dereference, mktemp)
# + GNU findutils (find -P -mindepth/-maxdepth/-print -quit) + util-linux (setpriv).
#
# Provides reusable, fail-closed container primitives across all OpenELS stacks:
#   - Structured stderr logging (openels_log_info / openels_log_warn / openels_log_err)
#   - Safe VAR / VAR_FILE secret loading (openels_file_env)
#   - Fail-closed foreign-owned data-directory protection without symlink dereference
#   - Minimal-surface privilege drop via util-linux setpriv (zero gosu/Go binary deps)
#   - Atomic JSON metadata stamp helper (used for cross-version / glibc collation guards)

openels_log_info() {
  printf '%s [OpenELS] [INFO] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

openels_log_warn() {
  printf '%s [OpenELS] [WARN] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

openels_log_err() {
  printf '%s [OpenELS] [ERROR] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

# Internal helper: escape backslashes/quotes and strip CR/LF for safe JSON string literals.
_oels_json_escape() {
  printf '%s' "$1" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# Internal helper: strip trailing slashes (preserving bare '/') and reject empty or leading-dash paths
# so `[ -L "$path" ]` cannot be bypassed by trailing slashes and tools never parse paths as options.
openels_normalize_path() {
  _oels_raw="$1"
  if [ -z "$_oels_raw" ]; then
    openels_log_err "Refusing empty managed directory path."
    exit 1
  fi
  case "$_oels_raw" in
    -*)
      openels_log_err "Refusing managed directory path starting with '-': $_oels_raw"
      exit 1
      ;;
  esac
  while [ "$_oels_raw" != "/" ] && [ "${_oels_raw%/}" != "$_oels_raw" ]; do
    _oels_raw="${_oels_raw%/}"
  done
  printf '%s' "$_oels_raw"
}

# Usage: openels_file_env VAR [DEFAULT]
# Supports official Docker *_FILE secret conventions with strict mutual exclusion.
openels_file_env() {
  _oels_var="$1"
  _oels_file_var="${_oels_var}_FILE"
  _oels_def="${2:-}"

  case "$_oels_var" in
    ''|*[!A-Za-z0-9_]*|[0-9]*)
      openels_log_err "Invalid environment variable name: $_oels_var"
      exit 1
      ;;
  esac

  _oels_var_val=""
  _oels_file_val=""
  eval "_oels_var_val=\${$_oels_var:-}"
  eval "_oels_file_val=\${$_oels_file_var:-}"

  if [ -n "$_oels_var_val" ] && [ -n "$_oels_file_val" ]; then
    openels_log_err "Both $_oels_var and $_oels_file_var are set, but they are mutually exclusive."
    exit 1
  fi

  _oels_val="$_oels_def"
  if [ -n "$_oels_var_val" ]; then
    _oels_val="$_oels_var_val"
  elif [ -n "$_oels_file_val" ]; then
    if [ ! -f "$_oels_file_val" ] || [ ! -r "$_oels_file_val" ]; then
      openels_log_err "Secret file referenced by $_oels_file_var must be a readable regular file: $_oels_file_val"
      exit 1
    fi
    if ! _oels_val="$(cat "$_oels_file_val")"; then
      openels_log_err "Failed to read secret file referenced by $_oels_file_var: $_oels_file_val"
      exit 1
    fi
  fi

  # shellcheck disable=SC2034
  export "$_oels_var=$_oels_val"
  unset "$_oels_file_var" _oels_var_val _oels_file_val _oels_val _oels_def _oels_var _oels_file_var
}

# Usage: openels_check_dir_ownership DIR TARGET_UID TARGET_GID [OVERRIDE_VAR]
# Fail-closed guard against blind recursive chown and symlink dereference on mounted volumes.
openels_check_dir_ownership() {
  _oels_dir="$(openels_normalize_path "$1")"
  _oels_target_uid="$2"
  _oels_target_gid="$3"
  _oels_override_var="${4:-OPENELS_CHOWN_EXISTING_DATADIR}"

  case "$_oels_override_var" in
    ''|*[!A-Za-z0-9_]*|[0-9]*)
      openels_log_err "Invalid override environment variable name: $_oels_override_var"
      exit 1
      ;;
  esac

  _oels_allow_chown="0"
  eval "_oels_allow_chown=\${$_oels_override_var:-0}"

  # Fail-closed: never accept a symlink as a managed data directory (prevents chown dereference)
  if [ -L "$_oels_dir" ]; then
    openels_log_err "Refusing symbolic link as managed data directory: $_oels_dir"
    exit 1
  fi

  if [ "$(id -u)" != "0" ]; then
    if [ ! -d "$_oels_dir" ] || [ ! -w "$_oels_dir" ]; then
      openels_log_err "Running as non-root ($(id -u):$(id -g)) and directory is not writable: $_oels_dir"
      exit 1
    fi
    return 0
  fi

  if [ ! -d "$_oels_dir" ]; then
    if [ -e "$_oels_dir" ]; then
      openels_log_err "Expected data directory path is not a directory: $_oels_dir"
      exit 1
    fi
    mkdir -p -- "$_oels_dir"
    chown --no-dereference -- "$_oels_target_uid:$_oels_target_gid" "$_oels_dir"
    return 0
  fi

  if ! _oels_dir_uid="$(stat -c '%u' -- "$_oels_dir")" || ! _oels_dir_gid="$(stat -c '%g' -- "$_oels_dir")"; then
    openels_log_err "Failed to stat data directory ownership: $_oels_dir"
    exit 1
  fi

  # Check whether directory has any existing entries (excluding lost+found); fail closed on find error
  if ! _oels_has_entries="$(find -P "$_oels_dir" -mindepth 1 -maxdepth 1 ! -name 'lost+found' -print -quit)"; then
    openels_log_err "Failed to inspect data directory entries: $_oels_dir"
    exit 1
  fi

  if [ -z "$_oels_has_entries" ]; then
    if [ "$_oels_dir_uid" != "$_oels_target_uid" ] || [ "$_oels_dir_gid" != "$_oels_target_gid" ]; then
      chown --no-dereference -- "$_oels_target_uid:$_oels_target_gid" "$_oels_dir"
    fi
    return 0
  fi

  if ! _oels_foreign_entry="$(find -P "$_oels_dir" -mindepth 1 -maxdepth 1 ! -name 'lost+found' \( ! -uid "$_oels_target_uid" -o ! -gid "$_oels_target_gid" \) -print -quit)"; then
    openels_log_err "Failed to inspect data directory ownership under: $_oels_dir"
    exit 1
  fi

  if [ "$_oels_dir_uid" = "$_oels_target_uid" ] && [ "$_oels_dir_gid" = "$_oels_target_gid" ] && [ -z "$_oels_foreign_entry" ]; then
    return 0
  fi

  if [ "$_oels_allow_chown" = "1" ]; then
    if ! _oels_symlink_entry="$(find -P "$_oels_dir" -type l -print -quit)"; then
      openels_log_err "Failed to scan data directory for symbolic links: $_oels_dir"
      exit 1
    fi
    if [ -n "$_oels_symlink_entry" ]; then
      openels_log_err "Refusing recursive chown on '$_oels_dir' because it contains a symbolic link: $_oels_symlink_entry"
      exit 1
    fi
    openels_log_warn "$_oels_override_var=1 explicitly set; recursively updating ownership of $_oels_dir to ${_oels_target_uid}:${_oels_target_gid}."
    chown -R --no-dereference -- "$_oels_target_uid:$_oels_target_gid" "$_oels_dir"
    return 0
  fi

  openels_log_err "Refusing blind recursive chown on non-empty directory '$_oels_dir' (dir owner=${_oels_dir_uid}:${_oels_dir_gid}, expected=${_oels_target_uid}:${_oels_target_gid})."
  if [ -n "$_oels_foreign_entry" ]; then
    openels_log_err "Detected foreign-owned entry: $_oels_foreign_entry"
  fi
  openels_log_err "Remediation: back up '$_oels_dir' first, then either fix host ownership (chown -R ${_oels_target_uid}:${_oels_target_gid}), run with --user ${_oels_dir_uid}:${_oels_dir_gid}, or re-run with -e ${_oels_override_var}=1."
  exit 1
}

# Usage: openels_exec_as_user TARGET_UID TARGET_GID CMD [ARGS...]
# Drops root privileges cleanly using util-linux setpriv (no Go/gosu dependency).
openels_exec_as_user() {
  _oels_uid="$1"
  _oels_gid="$2"
  shift 2

  if [ "$(id -u)" = "0" ]; then
    exec setpriv --reuid="$_oels_uid" --regid="$_oels_gid" --init-groups -- "$@"
  fi
  if [ "$(id -u)" != "$_oels_uid" ] || [ "$(id -g)" != "$_oels_gid" ]; then
    openels_log_info "Running as caller-specified non-root UID=$(id -u) GID=$(id -g) (image default ${_oels_uid}:${_oels_gid}); skipping privilege drop."
  fi
  exec "$@"
}

# Usage: openels_detect_os_family
# Prints stable OS major family (e.g. almalinux-9, debian-12, ubuntu-24) for collation guards.
openels_detect_os_family() {
  _oels_id="unknown"
  _oels_ver=""
  if [ -r /etc/os-release ]; then
    _oels_id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
    _oels_ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
  fi
  _oels_major="${_oels_ver%%.*}"
  if [ -n "$_oels_id" ] && [ -n "$_oels_major" ]; then
    printf '%s-%s' "$_oels_id" "$_oels_major"
  elif [ -n "$_oels_id" ]; then
    printf '%s' "$_oels_id"
  else
    printf 'unknown'
  fi
}

# Usage: openels_detect_icu_version
# Prints installed libicu upstream version (e.g. '67.1') or 'none' when libicu is absent.
openels_detect_icu_version() {
  _oels_icu=""
  if command -v rpm >/dev/null 2>&1; then
    if rpm -q --quiet libicu >/dev/null 2>&1; then
      _oels_icu="$(rpm -q --qf '%{VERSION}\n' libicu 2>/dev/null | head -n 1 || true)"
    fi
  elif command -v dpkg-query >/dev/null 2>&1; then
    _oels_icu="$(dpkg-query -W -f='${Package}\t${Version}\n' 'libicu[0-9]*' 2>/dev/null | sort | head -n 1 | awk -F'\t' '{print $2}' | sed 's/-[^-]*$//' || true)"
  fi
  if ! printf '%s' "$_oels_icu" | grep -Eq '^[0-9]+(\.[0-9]+)*$'; then
    _oels_icu="none"
  fi
  printf '%s' "$_oels_icu"
}

# Usage: openels_write_meta_stamp FILE PRODUCT SERIES
# Records OS distro, os_family, glibc version, and ICU version atomically inside a data directory.
openels_write_meta_stamp() {
  _oels_stamp_file="$(openels_normalize_path "$1")"
  _oels_product="$2"
  _oels_series="$3"

  if [ -L "$_oels_stamp_file" ]; then
    openels_log_err "Refusing to write metadata stamp through symbolic link: $_oels_stamp_file"
    exit 1
  fi

  _oels_distro_id="unknown"
  if [ -r /etc/os-release ]; then
    _oels_distro_id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
    _oels_distro_ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
    if [ -n "$_oels_distro_ver" ]; then
      _oels_distro_id="${_oels_distro_id}-${_oels_distro_ver}"
    fi
  fi
  [ -n "$_oels_distro_id" ] || _oels_distro_id="unknown"
  _oels_os_family="$(openels_detect_os_family)"
  _oels_icu_ver="$(openels_detect_icu_version)"

  _oels_glibc_ver=""
  if _oels_glibc_raw="$(getconf GNU_LIBC_VERSION 2>/dev/null)"; then
    _oels_glibc_ver="$(printf '%s\n' "$_oels_glibc_raw" | awk '{print $2}')"
  fi
  [ -n "$_oels_glibc_ver" ] || _oels_glibc_ver="unknown"

  _oels_created_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  _oels_tmp_stamp="$(mktemp "$(dirname -- "$_oels_stamp_file")/.openels-meta.XXXXXX")"
  if ! printf '{"schema_version":2,"product":"%s","series":"%s","distro_id":"%s","os_family":"%s","glibc_version":"%s","icu_version":"%s","created_at":"%s"}\n' \
    "$(_oels_json_escape "$_oels_product")" \
    "$(_oels_json_escape "$_oels_series")" \
    "$(_oels_json_escape "$_oels_distro_id")" \
    "$(_oels_json_escape "$_oels_os_family")" \
    "$(_oels_json_escape "$_oels_glibc_ver")" \
    "$(_oels_json_escape "$_oels_icu_ver")" \
    "$(_oels_json_escape "$_oels_created_at")" > "$_oels_tmp_stamp" \
    || ! chmod 0644 -- "$_oels_tmp_stamp" \
    || ! mv -f -- "$_oels_tmp_stamp" "$_oels_stamp_file"; then
    rm -f -- "$_oels_tmp_stamp"
    openels_log_err "Failed to write metadata stamp atomically: $_oels_stamp_file"
    exit 1
  fi
}
