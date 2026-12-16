#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 OpenELS Contributors
#
# Drop-in compatible container entrypoint for OpenELS Redis 7.0 Compat.
# Implements official container argument conventions, resolves the real Redis
# data directory (--dir / redis.conf dir / physical cwd), enforces fail-closed
# foreign-volume protection via openels-guard.sh, and drops to UID/GID 999:999 via setpriv.

set -e

# shellcheck source=/dev/null
. /usr/local/lib/openels/openels-guard.sh

# Prepend redis-server if first argument is an option flag or a .conf file
if [ "${1#-}" != "$1" ] || [ "${1%.conf}" != "$1" ]; then
  set -- redis-server "$@"
fi

# Set a restrictive umask matching official Redis container behavior if default 0022 is active
um="$(umask)"
if [ "$um" = "0022" ]; then
  umask 0077
fi

# Resolve effective Redis data directory (CLI --dir overrides redis.conf dir, which overrides physical cwd)
resolve_redis_data_dir() {
  _r_cwd="$(pwd -P)"
  _r_dir=""
  _r_conf=""
  shift # drop "redis-server"
  if [ "$#" -gt 0 ] && [ "${1#-}" = "$1" ] && [ "$1" != "-" ]; then
    _r_conf="$1"
    shift
  fi
  if [ -n "$_r_conf" ] && [ -f "$_r_conf" ] && [ -r "$_r_conf" ]; then
    _r_conf_dir="$(awk '
      /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
      tolower($1) == "dir" && NF >= 2 {
        val = $2
        gsub(/^["'\'']|["'\'']$/, "", val)
        last = val
      }
      END { print last }
    ' "$_r_conf")"
    if [ -n "$_r_conf_dir" ]; then
      _r_dir="$_r_conf_dir"
    fi
  fi
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dir)
        if [ "$#" -ge 2 ]; then
          _r_dir="$2"
          shift 2
          continue
        fi
        ;;
      --dir=*)
        _r_dir="${1#--dir=}"
        ;;
    esac
    shift
  done
  if [ -z "$_r_dir" ]; then
    printf '%s\n' "$_r_cwd"
  elif [ "${_r_dir#/}" != "$_r_dir" ]; then
    printf '%s\n' "$_r_dir"
  else
    printf '%s/%s\n' "$_r_cwd" "$_r_dir"
  fi
}

# When running as root and launching redis-server, validate effective data dir ownership and drop privileges
if [ "$1" = "redis-server" ] && [ "$(id -u)" = "0" ]; then
  data_dir="$(resolve_redis_data_dir "$@")"
  openels_log_info "Validating Redis data directory ownership: $data_dir"
  openels_check_dir_ownership "$data_dir" 999 999 OPENELS_CHOWN_EXISTING_DATADIR
  openels_exec_as_user 999 999 "$@"
fi

exec "$@"
