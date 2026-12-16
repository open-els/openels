#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 OpenELS Contributors
#
# Drop-in compatible container entrypoint for OpenELS Redis 7.0 Compat.
# Implements official container argument conventions, fail-closed foreign-volume
# ownership protection via openels-guard.sh, and setpriv UID/GID 999:999 drop.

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

# When running as root and launching redis-server, validate /data ownership and drop privileges
if [ "$1" = "redis-server" ] && [ "$(id -u)" = "0" ]; then
  work_dir="$(pwd)"
  openels_check_dir_ownership "$work_dir" 999 999 OPENELS_CHOWN_EXISTING_DATADIR
  openels_exec_as_user 999 999 "$@"
fi

exec "$@"
