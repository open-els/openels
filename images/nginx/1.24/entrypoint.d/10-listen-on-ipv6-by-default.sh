#!/usr/bin/env sh
# Derived from nginxinc/docker-nginx 10-listen-on-ipv6-by-default.sh (BSD-2-Clause)
# SPDX-License-Identifier: BSD-2-Clause

set -e

ME="$(basename "$0")"
DEFAULT_CONF_FILE="/etc/nginx/conf.d/default.conf"

entrypoint_log() {
  if [ -z "${NGINX_ENTRYPOINT_QUIET_LOGS:-}" ]; then
    echo "$@" >&2
  fi
}

if [ ! -f "$DEFAULT_CONF_FILE" ]; then
  entrypoint_log "$ME: info: $DEFAULT_CONF_FILE is not a file or does not exist"
  exit 0
fi

if [ ! -f "/proc/net/if_inet6" ]; then
  entrypoint_log "$ME: info: ipv6 not available"
  exit 0
fi

if [ ! -w "$DEFAULT_CONF_FILE" ]; then
  entrypoint_log "$ME: info: $DEFAULT_CONF_FILE is not writable"
  exit 0
fi

if grep -q "listen  *\[::\]:80;" "$DEFAULT_CONF_FILE"; then
  entrypoint_log "$ME: info: IPv6 listen already enabled in $DEFAULT_CONF_FILE"
  exit 0
fi

if grep -q "listen       80;" "$DEFAULT_CONF_FILE"; then
  sed -i -E 's,listen       80;,listen       80;\n    listen  [::]:80;,' "$DEFAULT_CONF_FILE"
  entrypoint_log "$ME: info: Enabled listen on IPv6 in $DEFAULT_CONF_FILE"
fi

exit 0
