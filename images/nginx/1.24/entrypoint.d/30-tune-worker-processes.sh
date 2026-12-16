#!/usr/bin/env sh
# Derived from nginxinc/docker-nginx 30-tune-worker-processes.sh (BSD-2-Clause)
# SPDX-License-Identifier: BSD-2-Clause

set -e

ME="$(basename "$0")"

entrypoint_log() {
  if [ -z "${NGINX_ENTRYPOINT_QUIET_LOGS:-}" ]; then
    echo "$@" >&2
  fi
}

[ -n "${NGINX_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE:-}" ] || exit 0

if [ ! -w /etc/nginx/nginx.conf ]; then
  entrypoint_log "$ME: info: /etc/nginx/nginx.conf is not writable; skipping worker_processes autotune"
  exit 0
fi

ncpu="$(nproc 2>/dev/null || echo 1)"
if [ "$ncpu" -ge 1 ] 2>/dev/null; then
  sed -i -E "s/^worker_processes[[:space:]]+auto;/worker_processes  ${ncpu};/" /etc/nginx/nginx.conf
  entrypoint_log "$ME: info: Tuned worker_processes to $ncpu"
fi

exit 0
