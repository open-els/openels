#!/usr/bin/env sh
# Derived from nginxinc/docker-nginx (BSD-2-Clause, commit 0f97ccfcfb9b2c1947583e741d33ee2535953ffa)
# Modified by OpenELS (2026-12-16): integrates /usr/local/lib/openels/openels-guard.sh.
# SPDX-License-Identifier: BSD-2-Clause

set -e

# shellcheck source=/dev/null
. /usr/local/lib/openels/openels-guard.sh

entrypoint_log() {
  if [ -z "${NGINX_ENTRYPOINT_QUIET_LOGS:-}" ]; then
    openels_log_info "$@"
  fi
}

if [ "$1" = "nginx" ] || [ "$1" = "nginx-debug" ]; then
  # Use -follow uniformly so Kubernetes ConfigMap symlinks in /docker-entrypoint.d/ are discovered
  scripts=""
  if [ -d /docker-entrypoint.d ]; then
    scripts="$(find "/docker-entrypoint.d/" -follow -mindepth 1 -type f -print 2>/dev/null | sort -V || true)"
  fi
  if [ -n "$scripts" ]; then
    entrypoint_log "$0: /docker-entrypoint.d/ is not empty, will attempt to perform configuration"
    entrypoint_log "$0: Looking for shell scripts in /docker-entrypoint.d/"
    # Iterate via heredoc (no pipeline subshell) so *.envsh exports persist to subsequent scripts and exec "$@"
    while IFS= read -r f; do
      [ -n "$f" ] || continue
      case "$f" in
        *.envsh)
          if [ -x "$f" ]; then
            entrypoint_log "$0: Sourcing $f"
            # shellcheck source=/dev/null
            . "$f"
          else
            entrypoint_log "$0: Ignoring $f, not executable"
          fi
          ;;
        *.sh)
          if [ -x "$f" ]; then
            entrypoint_log "$0: Launching $f"
            "$f"
          else
            entrypoint_log "$0: Ignoring $f, not executable"
          fi
          ;;
        *)
          entrypoint_log "$0: Ignoring $f"
          ;;
      esac
    done <<EOF
$scripts
EOF
    entrypoint_log "$0: Configuration complete; ready for start up"
  else
    entrypoint_log "$0: No files found in /docker-entrypoint.d/, skipping configuration"
  fi
fi

exec "$@"
