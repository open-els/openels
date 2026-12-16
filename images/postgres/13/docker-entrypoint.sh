#!/usr/bin/env bash
# SPDX-License-Identifier: MIT AND Apache-2.0
#
# Derived in part from docker-library/postgres (MIT License, see
# /usr/share/doc/openels/DOCKER-POSTGRES-LICENSE, upstream commit
# 5f4fd2610c1a678ef1bc7ec2962e39f32d895387) with OpenELS fail-closed
# volume ownership, cross-major version, and PostgreSQL 13 glibc collation
# guards (Apache-2.0, Copyright (c) 2026 OpenELS Contributors).

set -Eeuo pipefail

# shellcheck source=../../common/openels-guard.sh
. /usr/local/lib/openels/openels-guard.sh

PG_MAJOR="${PG_MAJOR:-13}"
PGDATA="${PGDATA:-/var/lib/postgresql/data}"
export PGDATA

_pg_current_glibc() {
  local raw ver
  if ! raw="$(getconf GNU_LIBC_VERSION 2>/dev/null)"; then
    openels_log_err "Failed to determine runtime glibc version via getconf GNU_LIBC_VERSION."
    exit 1
  fi
  ver="$(printf '%s\n' "$raw" | awk '{print $2}')"
  if [ -z "$ver" ]; then
    openels_log_err "Empty glibc version returned by getconf GNU_LIBC_VERSION: '$raw'."
    exit 1
  fi
  printf '%s' "$ver"
}

_pg_extract_meta_field() {
  local file="$1"
  local key="$2"
  sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$file" | head -n 1
}

_pg_enforce_existing_datadir_guards() {
  local pgver_file="${PGDATA}/PG_VERSION"
  local meta_file="${PGDATA}/.openels-pgdata-meta.json"

  if [ -L "$pgver_file" ]; then
    openels_log_err "Refusing symbolic link at '$pgver_file'."
    exit 1
  fi
  if [ ! -f "$pgver_file" ] || [ ! -s "$pgver_file" ]; then
    return 0
  fi

  local existing_major
  existing_major="$(tr -d ' \t\r\n' < "$pgver_file")"
  if [ "$existing_major" != "$PG_MAJOR" ]; then
    openels_log_err "Incompatible PostgreSQL data directory detected: '$PGDATA' was initialized by PostgreSQL ${existing_major:-unknown}, but this image runs PostgreSQL ${PG_MAJOR}."
    openels_log_err "Refusing to start. Upgrade using pg_upgrade or logical pg_dumpall/psql migration into a fresh PGDATA volume."
    exit 1
  fi

  local current_glibc mismatch_reason recorded_glibc recorded_distro
  current_glibc="$(_pg_current_glibc)"
  mismatch_reason=""

  if [ -L "$meta_file" ]; then
    openels_log_err "Refusing symbolic link at '$meta_file'."
    exit 1
  fi

  if [ ! -f "$meta_file" ]; then
    mismatch_reason="missing .openels-pgdata-meta.json (untracked origin distro/glibc, e.g. Debian postgres:13-bullseye glibc 2.31 or bookworm glibc 2.36 -> AlmaLinux 9 glibc ${current_glibc})"
  else
    recorded_glibc="$(_pg_extract_meta_field "$meta_file" "glibc_version")"
    recorded_distro="$(_pg_extract_meta_field "$meta_file" "distro_id")"
    if [ -z "$recorded_glibc" ] || [ "$recorded_glibc" != "$current_glibc" ]; then
      mismatch_reason="recorded glibc_version='${recorded_glibc:-unknown}' (distro='${recorded_distro:-unknown}') differs from runtime glibc '${current_glibc}'"
    fi
  fi

  if [ -z "$mismatch_reason" ]; then
    return 0
  fi

  if [ "${OPENELS_ALLOW_COLLATION_MIGRATION:-0}" = "1" ]; then
    openels_log_warn "PostgreSQL ${PG_MAJOR} glibc collation guard bypassed via OPENELS_ALLOW_COLLATION_MIGRATION=1 (${mismatch_reason})."
    openels_log_warn "Action required: rebuild affected text/composite B-tree indexes (REINDEX INDEX CONCURRENTLY or maintenance-window REINDEX DATABASE), run ALTER COLLATION <name> REFRESH VERSION for changed pg_collation rows, then execute 'openels-stamp-pgdata' and remove OPENELS_ALLOW_COLLATION_MIGRATION=1."
    return 0
  fi

  openels_log_err "Pre-start glibc collation safety guard blocked startup for '$PGDATA': ${mismatch_reason}."
  openels_log_err "Starting an existing PostgreSQL ${PG_MAJOR} data directory across different glibc versions can silently corrupt text/composite B-tree and UNIQUE indexes (including column-level COLLATE clauses even when the default database locale is C)."
  openels_log_err "Option 1 (Recommended, zero index-corruption risk): run 'pg_dumpall' inside the original PostgreSQL ${PG_MAJOR} container/host and restore into a freshly initialized OpenELS PostgreSQL ${PG_MAJOR} PGDATA volume."
  openels_log_err "Option 2 (Expert in-place migration for PostgreSQL 13):"
  openels_log_err "  1) Take a full verified physical backup of '$PGDATA' first."
  openels_log_err "  2) Start once with -e OPENELS_ALLOW_COLLATION_MIGRATION=1."
  openels_log_err "  3) Inspect tracked collations: SELECT collname, collversion, pg_collation_actual_version(oid) FROM pg_collation WHERE collversion IS NOT NULL AND collversion <> pg_collation_actual_version(oid);"
  openels_log_err "  4) Note: PostgreSQL 13 does NOT track database-default collation versions; rebuild affected text/composite B-tree indexes (REINDEX INDEX CONCURRENTLY ... or REINDEX DATABASE ...) across all databases, then run ALTER COLLATION <name> REFRESH VERSION for each changed row."
  openels_log_err "  5) After verification, run 'openels-stamp-pgdata' inside the container to record glibc ${current_glibc} and unset OPENELS_ALLOW_COLLATION_MIGRATION."
  exit 1
}

_pg_ensure_runtime_dirs() {
  openels_check_dir_ownership "$PGDATA" 999 999 OPENELS_CHOWN_EXISTING_DATADIR

  if [ "$(id -u)" = "0" ]; then
    if [ -L /var/run/postgresql ]; then
      openels_log_err "Refusing symbolic link at /var/run/postgresql."
      exit 1
    fi
    mkdir -p /var/run/postgresql
    chown --no-dereference 999:999 /var/run/postgresql
    chmod 2775 /var/run/postgresql
  fi

  # Enforce PostgreSQL 0700 requirement only when PGDATA is empty/uninitialized or already owned by current runtime UID
  if [ ! -s "${PGDATA}/PG_VERSION" ]; then
    chmod 0700 "$PGDATA"
  fi
}

_pg_setup_env() {
  openels_file_env 'POSTGRES_PASSWORD'
  openels_file_env 'POSTGRES_USER' 'postgres'
  openels_file_env 'POSTGRES_DB' "$POSTGRES_USER"
  openels_file_env 'POSTGRES_INITDB_ARGS'
  openels_file_env 'POSTGRES_HOST_AUTH_METHOD'
}

_pg_sql_quote_ident() {
  local s="$1"
  printf '"%s"' "${s//\"/\"\"}"
}

_pg_process_init_files() {
  local f
  local -a psql_base=(psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --no-password --no-psqlrc --dbname "$POSTGRES_DB")

  for f in "$@"; do
    case "$f" in
      *.sh)
        if [ -x "$f" ]; then
          openels_log_info "Running init script: $f"
          "$f"
        else
          openels_log_info "Sourcing init script: $f"
          # shellcheck disable=SC1090
          . "$f"
        fi
        ;;
      *.sql)
        openels_log_info "Running init SQL: $f"
        "${psql_base[@]}" -f "$f"
        ;;
      *.sql.gz)
        openels_log_info "Running gzipped init SQL: $f"
        gunzip -c "$f" | "${psql_base[@]}"
        ;;
      *.sql.xz)
        openels_log_info "Running xz init SQL: $f"
        xzcat "$f" | "${psql_base[@]}"
        ;;
      *.sql.zst)
        openels_log_info "Running zstd init SQL: $f"
        zstd -dc "$f" | "${psql_base[@]}"
        ;;
      *)
        openels_log_info "Ignoring unsupported init file: $f"
        ;;
    esac
  done
}

_pg_init_database() {
  local auth_method="${POSTGRES_HOST_AUTH_METHOD:-}"
  if [ -z "$POSTGRES_PASSWORD" ] && [ "$auth_method" != "trust" ]; then
    openels_log_err "Database is uninitialized and superuser password is not specified."
    openels_log_err "Set POSTGRES_PASSWORD (or POSTGRES_PASSWORD_FILE), or explicitly opt in to POSTGRES_HOST_AUTH_METHOD=trust for local development only."
    exit 1
  fi
  if [ -z "$auth_method" ]; then
    auth_method="scram-sha-256"
  fi
  if [ "$auth_method" = "trust" ]; then
    openels_log_warn "POSTGRES_HOST_AUTH_METHOD=trust is enabled; connections will not require a password."
  fi

  local -a initdb_args=(--username="$POSTGRES_USER" --auth-local=trust --auth-host="$auth_method")
  if [ -n "${POSTGRES_INITDB_WALDIR:-}" ]; then
    if [ -L "$POSTGRES_INITDB_WALDIR" ]; then
      openels_log_err "Refusing symbolic link for POSTGRES_INITDB_WALDIR: $POSTGRES_INITDB_WALDIR"
      exit 1
    fi
    initdb_args+=(--waldir="$POSTGRES_INITDB_WALDIR")
  fi

  if [ -n "${POSTGRES_INITDB_ARGS:-}" ]; then
    local -a extra_args=()
    read -r -a extra_args <<< "$POSTGRES_INITDB_ARGS"
    initdb_args+=("${extra_args[@]}")
  fi

  local pwfile=""
  if [ -n "$POSTGRES_PASSWORD" ]; then
    pwfile="$(mktemp /tmp/.openels-pgpw.XXXXXX)"
    chmod 0600 "$pwfile"
    printf '%s' "$POSTGRES_PASSWORD" > "$pwfile"
    initdb_args+=(--pwfile="$pwfile")
  fi

  # Always clean up temporary password file on return/error
  _pg_cleanup_init_tmp() {
    if [ -n "${pwfile:-}" ]; then
      rm -f "$pwfile"
    fi
  }
  trap _pg_cleanup_init_tmp EXIT

  openels_log_info "Initializing PostgreSQL ${PG_MAJOR} cluster in '$PGDATA' (auth=${auth_method})..."
  initdb -D "$PGDATA" "${initdb_args[@]}"
  _pg_cleanup_init_tmp
  pwfile=""
  trap - EXIT

  # Align listen_addresses and pg_hba.conf with docker-library/postgres
  printf "\n# OpenELS container default: listen on all interfaces\nlisten_addresses = '*'\n" >> "${PGDATA}/postgresql.conf"
  printf "\nhost all all all %s\n" "$auth_method" >> "${PGDATA}/pg_hba.conf"

  # Start temporary Unix-socket-only server with WAL archiving disabled (matches docker-library/postgres #1439)
  local -a temp_opts=(-c listen_addresses='' -c archive_mode=off)
  PGUSER="$POSTGRES_USER" pg_ctl -D "$PGDATA" -o "${temp_opts[*]}" -w start

  if [ "$POSTGRES_DB" != "postgres" ]; then
    local quoted_db
    quoted_db="$(_pg_sql_quote_ident "$POSTGRES_DB")"
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --no-password --no-psqlrc --dbname postgres \
      -c "CREATE DATABASE ${quoted_db};"
  fi

  if [ -d /docker-entrypoint-initdb.d ]; then
    local -a init_files=()
    shopt -s nullglob
    init_files=(/docker-entrypoint-initdb.d/*)
    shopt -u nullglob
    if [ "${#init_files[@]}" -gt 0 ]; then
      _pg_process_init_files "${init_files[@]}"
    fi
  fi

  PGUSER="$POSTGRES_USER" pg_ctl -D "$PGDATA" -m fast -w stop
  openels_write_meta_stamp "${PGDATA}/.openels-pgdata-meta.json" "postgres" "$PG_MAJOR"
  openels_log_info "PostgreSQL ${PG_MAJOR} initialization complete; recorded glibc metadata stamp."
}

_pg_unset_bootstrap_env() {
  # Unset bootstrap credentials before exec-ing postgres (matches docker-library/postgres #1412)
  unset POSTGRES_PASSWORD POSTGRES_USER POSTGRES_DB POSTGRES_INITDB_ARGS POSTGRES_HOST_AUTH_METHOD PGPASSWORD
}

_main() {
  if [ "${1:0:1}" = '-' ]; then
    set -- postgres "$@"
  fi

  if [ "$1" = 'postgres' ]; then
    _pg_ensure_runtime_dirs
    _pg_enforce_existing_datadir_guards

    if [ "$(id -u)" = "0" ]; then
      # Re-exec entrypoint as UID/GID 999 so initdb, init scripts, and postgres all run non-root
      openels_exec_as_user 999 999 "$0" "$@"
    fi

    if [ ! -s "${PGDATA}/PG_VERSION" ]; then
      _pg_setup_env
      _pg_init_database
    fi
    _pg_unset_bootstrap_env
  fi

  exec "$@"
}

_main "$@"
