#!/usr/bin/env bash
# Copyright (c) 2014-2026 Docker, Inc. & docker-library/mysql contributors.
# Licensed under the GNU General Public License, Version 2 (GPLv2).
# Upstream base: https://github.com/docker-library/mysql (commit 4fc9c40422deb8748321f1a84ed1482881e681f6)
#
# GPLv2 Section 2(a) Modification Notice:
# Modified on 2026-12-15 by OpenELS project (https://github.com/open-els):
#   1. Added MySQL 5.7 legacy data directory guard (refuses silent irreversible 5.7->8.0
#      data dictionary upgrade unless OPENELS_ALLOW_LEGACY_UPGRADE=1 is explicitly set).
#   2. Hardened existing datadir UID/GID ownership handling to avoid blind recursive chown
#      on foreign-owned (e.g. UID 27), NFS, read-only, or huge existing volumes unless
#      OPENELS_CHOWN_EXISTING_DATADIR=1 is explicitly requested.

set -eo pipefail
shopt -s nullglob

# logging functions
mysql_log() {
	local type="$1"; shift
	local text="$*"; if [ "$#" -eq 0 ]; then text="$(cat)"; fi
	local dt; dt="$(date --rfc-3339=seconds)"
	printf '%s [%s] [Entrypoint]: %s\n' "$dt" "$type" "$text"
}
mysql_note() {
	mysql_log Note "$@"
}
mysql_warn() {
	mysql_log Warn "$@" >&2
}
mysql_error() {
	mysql_log ERROR "$@" >&2
	exit 1
}

file_env() {
	local var="$1"
	local fileVar="${var}_FILE"
	local def="${2:-}"
	if [ "${!var:-}" ] && [ "${!fileVar:-}" ]; then
		mysql_error "Both $var and $fileVar are set (but are exclusive)"
	fi
	local val="$def"
	if [ "${!var:-}" ]; then
		val="${!var}"
	elif [ "${!fileVar:-}" ]; then
		val="$(< "${!fileVar}")"
	fi
	export "$var"="$val"
	unset "$fileVar"
}

_is_sourced() {
	[ "${#FUNCNAME[@]}" -ge 2 ] \
		&& [ "${FUNCNAME[0]}" = '_is_sourced' ] \
		&& [ "${FUNCNAME[1]}" = 'source' ]
}

docker_process_init_files() {
	# shellcheck disable=SC2034  # exported for sourced /docker-entrypoint-initdb.d/*.sh scripts
	mysql=( docker_process_sql )

	echo
	local f
	for f; do
		case "$f" in
			*.sh)
				if [ -x "$f" ]; then
					mysql_note "$0: running $f"
					"$f"
				else
					mysql_note "$0: sourcing $f"
					# shellcheck source=/dev/null
					. "$f"
				fi
				;;
			*.sql)     mysql_note "$0: running $f"; docker_process_sql < "$f"; echo ;;
			*.sql.bz2) mysql_note "$0: running $f"; bunzip2 -c "$f" | docker_process_sql; echo ;;
			*.sql.gz)  mysql_note "$0: running $f"; gunzip -c "$f" | docker_process_sql; echo ;;
			*.sql.xz)  mysql_note "$0: running $f"; xzcat "$f" | docker_process_sql; echo ;;
			*.sql.zst) mysql_note "$0: running $f"; zstd -dc "$f" | docker_process_sql; echo ;;
			*)         mysql_warn "$0: ignoring $f" ;;
		esac
		echo
	done
}

_verboseHelpArgs=(
	--verbose --help
	--log-bin-index="$(mktemp -u)"
)

mysql_check_config() {
	local toRun=( "$@" "${_verboseHelpArgs[@]}" ) errors
	if ! errors="$("${toRun[@]}" 2>&1 >/dev/null)"; then
		mysql_error $'mysqld failed while attempting to check config\n\tcommand was: '"${toRun[*]}"$'\n\t'"$errors"
	fi
}

mysql_get_config() {
	local conf="$1"; shift
	"$@" "${_verboseHelpArgs[@]}" 2>/dev/null \
		| awk -v conf="$conf" '$1 == conf && /^[^ \t]/ { sub(/^[^ \t]+[ \t]+/, ""); print; exit }'
}

mysql_socket_fix() {
	local defaultSocket
	defaultSocket="$(mysql_get_config 'socket' mysqld --no-defaults)"
	if [ -n "$defaultSocket" ] && [ "$defaultSocket" != "$SOCKET" ]; then
		ln -sfTv "$SOCKET" "$defaultSocket" || :
	fi
}

docker_temp_server_start() {
	if ! "$@" --daemonize --skip-networking --default-time-zone=SYSTEM --socket="${SOCKET}"; then
		mysql_error "Unable to start server."
	fi
}

docker_temp_server_stop() {
	if ! mysqladmin --defaults-extra-file=<( _mysql_passfile ) shutdown -uroot --socket="${SOCKET}"; then
		mysql_error "Unable to shut down server."
	fi
}

docker_verify_minimum_env() {
	if [ -z "$MYSQL_ROOT_PASSWORD" ] && [ -z "$MYSQL_ALLOW_EMPTY_PASSWORD" ] && [ -z "$MYSQL_RANDOM_ROOT_PASSWORD" ]; then
		mysql_error <<-'EOF'
			Database is uninitialized and password option is not specified
			    You need to specify one of the following as an environment variable:
			    - MYSQL_ROOT_PASSWORD
			    - MYSQL_ALLOW_EMPTY_PASSWORD
			    - MYSQL_RANDOM_ROOT_PASSWORD
		EOF
	fi

	if [ "$MYSQL_USER" = 'root' ]; then
		mysql_error <<-'EOF'
			MYSQL_USER="root", MYSQL_USER and MYSQL_PASSWORD are for configuring a regular user and cannot be used for the root user
			    Remove MYSQL_USER="root" and use one of the following to control the root user password:
			    - MYSQL_ROOT_PASSWORD
			    - MYSQL_ALLOW_EMPTY_PASSWORD
			    - MYSQL_RANDOM_ROOT_PASSWORD
		EOF
	fi

	if [ -n "$MYSQL_USER" ] && [ -z "$MYSQL_PASSWORD" ]; then
		mysql_warn 'MYSQL_USER specified, but missing MYSQL_PASSWORD; MYSQL_USER will not be created'
	elif [ -z "$MYSQL_USER" ] && [ -n "$MYSQL_PASSWORD" ]; then
		mysql_warn 'MYSQL_PASSWORD specified, but missing MYSQL_USER; MYSQL_PASSWORD will be ignored'
	fi
}

# OpenELS guard: block accidental irreversible MySQL 5.7 -> 8.0 in-place data dictionary upgrade
openels_guard_legacy_57_datadir() {
	if [ -n "$DATABASE_ALREADY_EXISTS" ] && [ "${OPENELS_ALLOW_LEGACY_UPGRADE:-0}" != "1" ]; then
		if [ ! -f "$DATADIR/mysql.ibd" ] && { [ -f "$DATADIR/mysql_upgrade_info" ] || [ -f "$DATADIR/mysql/user.frm" ]; }; then
			mysql_error <<-EOF
				Detected a legacy MySQL <= 5.7 data directory at '$DATADIR' (missing mysql.ibd; found legacy 5.7 metadata).
				Starting MySQL 8.0 directly against a 5.7 data directory triggers an irreversible in-place data dictionary upgrade.
				Refusing to start automatically to protect your data.
				To proceed intentionally AFTER taking a verified full backup, set OPENELS_ALLOW_LEGACY_UPGRADE=1.
			EOF
		fi
	fi
}

# Normalize an already-absolute path (collapsing duplicate/trailing slashes)
openels_normalize_path() {
	local p="$1"
	if [ -z "$p" ]; then
		return 0
	fi
	if command -v realpath >/dev/null 2>&1; then
		realpath -m -- "$p"
		return 0
	fi
	while [ "$p" != "/" ] && [ "${p%/}" != "$p" ]; do
		p="${p%/}"
	done
	printf '%s\n' "$p"
}

# Guard against unsafe relative or top-level system paths before mkdir/chown
openels_is_safe_mysql_dir() {
	local candidate="$1"
	case "$candidate" in
		'') return 1 ;;
		/*) ;;
		*) return 1 ;;
	esac
	case "$candidate" in
		*/../*|*/..)
			return 1
			;;
	esac
	candidate="$(openels_normalize_path "$candidate")"
	case "$candidate" in
		'/'|'/var'|'/var/run'|'/var/lib'|'/var/log'|'/var/www'|'/var/cache'|'/etc'|'/usr'|'/usr/local'|'/bin'|'/sbin'|'/lib'|'/lib64'|'/proc'|'/sys'|'/dev'|'/tmp'|'/run'|'/home'|'/root'|'/opt'|'/srv'|'/mnt'|'/boot')
			return 1
			;;
	esac
	return 0
}

docker_create_db_directories() {
	local user; user="$(id -u)"
	local mysqlUid; mysqlUid="$(id -u mysql)"
	local mysqlGid; mysqlGid="$(id -g mysql)"
	local normDatadir socketDir

	if ! openels_is_safe_mysql_dir "$DATADIR"; then
		mysql_error "Refusing unsafe datadir path: '$DATADIR'"
	fi
	normDatadir="$(openels_normalize_path "$DATADIR")"
	DATADIR="$normDatadir"

	socketDir="$(dirname "$SOCKET")"
	if openels_is_safe_mysql_dir "$socketDir"; then
		socketDir="$(openels_normalize_path "$socketDir")"
	fi

	local -A dirs=()
	local -A createdDirs=()
	dirs["$normDatadir"]=1
	if openels_is_safe_mysql_dir "$socketDir"; then
		dirs["$socketDir"]=1
	fi

	local conf dir normDir
	for conf in \
		general-log-file \
		keyring_file_data \
		pid-file \
		secure-file-priv \
		slow-query-log-file \
	; do
		dir="$(mysql_get_config "$conf" "$@")"
		if [ -z "$dir" ] || [ "$dir" = 'NULL' ]; then
			continue
		fi
		case "$conf" in
			secure-file-priv) ;;
			*) dir="$(dirname "$dir")" ;;
		esac
		if ! openels_is_safe_mysql_dir "$dir"; then
			mysql_warn "Skipping relative or unsafe directory '$dir' derived from MySQL option '$conf' (will not mkdir/chown)."
			continue
		fi
		normDir="$(openels_normalize_path "$dir")"
		dirs["$normDir"]=1
	done

	local d
	for d in "${!dirs[@]}"; do
		if [ ! -d "$d" ]; then
			mkdir -p "$d"
			createdDirs["$d"]=1
		fi
	done

	if [ "$user" = "0" ]; then
		if [ -n "$DATABASE_ALREADY_EXISTS" ]; then
			# Inspect BOTH datadir root and datadir/mysql owner instead of blindly running recursive chown
			local rootUid rootGid existingUid existingGid
			rootUid="$(stat -c '%u' "$normDatadir")"
			rootGid="$(stat -c '%g' "$normDatadir")"
			existingUid="$(stat -c '%u' "$normDatadir/mysql")"
			existingGid="$(stat -c '%g' "$normDatadir/mysql")"
			if [ "$existingUid" != "$mysqlUid" ] || [ "$rootUid" != "$mysqlUid" ]; then
				if [ "${OPENELS_CHOWN_EXISTING_DATADIR:-0}" = "1" ]; then
					mysql_warn "Existing datadir owned by root=${rootUid}:${rootGid}, mysql/=${existingUid}:${existingGid}; OPENELS_CHOWN_EXISTING_DATADIR=1 set, updating ownership to mysql (${mysqlUid}:${mysqlGid})."
					find "$normDatadir" \! -user mysql -exec chown --no-dereference mysql:mysql '{}' +
				else
					mysql_error <<-EOF
						Existing data directory '$normDatadir' (root=${rootUid}:${rootGid}, mysql/=${existingUid}:${existingGid}) does not match expected mysql UID ${mysqlUid}.
						(For example, Oracle 'mysql/mysql-server' images use UID 27, while official 'mysql:8.0' uses UID 999.)
						Refusing blind recursive chown to protect read-only, NFS, or large production volumes.
						Fix options:
						  1. Run container with matching user: --user ${existingUid}:${existingGid}
						  2. Explicitly chown on host: chown -R ${mysqlUid}:${mysqlGid} <datadir>
						  3. Or set OPENELS_CHOWN_EXISTING_DATADIR=1 to allow entrypoint chown.
					EOF
				fi
			fi
			# Existing database: NEVER chown pre-existing auxiliary directories (such as mounted
			# secure-file-priv or shared volumes). Only set ownership on brand-new dirs we just created.
			for d in "${!createdDirs[@]}"; do
				if [ "$d" != "$normDatadir" ] && [ "$d" != "$socketDir" ]; then
					mysql_note "Setting ownership on newly created directory '$d' to mysql:mysql"
					chown --no-dereference mysql:mysql "$d"
				fi
			done
		else
			# Fresh database initialization: recursively own $DATADIR only; for auxiliary
			# directories (e.g. secure-file-priv, custom logs), only own newly created directory nodes.
			find "$normDatadir" \! -user mysql -exec chown --no-dereference mysql:mysql '{}' +
			for d in "${!createdDirs[@]}"; do
				if [ "$d" != "$normDatadir" ] && [ "$d" != "$socketDir" ]; then
					mysql_note "Setting ownership on newly created directory '$d' to mysql:mysql"
					chown --no-dereference mysql:mysql "$d"
				fi
			done
		fi
	fi
}

docker_init_database_dir() {
	mysql_note "Initializing database files"
	"$@" --initialize-insecure --default-time-zone=SYSTEM
	mysql_note "Database files initialized"
}

docker_setup_env() {
	declare -g DATADIR SOCKET
	DATADIR="$(mysql_get_config 'datadir' "$@")"
	SOCKET="$(mysql_get_config 'socket' "$@")"

	file_env 'MYSQL_ROOT_HOST' '%'
	file_env 'MYSQL_DATABASE'
	file_env 'MYSQL_USER'
	file_env 'MYSQL_PASSWORD'
	file_env 'MYSQL_ROOT_PASSWORD'

	declare -g DATABASE_ALREADY_EXISTS
	if [ -d "$DATADIR/mysql" ]; then
		DATABASE_ALREADY_EXISTS='true'
	fi
}

docker_process_sql() {
	passfileArgs=()
	if [ '--dont-use-mysql-root-password' = "$1" ]; then
		passfileArgs+=( "$1" )
		shift
	fi
	if [ -n "$MYSQL_DATABASE" ]; then
		set -- --database="$MYSQL_DATABASE" "$@"
	fi

	mysql --defaults-extra-file=<( _mysql_passfile "${passfileArgs[@]}") --protocol=socket -uroot -hlocalhost --socket="${SOCKET}" --comments "$@"
}

docker_setup_db() {
	if [ -z "$MYSQL_INITDB_SKIP_TZINFO" ]; then
		mysql_tzinfo_to_sql /usr/share/zoneinfo \
			| sed 's/Local time zone must be set--see zic manual page/FCTY/' \
			| docker_process_sql --dont-use-mysql-root-password --database=mysql
	fi
	if [ -n "$MYSQL_RANDOM_ROOT_PASSWORD" ]; then
		MYSQL_ROOT_PASSWORD="$(openssl rand -base64 24)"; export MYSQL_ROOT_PASSWORD
		mysql_note "GENERATED ROOT PASSWORD: $MYSQL_ROOT_PASSWORD"
	fi
	local rootCreate=
	if [ -n "$MYSQL_ROOT_HOST" ] && [ "$MYSQL_ROOT_HOST" != 'localhost' ]; then
		read -r -d '' rootCreate <<-EOSQL || true
			CREATE USER 'root'@'${MYSQL_ROOT_HOST}' IDENTIFIED BY '${MYSQL_ROOT_PASSWORD}' ;
			GRANT ALL ON *.* TO 'root'@'${MYSQL_ROOT_HOST}' WITH GRANT OPTION ;
		EOSQL
	fi

	local passwordSet=
	read -r -d '' passwordSet <<-EOSQL || true
		ALTER USER 'root'@'localhost' IDENTIFIED BY '${MYSQL_ROOT_PASSWORD}' ;
	EOSQL

	docker_process_sql --dont-use-mysql-root-password --database=mysql <<-EOSQL
		SET autocommit = 1;
		SET @@SESSION.SQL_LOG_BIN=0;

		${passwordSet}
		GRANT ALL ON *.* TO 'root'@'localhost' WITH GRANT OPTION ;
		FLUSH PRIVILEGES ;
		${rootCreate}
		DROP DATABASE IF EXISTS test ;
	EOSQL

	if [ -n "$MYSQL_DATABASE" ]; then
		mysql_note "Creating database ${MYSQL_DATABASE}"
		docker_process_sql --database=mysql <<<"CREATE DATABASE IF NOT EXISTS \`$MYSQL_DATABASE\` ;"
	fi

	if [ -n "$MYSQL_USER" ] && [ -n "$MYSQL_PASSWORD" ]; then
		mysql_note "Creating user ${MYSQL_USER}"
		docker_process_sql --database=mysql <<<"CREATE USER '$MYSQL_USER'@'%' IDENTIFIED BY '$MYSQL_PASSWORD' ;"

		if [ -n "$MYSQL_DATABASE" ]; then
			mysql_note "Giving user ${MYSQL_USER} access to schema ${MYSQL_DATABASE}"
			docker_process_sql --database=mysql <<<"GRANT ALL ON \`${MYSQL_DATABASE//_/\\_}\`.* TO '$MYSQL_USER'@'%' ;"
		fi
	fi
}

_mysql_passfile() {
	if [ '--dont-use-mysql-root-password' != "$1" ] && [ -n "$MYSQL_ROOT_PASSWORD" ]; then
		cat <<-EOF
			[client]
			password="${MYSQL_ROOT_PASSWORD}"
		EOF
	fi
}

mysql_expire_root_user() {
	if [ -n "$MYSQL_ONETIME_PASSWORD" ]; then
		# Expire remote root ('root'@'$MYSQL_ROOT_HOST'), keeping 'root'@'localhost' valid
		# so docker_temp_server_stop can shut down cleanly via local Unix socket.
		if [ -n "$MYSQL_ROOT_HOST" ] && [ "$MYSQL_ROOT_HOST" != 'localhost' ]; then
			docker_process_sql --database=mysql <<-EOSQL
				ALTER USER 'root'@'${MYSQL_ROOT_HOST}' PASSWORD EXPIRE;
			EOSQL
		else
			mysql_warn "MYSQL_ONETIME_PASSWORD is set with MYSQL_ROOT_HOST='${MYSQL_ROOT_HOST:-localhost}': no remote root account exists to expire (local 'root'@'localhost' remains active for socket shutdown)."
		fi
	fi
}

_mysql_want_help() {
	local arg
	for arg; do
		case "$arg" in
			-'?'|--help|--print-defaults|-V|--version)
				return 0
				;;
		esac
	done
	return 1
}

_main() {
	if [ "${1:0:1}" = '-' ]; then
		set -- mysqld "$@"
	fi

	if [ "$1" = 'mysqld' ] && ! _mysql_want_help "$@"; then
		mysql_note "Entrypoint script for OpenELS MySQL Server ${MYSQL_VERSION} started."

		mysql_check_config "$@"
		docker_setup_env "$@"
		openels_guard_legacy_57_datadir
		docker_create_db_directories "$@"

		if [ "$(id -u)" = "0" ]; then
			mysql_note "Switching to dedicated user 'mysql'"
			exec gosu mysql "${BASH_SOURCE[0]}" "$@"
		fi

		if [ -z "$DATABASE_ALREADY_EXISTS" ]; then
			docker_verify_minimum_env
			ls /docker-entrypoint-initdb.d/ > /dev/null
			docker_init_database_dir "$@"

			mysql_note "Starting temporary server"
			docker_temp_server_start "$@"
			mysql_note "Temporary server started."

			mysql_socket_fix
			docker_setup_db
			docker_process_init_files /docker-entrypoint-initdb.d/*

			mysql_expire_root_user

			mysql_note "Stopping temporary server"
			docker_temp_server_stop
			mysql_note "Temporary server stopped"

			echo
			mysql_note "MySQL init process done. Ready for start up."
			echo
		else
			mysql_socket_fix
		fi
	fi
	exec "$@"
}

if ! _is_sourced; then
	_main "$@"
fi
