from __future__ import annotations

import bz2
import gzip
import json
import lzma
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from tests.conftest import DockerCleanup, run_cmd

pytestmark = pytest.mark.container


def _wait_mysql_ready(
    container: str, password: str, timeout: int = 90, *, via_socket: bool = False
) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        cmd = ["docker", "exec", container, "mysqladmin", "ping"]
        if not via_socket:
            cmd.extend(["-h", "127.0.0.1"])
        cmd.append("-uroot")
        if password:
            cmd.append(f"-p{password}")
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode == 0 and "alive" in p.stdout:
            return
        last_err = (p.stdout + p.stderr).strip()
        # Check container didn't exit prematurely
        st = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
        )
        if st.stdout.strip() != "true":
            logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            raise AssertionError(
                f"Container {container} exited early!\nLogs:\n{logs.stdout}\n{logs.stderr}"
            )
        time.sleep(1.5)
    logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
    raise AssertionError(
        f"Timed out waiting for MySQL in {container}: {last_err}\nLogs:\n{logs.stdout}\n{logs.stderr}"
    )


def _mysql_query(container: str, sql: str, user: str = "root", password: str = "") -> str:
    cmd = ["docker", "exec", container, "mysql", "-N", "-B", f"-u{user}"]
    if password:
        cmd.append(f"-p{password}")
    cmd.extend(["-e", sql])
    return run_cmd(cmd).stdout.strip()


def test_g1_image_cleanliness_and_licenses(mysql80_image: str) -> None:
    check_script = """
    set -eu
    test "$(id -u mysql)" = "999"
    test "$(id -g mysql)" = "999"
    test ! -e /etc/mysql/debian.cnf
    test ! -e /usr/sbin/policy-rc.d
    test -z "$(ls -A /var/lib/mysql)"
    test "$(stat -c '%a' /var/run/mysqld)" = "1777"
    test "$(stat -c '%a' /var/lib/mysql-files)" = "750"
    test "$(stat -c '%a %u' /usr/local/bin/docker-entrypoint.sh)" = "755 0"
    test "$(stat -c '%a %u' /etc/mysql/mysql.conf.d/99-openels-container.cnf)" = "644 0"
    test -f /usr/share/doc/openels/LICENSE.GPLv2
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "three (3) years" /usr/share/doc/openels/SOURCE-OFFER.txt
    mysqld --version
    """
    res = run_cmd(["docker", "run", "--rm", "--entrypoint", "/bin/sh", mysql80_image, "-c", check_script])
    assert "8.0.46" in res.stdout


def test_g2_env_vars_initdb_6_formats_conf_d_and_restart(
    mysql80_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    net = docker_cleanup.track_network(docker_cleanup.unique("m8net"))
    vol = docker_cleanup.track_volume(docker_cleanup.unique("m8vol"))
    c_name = docker_cleanup.track_container(docker_cleanup.unique("m8main"))
    run_cmd(["docker", "network", "create", net])
    run_cmd(["docker", "volume", "create", vol])

    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "root_pw").write_text("RootSecret#2026\n", encoding="utf-8")
    (secrets_dir / "app_pw").write_text("AppSecret#2026\n", encoding="utf-8")

    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    (conf_dir / "custom.cnf").write_text("[mysqld]\nmax_connections = 222\n", encoding="utf-8")

    init_dir = tmp_path / "initdb"
    init_dir.mkdir()
    (init_dir / "01_init.sh").write_text(
        '#!/bin/bash\nmysql -uroot -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE" '
        '-e "CREATE TABLE t_init (src VARCHAR(32) PRIMARY KEY); INSERT INTO t_init VALUES (\'sh\');"\n',
        encoding="utf-8",
    )
    (init_dir / "01_init.sh").chmod(0o755)
    (init_dir / "02_plain.sql").write_text("INSERT INTO t_init VALUES ('sql');\n", encoding="utf-8")
    (init_dir / "03_gz.sql.gz").write_bytes(gzip.compress(b"INSERT INTO t_init VALUES ('gz');\n"))
    (init_dir / "04_bz2.sql.bz2").write_bytes(bz2.compress(b"INSERT INTO t_init VALUES ('bz2');\n"))
    (init_dir / "05_xz.sql.xz").write_bytes(lzma.compress(b"INSERT INTO t_init VALUES ('xz');\n"))
    # Generate zstd SQL file using container's own zstd so host doesn't need zstd binary
    zst_out = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{init_dir}:/work",
            mysql80_image,
            "-c",
            "printf \"INSERT INTO t_init VALUES ('zst');\\n\" | zstd -q -o /work/06_zst.sql.zst",
        ]
    )
    assert zst_out.returncode == 0

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_name,
            "--network",
            net,
            "-v",
            f"{vol}:/var/lib/mysql",
            "-v",
            f"{secrets_dir}:/run/secrets:ro",
            "-v",
            f"{conf_dir}:/etc/mysql/conf.d:ro",
            "-v",
            f"{init_dir}:/docker-entrypoint-initdb.d:ro",
            "-e",
            "MYSQL_ROOT_PASSWORD_FILE=/run/secrets/root_pw",
            "-e",
            "MYSQL_DATABASE=appdb",
            "-e",
            "MYSQL_USER=appuser",
            "-e",
            "MYSQL_PASSWORD_FILE=/run/secrets/app_pw",
            "-e",
            "MYSQL_ROOT_HOST=%",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_name, "RootSecret#2026")

    # Verify all 6 initdb.d formats executed
    rows = set(_mysql_query(c_name, "SELECT src FROM appdb.t_init;", password="RootSecret#2026").splitlines())
    assert rows == {"sh", "sql", "gz", "bz2", "xz", "zst"}

    # Verify conf.d override priority
    max_conn = _mysql_query(c_name, "SELECT @@max_connections;", password="RootSecret#2026")
    assert max_conn == "222"

    # Verify cross-container TCP 3306 connectivity with appuser
    tcp_out = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            net,
            "--entrypoint",
            "mysql",
            mysql80_image,
            "-h",
            c_name,
            "-P",
            "3306",
            "-uappuser",
            "-pAppSecret#2026",
            "-N",
            "-B",
            "-e",
            "SELECT COUNT(*) FROM appdb.t_init;",
        ]
    )
    assert tcp_out.stdout.strip() == "6"

    # Verify restart idempotency (initdb.d must not re-run)
    run_cmd(["docker", "restart", c_name])
    _wait_mysql_ready(c_name, "RootSecret#2026")
    assert _mysql_query(c_name, "SELECT COUNT(*) FROM appdb.t_init;", password="RootSecret#2026") == "6"


def test_g2_password_modes_random_empty_onetime(
    mysql80_image: str, docker_cleanup: DockerCleanup
) -> None:
    # 1. MYSQL_ALLOW_EMPTY_PASSWORD=1
    c_empty = docker_cleanup.track_container(docker_cleanup.unique("m8empty"))
    run_cmd(["docker", "run", "-d", "--name", c_empty, "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=1", mysql80_image])
    _wait_mysql_ready(c_empty, "")
    assert _mysql_query(c_empty, "SELECT 42;") == "42"

    # 2. MYSQL_RANDOM_ROOT_PASSWORD=1 (poll logs instead of fixed sleep, and verify login works)
    c_rand = docker_cleanup.track_container(docker_cleanup.unique("m8rand"))
    run_cmd(["docker", "run", "-d", "--name", c_rand, "-e", "MYSQL_RANDOM_ROOT_PASSWORD=1", mysql80_image])
    rand_pw = ""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        logs = run_cmd(["docker", "logs", c_rand])
        combined = logs.stdout + logs.stderr
        m = re.search(r"GENERATED ROOT PASSWORD:\s*(\S+)", combined)
        if m:
            rand_pw = m.group(1)
            break
        time.sleep(1.0)
    assert rand_pw != "", "Timed out waiting for GENERATED ROOT PASSWORD log line"
    _wait_mysql_ready(c_rand, rand_pw)
    assert _mysql_query(c_rand, "SELECT 77;", password=rand_pw) == "77"

    # 3. MYSQL_ONETIME_PASSWORD=1 with remote root
    c_ot = docker_cleanup.track_container(docker_cleanup.unique("m8onetime"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_ot,
            "-e",
            "MYSQL_ROOT_PASSWORD=TempPass#1",
            "-e",
            "MYSQL_ROOT_HOST=%",
            "-e",
            "MYSQL_ONETIME_PASSWORD=1",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_ot, "TempPass#1", via_socket=True)
    # Remote/TCP root login must be rejected because MYSQL_ONETIME_PASSWORD expired 'root'@'%'
    remote_try = run_cmd(
        ["docker", "exec", c_ot, "mysql", "-h", "127.0.0.1", "-uroot", "-pTempPass#1", "-e", "SELECT 1;"],
        check=False,
    )
    assert remote_try.returncode != 0
    assert "expired" in (remote_try.stdout + remote_try.stderr).lower()
    expired = _mysql_query(
        c_ot,
        "SELECT password_expired FROM mysql.user WHERE user='root' AND host='%';",
        password="TempPass#1",
    )
    assert expired == "Y"

    # 4. MYSQL_ONETIME_PASSWORD=1 with MYSQL_ROOT_HOST=localhost must emit explicit warning
    c_ot_local = docker_cleanup.track_container(docker_cleanup.unique("m8otloc"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_ot_local,
            "-e",
            "MYSQL_ROOT_PASSWORD=LocalPass#1",
            "-e",
            "MYSQL_ROOT_HOST=localhost",
            "-e",
            "MYSQL_ONETIME_PASSWORD=1",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_ot_local, "LocalPass#1", via_socket=True)
    ot_logs = run_cmd(["docker", "logs", c_ot_local])
    assert "no remote root account exists to expire" in (ot_logs.stdout + ot_logs.stderr)


def test_g3_official_mysql80_migration_and_sigkill_crash_recovery(
    mysql80_image: str, docker_cleanup: DockerCleanup
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("m8mig"))
    c_off = docker_cleanup.track_container(docker_cleanup.unique("m8official"))
    c_new = docker_cleanup.track_container(docker_cleanup.unique("m8openels"))
    run_cmd(["docker", "volume", "create", vol])

    # 1. Boot official mysql:8.0.46 and populate realistic schema & 5,000 rows
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_off,
            "-v",
            f"{vol}:/var/lib/mysql",
            "-e",
            "MYSQL_ROOT_PASSWORD=MigPass#2026",
            "mysql:8.0.46",
        ]
    )
    _wait_mysql_ready(c_off, "MigPass#2026", timeout=120)

    seed_sql = """
    CREATE DATABASE migdb CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
    USE migdb;
    CREATE TABLE orders (
      id INT AUTO_INCREMENT PRIMARY KEY,
      sku VARCHAR(64) NOT NULL,
      amount DECIMAL(10,2) NOT NULL,
      note VARCHAR(128) NOT NULL
    ) ENGINE=InnoDB;
    CREATE TABLE audit_log (id INT AUTO_INCREMENT PRIMARY KEY, order_id INT NOT NULL);
    DELIMITER //
    CREATE PROCEDURE seed_orders(IN n INT)
    BEGIN
      DECLARE i INT DEFAULT 1;
      WHILE i <= n DO
        INSERT INTO orders (sku, amount, note) VALUES (CONCAT('SKU-', i), i * 1.25, CONCAT('中文测试-', i));
        SET i = i + 1;
      END WHILE;
    END //
    CREATE TRIGGER trg_orders AFTER INSERT ON orders
    FOR EACH ROW INSERT INTO audit_log(order_id) VALUES (NEW.id);
    //
    DELIMITER ;
    CREATE VIEW v_high_orders AS SELECT id, sku, amount FROM orders WHERE amount > 5000;
    CREATE USER 'u_sha2'@'%' IDENTIFIED WITH caching_sha2_password BY 'Sha2Pass#1';
    CREATE USER 'u_native'@'%' IDENTIFIED WITH mysql_native_password BY 'NativePass#1';
    GRANT SELECT ON migdb.* TO 'u_sha2'@'%', 'u_native'@'%';
    CALL seed_orders(5000);
    """
    run_cmd(
        ["docker", "exec", "-i", c_off, "mysql", "-uroot", "-pMigPass#2026"],
        input_text=seed_sql,
    )
    checksum_before = _mysql_query(c_off, "CHECKSUM TABLE migdb.orders, migdb.audit_log;", password="MigPass#2026")
    run_cmd(["docker", "stop", c_off])

    # 2. Mount exact same volume into OpenELS MySQL 8.0
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_new,
            "-v",
            f"{vol}:/var/lib/mysql",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_new, "MigPass#2026", timeout=120)

    checksum_after = _mysql_query(c_new, "CHECKSUM TABLE migdb.orders, migdb.audit_log;", password="MigPass#2026")
    assert checksum_after == checksum_before

    # Verify view, both auth plugins, and logical dump
    assert int(_mysql_query(c_new, "SELECT COUNT(*) FROM migdb.v_high_orders;", user="u_sha2", password="Sha2Pass#1")) > 0
    assert _mysql_query(c_new, "SELECT COUNT(*) FROM migdb.orders;", user="u_native", password="NativePass#1") == "5000"
    dump = run_cmd(
        ["docker", "exec", c_new, "mysqldump", "-uroot", "-pMigPass#2026", "--routines", "--triggers", "migdb"]
    )
    assert "seed_orders" in dump.stdout and "trg_orders" in dump.stdout

    # 3. SIGKILL crash recovery test
    _mysql_query(
        c_new,
        "INSERT INTO migdb.orders (sku, amount, note) VALUES ('CRASH-TX', 99.99, 'committed-before-kill');",
        password="MigPass#2026",
    )
    run_cmd(["docker", "kill", "-s", "SIGKILL", c_new])
    run_cmd(["docker", "start", c_new])
    _wait_mysql_ready(c_new, "MigPass#2026", timeout=120)
    assert (
        _mysql_query(
            c_new,
            "SELECT COUNT(*) FROM migdb.orders WHERE sku='CRASH-TX';",
            password="MigPass#2026",
        )
        == "1"
    )


def test_g3_safety_guards_and_nonroot_user(
    mysql80_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    # 1. Refuse legacy 5.7 datadir (has mysql/user.frm, no mysql.ibd)
    d57 = tmp_path / "datadir57"
    (d57 / "mysql").mkdir(parents=True)
    (d57 / "mysql" / "user.frm").write_bytes(b"fake-57")
    p57 = run_cmd(
        ["docker", "run", "--rm", "-v", f"{d57}:/var/lib/mysql", mysql80_image],
        check=False,
    )
    assert p57.returncode != 0
    assert "OPENELS_ALLOW_LEGACY_UPGRADE" in (p57.stdout + p57.stderr)

    # 1b. Positive opt-in path: OPENELS_ALLOW_LEGACY_UPGRADE=1 bypasses the 5.7 guard
    #     and proceeds to the ownership/mysqld stage
    p57_allow = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "-e",
            "OPENELS_ALLOW_LEGACY_UPGRADE=1",
            "-v",
            f"{d57}:/var/lib/mysql",
            mysql80_image,
        ],
        check=False,
    )
    p57_out = p57_allow.stdout + p57_allow.stderr
    assert "Refusing to start automatically to protect your data" not in p57_out
    assert (
        "OPENELS_CHOWN_EXISTING_DATADIR" in p57_out
        or "Switching to dedicated user 'mysql'" in p57_out
    )

    # 2. Refuse foreign UID 27 owned datadir (Oracle Linux default)
    vol27 = docker_cleanup.track_volume(docker_cleanup.unique("m8uid27"))
    run_cmd(["docker", "volume", "create", vol27])
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol27}:/var/lib/mysql",
            mysql80_image,
            "-c",
            "mkdir -p /var/lib/mysql/mysql && touch /var/lib/mysql/mysql.ibd && chown -R 27:27 /var/lib/mysql",
        ]
    )
    p27 = run_cmd(
        ["docker", "run", "--rm", "-v", f"{vol27}:/var/lib/mysql", mysql80_image],
        check=False,
    )
    assert p27.returncode != 0
    assert "OPENELS_CHOWN_EXISTING_DATADIR" in (p27.stdout + p27.stderr)

    # 2b. Positive opt-in path: OPENELS_CHOWN_EXISTING_DATADIR=1 updates UID 27 ownership to 999
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "-e",
            "OPENELS_CHOWN_EXISTING_DATADIR=1",
            "-v",
            f"{vol27}:/var/lib/mysql",
            mysql80_image,
        ],
        check=False,
    )
    owner_uid = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol27}:/var/lib/mysql",
            mysql80_image,
            "-c",
            "stat -c '%u' /var/lib/mysql/mysql",
        ]
    ).stdout.strip()
    assert owner_uid == "999"

    # 2d. Regression test (ZCode P2-1): mysql/ owned by 999 but datadir root owned by 27 must fail with guided error
    vol_root27 = docker_cleanup.track_volume(docker_cleanup.unique("m8root27"))
    run_cmd(["docker", "volume", "create", vol_root27])
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol_root27}:/var/lib/mysql",
            mysql80_image,
            "-c",
            "mkdir -p /var/lib/mysql/mysql && touch /var/lib/mysql/mysql.ibd "
            "&& chown -R 999:999 /var/lib/mysql/mysql /var/lib/mysql/mysql.ibd && chown 27:27 /var/lib/mysql",
        ]
    )
    p_root27 = run_cmd(
        ["docker", "run", "--rm", "-v", f"{vol_root27}:/var/lib/mysql", mysql80_image],
        check=False,
    )
    assert p_root27.returncode != 0
    assert "OPENELS_CHOWN_EXISTING_DATADIR" in (p_root27.stdout + p_root27.stderr)

    # 2e. Regression test (ZCode P1-1): existing datadir (mysql/ owned by 999) with foreign UID 1000 files
    #     in both datadir top-level and mounted /var/lib/mysql-files MUST NOT have those files chowned
    vol_keep = docker_cleanup.track_volume(docker_cleanup.unique("m8keep"))
    vol_files = docker_cleanup.track_volume(docker_cleanup.unique("m8files"))
    c_keep_init = docker_cleanup.track_container(docker_cleanup.unique("m8keepinit"))
    c_keep_run = docker_cleanup.track_container(docker_cleanup.unique("m8keeprun"))
    run_cmd(["docker", "volume", "create", vol_keep])
    run_cmd(["docker", "volume", "create", vol_files])
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_keep_init,
            "-v",
            f"{vol_keep}:/var/lib/mysql",
            "-e",
            "MYSQL_ALLOW_EMPTY_PASSWORD=1",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_keep_init, "")
    run_cmd(["docker", "stop", c_keep_init])
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol_keep}:/var/lib/mysql",
            "-v",
            f"{vol_files}:/var/lib/mysql-files",
            mysql80_image,
            "-c",
            "touch /var/lib/mysql/foreign.txt /var/lib/mysql-files/export.csv "
            "&& chown 1000:1000 /var/lib/mysql/foreign.txt /var/lib/mysql-files/export.csv",
        ]
    )
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_keep_run,
            "-v",
            f"{vol_keep}:/var/lib/mysql",
            "-v",
            f"{vol_files}:/var/lib/mysql-files",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_keep_run, "")
    foreign_uids = run_cmd(
        [
            "docker",
            "exec",
            c_keep_run,
            "/bin/sh",
            "-c",
            "stat -c '%u' /var/lib/mysql/foreign.txt /var/lib/mysql-files/export.csv",
        ]
    ).stdout.strip().splitlines()
    assert foreign_uids == ["1000", "1000"], (
        f"Foreign-owned files were unexpectedly chowned without opt-in: {foreign_uids}"
    )

    # 2c. Regression test (P1-3): relative log/pid path in conf.d must NEVER chown '/' or '/etc'
    rel_conf = tmp_path / "rel_conf.d"
    rel_conf.mkdir()
    (rel_conf / "relative.cnf").write_text(
        "[mysqld]\nslow_query_log = 1\nslow_query_log_file = slow-relative.log\n",
        encoding="utf-8",
    )
    c_rel = docker_cleanup.track_container(docker_cleanup.unique("m8rel"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_rel,
            "-v",
            f"{rel_conf}:/etc/mysql/conf.d:ro",
            "-e",
            "MYSQL_ALLOW_EMPTY_PASSWORD=1",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_rel, "")
    root_uids = run_cmd(
        ["docker", "exec", c_rel, "/bin/sh", "-c", "stat -c '%u' / /etc /usr"]
    ).stdout.strip().splitlines()
    assert root_uids == ["0", "0", "0"], f"Rootfs ownership corrupted by relative conf.d path: {root_uids}"
    rel_logs = run_cmd(["docker", "logs", c_rel])
    assert "Skipping relative or unsafe directory" in (rel_logs.stdout + rel_logs.stderr)

    # 3. Non-root --user 1000:1000 execution (bind mount avoids Docker empty-volume copy-up reset)
    nr_dir = tmp_path / "datadir_nonroot"
    nr_dir.mkdir()
    c_nr = docker_cleanup.track_container(docker_cleanup.unique("m8nr"))
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{nr_dir}:/work",
            mysql80_image,
            "-c",
            "chown -R 1000:1000 /work",
        ]
    )
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_nr,
            "--user",
            "1000:1000",
            "-v",
            f"{nr_dir}:/var/lib/mysql",
            "-e",
            "MYSQL_ALLOW_EMPTY_PASSWORD=1",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_nr, "")
    assert _mysql_query(c_nr, "SELECT 1;") == "1"


def test_g4_g5_trivy_zero_cve_and_gpl_manifest(
    mysql80_image: str, repo_root: Path, tmp_path: Path
) -> None:
    if not shutil.which("trivy") or not shutil.which("syft"):
        if os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") == "1":
            pytest.fail("OPENELS_REQUIRE_SUPPLYCHAIN=1 is set, but trivy and/or syft are missing")
        pytest.skip("trivy and syft are required for G4/G5 supply-chain tests")

    trivy_out = tmp_path / "trivy_mysql.json"
    run_cmd(
        [
            "trivy",
            "image",
            "--ignore-unfixed",
            "--severity",
            "CRITICAL,HIGH",
            "--format",
            "json",
            "-o",
            str(trivy_out),
            mysql80_image,
        ],
        timeout=300,
    )
    trivy_data = json.loads(trivy_out.read_text(encoding="utf-8"))
    vulns = [
        v
        for r in trivy_data.get("Results", [])
        for v in (r.get("Vulnerabilities") or [])
    ]
    assert vulns == [], f"Expected 0 fixable CRITICAL/HIGH CVEs, found: {[(v['PkgName'], v['VulnerabilityID']) for v in vulns]}"

    syft_out = tmp_path / "syft_mysql.spdx.json"
    run_cmd(["syft", mysql80_image, "-o", f"spdx-json={syft_out}"], timeout=300)

    merged_spdx = tmp_path / "merged_mysql.spdx.json"
    vex_out = tmp_path / "mysql.openvex.json"
    gpl_out = tmp_path / "mysql.gpl-source-manifest.json"
    inspected_id = run_cmd(["docker", "inspect", "-f", "{{.Id}}", mysql80_image]).stdout.strip()
    assert re.match(r"^sha256:[0-9a-f]{64}$", inspected_id), f"Invalid docker image Id: {inspected_id!r}"
    img_digest = inspected_id

    run_cmd(
        [
            "uv",
            "run",
            "--project",
            str(repo_root / "tools"),
            "openels",
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/mysql/8.0.yaml"),
            "--image-ref",
            mysql80_image,
            "--image-digest",
            img_digest,
            "--syft-spdx",
            str(syft_out),
            "--out-spdx",
            str(merged_spdx),
            "--out-vex",
            str(vex_out),
        ]
    )
    run_cmd(
        [
            "uv",
            "run",
            "--project",
            str(repo_root / "tools"),
            "openels",
            "gpl-manifest",
            "--repo-root",
            str(repo_root),
            "--recipe",
            str(repo_root / "recipes/mysql/8.0.yaml"),
            "--image-ref",
            mysql80_image,
            "--image-digest",
            img_digest,
            "--image-local-tag",
            mysql80_image,
            "--out",
            str(gpl_out),
        ]
    )
    manifest = json.loads(gpl_out.read_text(encoding="utf-8"))
    assert manifest["gpl_lgpl_source_package_count"] >= 20
    srcs = {p["source_package"] for p in manifest["gpl_lgpl_source_packages"]}
    assert "mysql-8.0" in srcs
    assert "bash" in srcs
    # Multi-Arch LGPL library (libc6:amd64 / libc6:arm64) MUST be captured
    assert "glibc" in srcs
