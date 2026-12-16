from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from openels.models import RedisRecipe, load_recipe
from openels.sbom_vex import (
    build_gpl_source_manifest,
    inspect_image_dpkg_packages,
    merge_custom_spdx,
)
from tests.conftest import REPO_ROOT, DockerCleanup, run_cmd

pytestmark = pytest.mark.container


def _wait_redis_ready(container: str, password: str | None = None, timeout: int = 30) -> None:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        cmd = ["docker", "exec", container, "redis-cli"]
        if password:
            cmd.extend(["-a", password, "--no-auth-warning"])
        cmd.append("PING")
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode == 0 and "PONG" in p.stdout:
            return
        last_err = (p.stdout + p.stderr).strip()
        st = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
        )
        if st.stdout.strip() != "true":
            logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            raise AssertionError(f"Container {container} exited early:\n{logs.stdout}\n{logs.stderr}")
        time.sleep(0.5)
    logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
    raise AssertionError(f"Timed out waiting for Redis in {container}: {last_err}\nLogs:\n{logs.stdout}\n{logs.stderr}")


def test_g1_image_cleanliness_uid999_setpriv_bsd3_and_lts_label(redis70_image: str) -> None:
    check_script = """
    set -eu
    test "$(id -u redis)" = "999"
    test "$(id -g redis)" = "999"
    test ! -e /usr/sbin/policy-rc.d
    command -v setpriv >/dev/null
    test -f /usr/local/lib/openels/openels-guard.sh
    test -x /usr/local/bin/docker-entrypoint.sh
    test -f /usr/share/doc/openels/LICENSE.REDIS-BSD3
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    test "$REDIS_VERSION" = "7.0.15"
    test -n "$OPENELS_PACKAGE_VERSION"
    grep -q "three (3) years" /usr/share/doc/openels/SOURCE-OFFER.txt
    redis-server --version
    """
    res = run_cmd(["docker", "run", "--rm", "--entrypoint", "/bin/sh", redis70_image, "-c", check_script])
    assert "v=7.0.15" in res.stdout

    labels = json.loads(
        run_cmd(["docker", "inspect", "-f", "{{json .Config.Labels}}", redis70_image]).stdout
    )
    assert labels["org.opencontainers.image.licenses"] == "BSD-3-Clause"
    assert labels["org.openels.upstream.lts-tier"] == "best_effort"


def test_g2_crud_lua_aof_rdb_and_sigkill_crash_recovery(
    redis70_image: str, docker_cleanup: DockerCleanup
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("r70vol"))
    c1 = docker_cleanup.track_container(docker_cleanup.unique("r70-a"))
    run_cmd(["docker", "volume", "create", vol])

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c1,
            "-v",
            f"{vol}:/data",
            redis70_image,
            "--appendonly",
            "yes",
            "--appendfsync",
            "always",
        ]
    )
    _wait_redis_ready(c1)

    # Confirm PID 1 is redis-server running dropped to UID 999 via setpriv (not root; no procps needed)
    uid_out = run_cmd(
        ["docker", "exec", c1, "sh", "-c", "awk '/^Uid:/{print $2}' /proc/1/status"]
    ).stdout.strip()
    comm_out = run_cmd(["docker", "exec", c1, "cat", "/proc/1/comm"]).stdout.strip()
    assert uid_out == "999", f"Expected redis-server PID 1 UID 999, got: {uid_out!r}"
    assert comm_out == "redis-server", f"Expected PID 1 comm 'redis-server', got: {comm_out!r}"

    assert run_cmd(["docker", "exec", c1, "redis-cli", "SET", "openels:key", "stage2a-bsd3"]).stdout.strip() == "OK"
    assert run_cmd(["docker", "exec", c1, "redis-cli", "HSET", "openels:h", "ver", "7.0.15"]).stdout.strip() == "1"
    lua_out = run_cmd(
        ["docker", "exec", c1, "redis-cli", "EVAL", "return redis.call('GET', KEYS[1]) .. ':lua'", "1", "openels:key"]
    ).stdout.strip()
    assert lua_out == "stage2a-bsd3:lua"
    run_cmd(["docker", "exec", c1, "redis-cli", "SAVE"])

    # Hard SIGKILL crash recovery test
    run_cmd(["docker", "kill", "-s", "SIGKILL", c1])
    run_cmd(["docker", "rm", "-f", c1])

    c2 = docker_cleanup.track_container(docker_cleanup.unique("r70-b"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c2,
            "-v",
            f"{vol}:/data",
            redis70_image,
            "--appendonly",
            "yes",
        ]
    )
    _wait_redis_ready(c2)
    assert run_cmd(["docker", "exec", c2, "redis-cli", "GET", "openels:key"]).stdout.strip() == "stage2a-bsd3"
    assert run_cmd(["docker", "exec", c2, "redis-cli", "HGET", "openels:h", "ver"]).stdout.strip() == "7.0.15"


def test_g3_foreign_owned_data_volume_refusal_and_explicit_override(
    redis70_image: str, docker_cleanup: DockerCleanup
) -> None:
    vol = docker_cleanup.track_volume(docker_cleanup.unique("r70-foreign"))
    run_cmd(["docker", "volume", "create", vol])
    # Pre-seed a foreign-owned file (UID 1234:1234) inside /data
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/data",
            redis70_image,
            "-c",
            "printf 'legacy-sentinel' > /data/sentinel.txt && chown -R 1234:1234 /data",
        ]
    )

    # 1. Default run MUST fail closed and leave foreign ownership intact
    blocked = run_cmd(
        ["docker", "run", "--rm", "-v", f"{vol}:/data", redis70_image],
        check=False,
    )
    assert blocked.returncode != 0
    assert "Refusing blind recursive chown" in (blocked.stdout + blocked.stderr)

    owner_after_block = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{vol}:/data",
            redis70_image,
            "-c",
            "stat -c '%u:%g' /data/sentinel.txt",
        ]
    ).stdout.strip()
    assert owner_after_block == "1234:1234"

    # 2. Explicit OPENELS_CHOWN_EXISTING_DATADIR=1 override must succeed
    c_ok = docker_cleanup.track_container(docker_cleanup.unique("r70-override"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_ok,
            "-e",
            "OPENELS_CHOWN_EXISTING_DATADIR=1",
            "-v",
            f"{vol}:/data",
            redis70_image,
        ]
    )
    _wait_redis_ready(c_ok)
    new_owner = run_cmd(["docker", "exec", c_ok, "stat", "-c", "%u:%g", "/data/sentinel.txt"]).stdout.strip()
    assert new_owner == "999:999"

    # 3. Symlink as data directory (-w /bin or --dir symlink) must fail closed & NEVER chown target
    sym_blocked = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            redis70_image,
            "-c",
            "ln -s /usr/bin /tmp/symdir && docker-entrypoint.sh --dir /tmp/symdir",
        ],
        check=False,
    )
    assert sym_blocked.returncode != 0
    assert "Refusing symbolic link as managed data directory" in (sym_blocked.stdout + sym_blocked.stderr)

    # 4. Foreign-owned custom --dir must be blocked even when /data is owned by 999:999
    custom_vol = docker_cleanup.track_volume(docker_cleanup.unique("r70custom"))
    run_cmd(["docker", "volume", "create", custom_vol])
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{custom_vol}:/customdata",
            redis70_image,
            "-c",
            "echo foreign > /customdata/keep.txt && chown -R 2345:2345 /customdata",
        ]
    )
    custom_blocked = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{custom_vol}:/customdata",
            redis70_image,
            "--dir",
            "/customdata",
        ],
        check=False,
    )
    assert custom_blocked.returncode != 0
    assert "Refusing blind recursive chown" in (custom_blocked.stdout + custom_blocked.stderr)

    # 5. Symlink inside foreign-owned directory must be refused even when OPENELS_CHOWN_EXISTING_DATADIR=1
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{custom_vol}:/customdata",
            redis70_image,
            "-c",
            "ln -s /etc/passwd /customdata/evil-link",
        ]
    )
    sym_inside = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "-e",
            "OPENELS_CHOWN_EXISTING_DATADIR=1",
            "-v",
            f"{custom_vol}:/customdata",
            redis70_image,
            "--dir",
            "/customdata",
        ],
        check=False,
    )
    assert sym_inside.returncode != 0
    assert "contains a symbolic link" in (sym_inside.stdout + sym_inside.stderr)


def test_g3_custom_config_auth_and_nonroot_uid999(
    redis70_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    conf = tmp_path / "redis.conf"
    conf.write_text(
        "bind 0.0.0.0\nprotected-mode yes\nrequirepass OpenELS#Redis2026\nmaxmemory 67108864\n",
        encoding="utf-8",
    )
    c_name = docker_cleanup.track_container(docker_cleanup.unique("r70-conf"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_name,
            "--user",
            "999:999",
            "-v",
            f"{conf}:/usr/local/etc/redis/redis.conf:ro",
            redis70_image,
            "/usr/local/etc/redis/redis.conf",
        ]
    )
    _wait_redis_ready(c_name, password="OpenELS#Redis2026")
    out = run_cmd(
        [
            "docker",
            "exec",
            c_name,
            "redis-cli",
            "-a",
            "OpenELS#Redis2026",
            "--no-auth-warning",
            "CONFIG",
            "GET",
            "maxmemory",
        ]
    ).stdout
    assert "67108864" in out


def test_g5_trivy_and_syft_supply_chain(redis70_image: str, tmp_path: Path) -> None:
    require = os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") == "1"
    trivy = shutil.which("trivy")
    syft = shutil.which("syft")
    if not trivy or not syft:
        if require:
            pytest.fail("OPENELS_REQUIRE_SUPPLYCHAIN=1 but trivy or syft is missing")
        pytest.skip("trivy/syft not installed locally")

    trivy_out = run_cmd(
        [
            trivy,
            "image",
            "--quiet",
            "--scanners",
            "vuln",
            "--vuln-type",
            "os",
            "--severity",
            "CRITICAL,HIGH",
            "--ignore-unfixed",
            "--format",
            "json",
            redis70_image,
        ]
    )
    report = json.loads(trivy_out.stdout)
    vulns = [
        v
        for r in report.get("Results", [])
        for v in (r.get("Vulnerabilities") or [])
    ]
    assert vulns == [], f"Fixable CRITICAL/HIGH OS CVEs detected: {[v.get('VulnerabilityID') for v in vulns]}"

    spdx_file = tmp_path / "redis.spdx.json"
    run_cmd([syft, f"docker:{redis70_image}", "-o", f"spdx-json={spdx_file}"])
    recipe = load_recipe(REPO_ROOT / "recipes" / "redis" / "7.0.yaml")
    assert isinstance(recipe, RedisRecipe)
    merged = merge_custom_spdx(
        syft_spdx=json.loads(spdx_file.read_text(encoding="utf-8")),
        recipe=recipe,
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "b" * 64,
    )
    assert any("OpenELS redis 7.0 Compat" in a.get("comment", "") for a in merged.get("annotations", []))

    pkgs = inspect_image_dpkg_packages(redis70_image)
    manifest = build_gpl_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/redis/7.0.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "b" * 64,
        packages=pkgs,
    )
    assert manifest["gpl_lgpl_source_package_count"] > 0
    assert any(s["filename"].endswith(".dsc") for s in manifest["primary_source_archives"])
