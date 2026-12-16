from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

from openels.models import NginxRecipe, load_recipe
from openels.sbom_vex import (
    build_gpl_source_manifest,
    inspect_image_dpkg_packages,
    merge_custom_spdx,
)
from tests.conftest import REPO_ROOT, DockerCleanup, run_cmd

pytestmark = pytest.mark.container


def _wait_http_ok(url: str, container: str, timeout: int = 30) -> tuple[int, str]:
    deadline = time.monotonic() + timeout
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except Exception as exc:
            last_err = str(exc)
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
    raise AssertionError(f"Timed out waiting for {url}: {last_err}\nLogs:\n{logs.stdout}\n{logs.stderr}")


def _host_port(container: str, container_port: str) -> str:
    out = run_cmd(["docker", "port", container, container_port]).stdout.strip().splitlines()[0]
    return out.rsplit(":", 1)[-1]


def test_g1_image_cleanliness_uid101_licenses_and_pqc_label(nginx124_image: str) -> None:
    check_script = """
    set -eu
    test "$(id -u nginx)" = "101"
    test "$(id -g nginx)" = "101"
    test ! -e /usr/sbin/policy-rc.d
    test -L /var/log/nginx/access.log
    test -L /var/log/nginx/error.log
    test "$(readlink /var/log/nginx/access.log)" = "/dev/stdout"
    test "$(readlink /var/log/nginx/error.log)" = "/dev/stderr"
    test -f /usr/local/lib/openels/openels-guard.sh
    test -x /docker-entrypoint.sh
    test -x /docker-entrypoint.d/20-envsubst-on-templates.sh
    test -f /usr/share/doc/openels/LICENSE.NGINX
    test -f /usr/share/doc/openels/DOCKER-NGINX-LICENSE
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    test "$NGINX_VERSION" = "1.24.0"
    test -n "$OPENELS_PACKAGE_VERSION"
    grep -q "three (3) years" /usr/share/doc/openels/SOURCE-OFFER.txt
    nginx -v 2>&1
    """
    res = run_cmd(["docker", "run", "--rm", "--entrypoint", "/bin/sh", nginx124_image, "-c", check_script])
    assert "1.24.0" in res.stdout

    labels = json.loads(
        run_cmd(["docker", "inspect", "-f", "{{json .Config.Labels}}", nginx124_image]).stdout
    )
    assert labels["org.opencontainers.image.licenses"] == "BSD-2-Clause"
    assert "OpenSSL 3.0" in labels["org.openels.security.pqc-note"]


def test_g2_http_envsubst_template_autotune_and_sigquit(
    nginx124_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    c_name = docker_cleanup.track_container(docker_cleanup.unique("ng124"))
    tmpl_dir = tmp_path / "templates"
    tmpl_dir.mkdir()
    (tmpl_dir / "health.conf.template").write_text(
        """server {
    listen 8081;
    location /healthz {
        default_type text/plain;
        return 200 "${OPENELS_HEALTH_MSG}:${OPENELS_ENVSH_VAL}\\n";
    }
}
""",
        encoding="utf-8",
    )
    envsh = tmp_path / "05-openels-env.envsh"
    envsh.write_text("#!/bin/sh\nexport OPENELS_ENVSH_VAL=envsh-persisted\n", encoding="utf-8")
    envsh.chmod(0o755)

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_name,
            "-p",
            "127.0.0.1::80",
            "-p",
            "127.0.0.1::8081",
            "-e",
            "OPENELS_HEALTH_MSG=openels-nginx-ok",
            "-e",
            "NGINX_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE=1",
            "-v",
            f"{tmpl_dir}:/etc/nginx/templates:ro",
            "-v",
            f"{envsh}:/docker-entrypoint.d/05-openels-env.envsh:ro",
            nginx124_image,
        ]
    )

    p80 = _host_port(c_name, "80/tcp")
    p8081 = _host_port(c_name, "8081/tcp")
    st1, body1 = _wait_http_ok(f"http://127.0.0.1:{p80}/", c_name)
    assert st1 == 200 and "OpenELS Nginx 1.24 Compat" in body1

    st2, body2 = _wait_http_ok(f"http://127.0.0.1:{p8081}/healthz", c_name)
    assert st2 == 200 and body2.strip() == "openels-nginx-ok:envsh-persisted"

    # Worker processes run under UID 101 (nginx), not root
    worker_uids = run_cmd(
        ["docker", "exec", c_name, "sh", "-c", "ps -eo uid,comm | awk '$2==\"nginx\"{print $1}'"]
    ).stdout.split()
    assert "101" in worker_uids

    # Graceful SIGQUIT shutdown
    run_cmd(["docker", "stop", "--time", "15", c_name])
    exit_code = run_cmd(["docker", "inspect", "-f", "{{.State.ExitCode}}", c_name]).stdout.strip()
    assert exit_code == "0"


def test_g2_tls13_openssl3_and_nonroot_uid101(
    nginx124_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{cert_dir}:/certs",
            nginx124_image,
            "-c",
            "openssl req -x509 -newkey rsa:2048 -nodes -keyout /certs/key.pem -out /certs/cert.pem -days 1 -subj '/CN=localhost' && chmod 0644 /certs/key.pem /certs/cert.pem",
        ]
    )
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    (conf_dir / "tls.conf").write_text(
        """server {
    listen 8443 ssl http2;
    ssl_certificate /certs/cert.pem;
    ssl_certificate_key /certs/key.pem;
    ssl_protocols TLSv1.3;
    location / {
        return 200 "tls13-ok\\n";
    }
}
""",
        encoding="utf-8",
    )

    c_name = docker_cleanup.track_container(docker_cleanup.unique("ng124-nonroot"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_name,
            "--user",
            "101:101",
            "-p",
            "127.0.0.1::8443",
            "-v",
            f"{cert_dir}:/certs:ro",
            "-v",
            f"{conf_dir}:/etc/nginx/conf.d:ro",
            nginx124_image,
        ]
    )

    # Verify live TLS 1.3 handshake inside container against 127.0.0.1:8443
    deadline = time.monotonic() + 20
    tls_ok = False
    while time.monotonic() < deadline:
        p = subprocess.run(
            [
                "docker",
                "exec",
                c_name,
                "sh",
                "-c",
                "printf 'GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' | openssl s_client -connect 127.0.0.1:8443 -tls1_3 -quiet 2>/dev/null",
            ],
            capture_output=True,
            text=True,
        )
        if "tls13-ok" in p.stdout:
            tls_ok = True
            break
        time.sleep(0.5)
    if not tls_ok:
        logs = run_cmd(["docker", "logs", c_name], check=False)
        pytest.fail(f"TLS 1.3 handshake failed under non-root UID 101.\nSTDOUT:\n{logs.stdout}\nSTDERR:\n{logs.stderr}")


def test_g3_symlink_entrypoint_configmap_and_envsubst_symlink_refusal(
    nginx124_image: str, tmp_path: Path
) -> None:
    # 1. Symlink-only /docker-entrypoint.d (simulating Kubernetes ConfigMap mount) must be discovered & executed
    script_src = tmp_path / "target.envsh"
    script_src.write_text("#!/bin/sh\nexport OPENELS_CM_SYMLINK=configmap-ok\n", encoding="utf-8")
    script_src.chmod(0o755)
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{script_src}:/cm/target.envsh:ro",
            "--entrypoint",
            "/bin/sh",
            nginx124_image,
            "-c",
            "rm -rf /docker-entrypoint.d/* && ln -s /cm/target.envsh /docker-entrypoint.d/05-cm.envsh && "
            "/docker-entrypoint.sh nginx -T >/dev/null 2>&1 && "
            "sh -c 'exec /docker-entrypoint.sh nginx -v' 2>&1",
        ]
    )
    assert "Sourcing /docker-entrypoint.d/05-cm.envsh" in (res.stdout + res.stderr)

    # 2. 20-envsubst-on-templates.sh must refuse pre-existing symlink output target (fail-closed)
    blocked = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            nginx124_image,
            "-c",
            "mkdir -p /etc/nginx/templates && printf 'server { listen 8089; }\n' > /etc/nginx/templates/evil.conf.template && "
            "ln -s /tmp/should-not-overwrite /etc/nginx/conf.d/evil.conf && "
            "/docker-entrypoint.d/20-envsubst-on-templates.sh",
        ],
        check=False,
    )
    assert blocked.returncode != 0
    assert "refusing symlink output target" in (blocked.stdout + blocked.stderr)


def test_g5_trivy_and_syft_supply_chain(nginx124_image: str, tmp_path: Path) -> None:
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
            nginx124_image,
        ]
    )
    report = json.loads(trivy_out.stdout)
    vulns = [
        v
        for r in report.get("Results", [])
        for v in (r.get("Vulnerabilities") or [])
    ]
    assert vulns == [], f"Fixable CRITICAL/HIGH OS CVEs detected: {[v.get('VulnerabilityID') for v in vulns]}"

    spdx_file = tmp_path / "nginx.spdx.json"
    run_cmd([syft, f"docker:{nginx124_image}", "-o", f"spdx-json={spdx_file}"])
    recipe = load_recipe(REPO_ROOT / "recipes" / "nginx" / "1.24.yaml")
    assert isinstance(recipe, NginxRecipe)
    merged = merge_custom_spdx(
        syft_spdx=json.loads(spdx_file.read_text(encoding="utf-8")),
        recipe=recipe,
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "a" * 64,
    )
    assert any("OpenELS nginx 1.24 Compat" in a.get("comment", "") for a in merged.get("annotations", []))

    pkgs = inspect_image_dpkg_packages(nginx124_image)
    manifest = build_gpl_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/nginx/1.24.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "a" * 64,
        packages=pkgs,
    )
    assert manifest["gpl_lgpl_source_package_count"] > 0
    assert any(s["filename"].endswith(".dsc") for s in manifest["primary_source_archives"])
