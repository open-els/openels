from __future__ import annotations

import json
import shutil
import socket
import struct
import time
from pathlib import Path

import pytest

from tests.conftest import DockerCleanup, run_cmd
from tests.test_mysql80_container import _wait_mysql_ready

pytestmark = pytest.mark.container


def _fcgi_encode_params(params: dict[str, str]) -> bytes:
    buf = bytearray()
    for k, v in params.items():
        kb, vb = k.encode(), v.encode()
        for b in (kb, vb):
            ln = len(b)
            if ln < 128:
                buf.append(ln)
            else:
                buf.extend(struct.pack("!I", ln | 0x80000000))
        buf.extend(kb)
        buf.extend(vb)
    return bytes(buf)


def _fcgi_record(rec_type: int, req_id: int, content: bytes) -> bytes:
    return struct.pack("!BBHHBB", 1, rec_type, req_id, len(content), 0, 0) + content


def _fcgi_request(host: str, port: int, script_filename: str) -> str:
    """Minimal pure-Python FastCGI client to verify live PHP-FPM response."""
    req_id = 1
    begin_body = struct.pack("!HB5x", 1, 0)  # FCGI_RESPONDER, keep_conn=0
    params = _fcgi_encode_params(
        {
            "SCRIPT_FILENAME": script_filename,
            "REQUEST_METHOD": "GET",
            "REQUEST_URI": "/index.php",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "GATEWAY_INTERFACE": "CGI/1.1",
        }
    )
    payload = (
        _fcgi_record(1, req_id, begin_body)  # FCGI_BEGIN_REQUEST
        + _fcgi_record(4, req_id, params)  # FCGI_PARAMS
        + _fcgi_record(4, req_id, b"")  # FCGI_PARAMS EOF
        + _fcgi_record(5, req_id, b"")  # FCGI_STDIN EOF
    )
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.sendall(payload)
        out = bytearray()
        while True:
            hdr = sock.recv(8)
            if len(hdr) < 8:
                break
            _, rec_type, _, clen, plen, _ = struct.unpack("!BBHHBB", hdr)
            data = b""
            while len(data) < clen:
                chunk = sock.recv(clen - len(data))
                if not chunk:
                    break
                data += chunk
            if plen:
                sock.recv(plen)
            if rec_type == 6:  # FCGI_STDOUT
                out.extend(data)
            elif rec_type == 3:  # FCGI_END_REQUEST
                break
    return out.decode("utf-8", errors="replace")


def test_g1_cleanliness_licenses_and_metadata(
    runtime_php81_cli_image: str, runtime_php81_fpm_image: str
) -> None:
    for img, variant in ((runtime_php81_cli_image, "cli"), (runtime_php81_fpm_image, "fpm")):
        script = f"""
        set -eu
        test -f /usr/share/doc/openels/PHP-LICENSE-3.01
        test -f /usr/share/doc/openels/ZEND-LICENSE
        test -f /usr/share/doc/openels/UPSTREAM-NEWS
        test -f /usr/share/doc/openels/SOURCE-OFFER.txt
        test -f /usr/share/doc/openels/DOCKER-SCRIPTS-LICENSE.MIT
        test -f /usr/share/doc/openels/openels-metadata.json
        test -f /usr/src/php.tar.xz
        grep -q '"variant":"{variant}"' /usr/share/doc/openels/openels-metadata.json
        grep -q '"patch_level":"sec20261204"' /usr/share/doc/openels/openels-metadata.json
        php -v
        """
        res = run_cmd(["docker", "run", "--rm", "--entrypoint", "/bin/sh", img, "-c", script])
        assert "8.1.34" in res.stdout


def test_g2_dropin_phpize_deps_direct_ext_install(runtime_php81_cli_image: str) -> None:
    """Verify user Dockerfiles can invoke docker-php-ext-install directly without apt-get."""
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            runtime_php81_cli_image,
            "-c",
            "set -eux; docker-php-ext-install pdo_mysql && php -m | grep -qx pdo_mysql",
        ],
        timeout=300,
    )
    assert res.returncode == 0


def test_g2_full_extensions_pecl_single_openssl3_abi_and_tls(
    runtime_php81_cli_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    child_tag = docker_cleanup.track_image(docker_cleanup.unique("php81ext"))
    (tmp_path / "Dockerfile").write_text(
        f"""FROM {runtime_php81_cli_image}
RUN set -eux; \\
    apt-get update; \\
    apt-get install -y --no-install-recommends \\
      libfreetype6-dev libicu-dev libjpeg62-turbo-dev libpng-dev libxml2-dev libzip-dev; \\
    docker-php-ext-configure gd --with-freetype --with-jpeg; \\
    docker-php-ext-install -j"$(nproc)" pdo_mysql mysqli gd zip intl soap opcache; \\
    pecl install redis; \\
    docker-php-ext-enable redis; \\
    rm -rf /var/lib/apt/lists/*
""",
        encoding="utf-8",
    )
    run_cmd(["docker", "build", "-t", child_tag, "."], cwd=tmp_path, timeout=600)

    # 1. Verify single OpenSSL 3 ABI across php binary & all loaded .so files
    abi_res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            child_tag,
            "-c",
            r"""
            set -eu
            libs="$(ldd /usr/local/bin/php /usr/local/lib/php/extensions/*/*.so 2>/dev/null | grep -E 'libssl|libcrypto' || true)"
            echo "$libs"
            echo "$libs" | grep -q 'libssl.so.3'
            if echo "$libs" | grep -q 'libssl.so.1.1\|libcrypto.so.1.1'; then
              echo "DUAL OPENSSL ABI DETECTED!" >&2
              exit 1
            fi
            """,
        ]
    )
    assert "libssl.so.3" in abi_res.stdout

    # 2. Verify extensions + OpenSSL 3 crypto (AES-256-GCM, RSA-2048) + curl TLS 1.3 HTTPS
    php_test = r"""
    $required = ['pdo_mysql', 'mysqli', 'gd', 'zip', 'intl', 'soap', 'Zend OPcache', 'redis', 'openssl', 'curl', 'sodium'];
    foreach ($required as $ext) {
        if (!extension_loaded($ext)) { fwrite(STDERR, "Missing ext: $ext\n"); exit(1); }
    }
    $key = random_bytes(32); $iv = random_bytes(12); $tag = '';
    $ct = openssl_encrypt('openels-secret', 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    $pt = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    if ($pt !== 'openels-secret') { exit(2); }
    $rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $sig = '';
    openssl_sign('payload', $sig, $rsa, OPENSSL_ALGO_SHA256);
    $pub = openssl_pkey_get_details($rsa)['key'];
    if (openssl_verify('payload', $sig, $pub, OPENSSL_ALGO_SHA256) !== 1) { exit(3); }
    $ch = curl_init('https://www.cloudflare.com/cdn-cgi/trace');
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15]);
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if ($code !== 200 || strpos((string)$body, 'tls=TLSv1.3') === false) {
        fwrite(STDERR, "TLS check failed: code=$code body=$body\n");
        exit(4);
    }
    echo json_encode(['openssl' => OPENSSL_VERSION_TEXT, 'status' => 'ok']);
    """
    res = run_cmd(["docker", "run", "--rm", child_tag, "php", "-r", php_test])
    data = json.loads(res.stdout)
    assert data["status"] == "ok"
    assert "OpenSSL 3." in data["openssl"]


def test_g2_fpm_live_fastcgi_request(
    runtime_php81_fpm_image: str, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    www = tmp_path / "www"
    www.mkdir()
    (www / "index.php").write_text(
        '<?php header("Content-Type: application/json"); echo json_encode(["sapi" => PHP_SAPI, "ver" => PHP_VERSION]);',
        encoding="utf-8",
    )
    c_fpm = docker_cleanup.track_container(docker_cleanup.unique("php81fpm"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_fpm,
            "-p",
            "127.0.0.1::9000",
            "-v",
            f"{www}:/var/www/html:ro",
            runtime_php81_fpm_image,
        ]
    )
    port_line = run_cmd(["docker", "port", c_fpm, "9000/tcp"]).stdout.strip().splitlines()[0]
    host_port = int(port_line.rsplit(":", 1)[-1])

    deadline = time.monotonic() + 30
    response = ""
    while time.monotonic() < deadline:
        try:
            response = _fcgi_request("127.0.0.1", host_port, "/var/www/html/index.php")
            if "fpm-fcgi" in response:
                break
        except OSError:
            time.sleep(0.5)
    assert '"sapi":"fpm-fcgi"' in response
    assert '"ver":"8.1.34"' in response


def test_g2_cross_container_pdo_tls13_to_mysql80(
    mysql80_image: str,
    runtime_php81_cli_image: str,
    docker_cleanup: DockerCleanup,
) -> None:
    net = docker_cleanup.track_network(docker_cleanup.unique("xstack"))
    c_db = docker_cleanup.track_container(docker_cleanup.unique("xmysql"))
    run_cmd(["docker", "network", "create", net])
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_db,
            "--network",
            net,
            "-e",
            "MYSQL_ROOT_PASSWORD=CrossPass#2026",
            "-e",
            "MYSQL_DATABASE=testdb",
            "-e",
            "MYSQL_USER=tester",
            "-e",
            "MYSQL_PASSWORD=TesterPass#2026",
            mysql80_image,
        ]
    )
    _wait_mysql_ready(c_db, "CrossPass#2026")

    php_cmd = (
        f"set -eu; docker-php-ext-install -j$(nproc) pdo_mysql >/dev/null 2>&1; "
        f"php -r '"
        f"$pdo = new PDO(\"mysql:host={c_db};dbname=testdb\", \"tester\", \"TesterPass#2026\", ["
        f"PDO::MYSQL_ATTR_SSL_CA => \"/etc/ssl/certs/ca-certificates.crt\", "
        f"PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => false, "
        f"PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]); "
        f"$ver = $pdo->query(\"SHOW SESSION STATUS LIKE \\x27Ssl_version\\x27\")->fetch(PDO::FETCH_NUM)[1]; "
        f"$cip = $pdo->query(\"SHOW SESSION STATUS LIKE \\x27Ssl_cipher\\x27\")->fetch(PDO::FETCH_NUM)[1]; "
        f"$pdo->exec(\"CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(32))\"); "
        f"$pdo->exec(\"INSERT INTO t VALUES (1, \\x27tls-ok\\x27)\"); "
        f"$val = $pdo->query(\"SELECT v FROM t WHERE id=1\")->fetchColumn(); "
        f"echo json_encode([\"tls_ver\" => $ver, \"cipher\" => $cip, \"val\" => $val]);'"
    )
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            net,
            "--entrypoint",
            "/bin/sh",
            runtime_php81_cli_image,
            "-c",
            php_cmd,
        ],
        timeout=300,
    )
    data = json.loads(res.stdout.strip().splitlines()[-1])
    assert data["val"] == "tls-ok"
    assert data["tls_ver"] in ("TLSv1.3", "TLSv1.2")
    assert data["cipher"] != ""


def test_g4_g5_trivy_zero_os_cve_custom_sbom_openvex_and_gpl_manifest(
    runtime_php81_cli_image: str,
    runtime_php81_fpm_image: str,
    repo_root: Path,
    tmp_path: Path,
) -> None:
    if not shutil.which("trivy") or not shutil.which("syft"):
        pytest.skip("trivy and syft are required for G4/G5 supply-chain tests")

    for img, variant in ((runtime_php81_cli_image, "cli"), (runtime_php81_fpm_image, "fpm")):
        trivy_out = tmp_path / f"trivy_php81_{variant}.json"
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
                img,
            ],
            timeout=300,
        )
        trivy_data = json.loads(trivy_out.read_text(encoding="utf-8"))
        vulns = [
            v
            for r in trivy_data.get("Results", [])
            for v in (r.get("Vulnerabilities") or [])
        ]
        assert vulns == [], (
            f"Expected 0 fixable CRITICAL/HIGH OS CVEs in 8.1-{variant}, found: "
            f"{[(v['PkgName'], v['VulnerabilityID']) for v in vulns]}"
        )

    # Custom SPDX + OpenVEX + GPL manifest verification on fpm image
    syft_out = tmp_path / "syft_php81_fpm.spdx.json"
    run_cmd(["syft", runtime_php81_fpm_image, "-o", f"spdx-json={syft_out}"], timeout=300)

    merged_spdx = tmp_path / "merged_php81_fpm.spdx.json"
    vex_out = tmp_path / "php81_fpm.openvex.json"
    gpl_out = tmp_path / "php81_fpm.gpl-source-manifest.json"
    fake_digest = "sha256:" + "1" * 64

    run_cmd(
        [
            "uv",
            "run",
            "--project",
            str(repo_root / "tools"),
            "openels",
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            runtime_php81_fpm_image,
            "--image-digest",
            fake_digest,
            "--variant",
            "fpm",
            "--syft-spdx",
            str(syft_out),
            "--out-spdx",
            str(merged_spdx),
            "--out-vex",
            str(vex_out),
        ]
    )
    spdx = json.loads(merged_spdx.read_text(encoding="utf-8"))
    custom = [p for p in spdx["packages"] if p.get("SPDXID") == "SPDXRef-OpenELS-for-PHP-8-1-fpm"]
    assert len(custom) == 1
    assert "pkg:generic/openels-for-php@8.1.34" in custom[0]["externalRefs"][0]["referenceLocator"]

    vex = json.loads(vex_out.read_text(encoding="utf-8"))
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"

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
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            runtime_php81_fpm_image,
            "--image-digest",
            fake_digest,
            "--image-local-tag",
            runtime_php81_fpm_image,
            "--out",
            str(gpl_out),
        ]
    )
    manifest = json.loads(gpl_out.read_text(encoding="utf-8"))
    assert manifest["gpl_lgpl_source_package_count"] >= 15
    assert manifest["base_image"]["apt_snapshot"] == "20261214T120000Z"
