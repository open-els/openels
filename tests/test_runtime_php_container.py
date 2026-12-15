from __future__ import annotations

import json
import os
import re
import shutil
import socket
import struct
import time
import urllib.request
from pathlib import Path

import pytest

from openels.models import RuntimePhpRecipe, load_recipe
from tests.conftest import REPO_ROOT, DockerCleanup, run_cmd
from tests.test_mysql80_container import _wait_mysql_ready

pytestmark = pytest.mark.container


def _selected_series() -> list[str]:
    raw = os.environ.get("OPENELS_PHP_SERIES", "").strip()
    if raw:
        return [s.strip() for s in raw.split(",") if s.strip()]
    return ["7.4", "8.0", "8.1"]


def _selected_variants() -> list[str]:
    raw = os.environ.get("OPENELS_PHP_VARIANTS", "").strip()
    if raw:
        return [v.strip() for v in raw.split(",") if v.strip()]
    return ["cli", "fpm", "apache"]


SERIES_LIST = _selected_series()
VARIANTS_LIST = _selected_variants()
SERIES_VARIANT_PAIRS = [(s, v) for s in SERIES_LIST for v in VARIANTS_LIST]


def _load_php_recipe(series: str) -> RuntimePhpRecipe:
    r = load_recipe(REPO_ROOT / "recipes" / "runtime-php" / f"{series}.yaml")
    assert isinstance(r, RuntimePhpRecipe)
    return r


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
    begin_body = struct.pack("!HB5x", 1, 0)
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
        _fcgi_record(1, req_id, begin_body)
        + _fcgi_record(4, req_id, params)
        + _fcgi_record(4, req_id, b"")
        + _fcgi_record(5, req_id, b"")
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
            if rec_type == 6:
                out.extend(data)
            elif rec_type == 3:
                break
    return out.decode("utf-8", errors="replace")


@pytest.mark.parametrize("series,variant", SERIES_VARIANT_PAIRS)
def test_g1_cleanliness_licenses_and_metadata(series: str, variant: str, php_image_resolver) -> None:
    recipe = _load_php_recipe(series)
    img = php_image_resolver(series, variant)
    patch_manifest_check = (
        "test -f /usr/share/doc/openels/PATCH-MANIFEST.json"
        if recipe.upstream.extra_patches
        else "true"
    )
    script = f"""
    set -eu
    test -f /usr/share/doc/openels/PHP-LICENSE-3.01
    test -f /usr/share/doc/openels/ZEND-LICENSE
    test -f /usr/share/doc/openels/UPSTREAM-NEWS
    test -f /usr/share/doc/openels/SOURCE-OFFER.txt
    grep -q "This product includes PHP software" /usr/share/doc/openels/SOURCE-OFFER.txt
    test -f /usr/share/doc/openels/DOCKER-SCRIPTS-LICENSE.MIT
    test -f /usr/share/doc/openels/openels-metadata.json
    test -f /usr/src/php.tar.xz
    {patch_manifest_check}
    grep -q '"series":"{series}"' /usr/share/doc/openels/openels-metadata.json
    grep -q '"variant":"{variant}"' /usr/share/doc/openels/openels-metadata.json
    grep -q '"patch_level":"{recipe.upstream.patch_level}"' /usr/share/doc/openels/openels-metadata.json
    php -v
    """
    res = run_cmd(["docker", "run", "--rm", "--entrypoint", "/bin/sh", img, "-c", script])
    assert recipe.upstream.upstream_base_version in res.stdout


@pytest.mark.parametrize("series", SERIES_LIST)
def test_g2_dropin_phpize_deps_direct_ext_install(series: str, php_image_resolver) -> None:
    if "cli" not in VARIANTS_LIST:
        pytest.skip("cli variant excluded via OPENELS_PHP_VARIANTS")
    img = php_image_resolver(series, "cli")
    res = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            img,
            "-c",
            "set -eux; docker-php-ext-install pdo_mysql && php -m | grep -qx pdo_mysql",
        ],
        timeout=300,
    )
    assert res.returncode == 0


@pytest.mark.parametrize("series", SERIES_LIST)
def test_g2_full_extensions_pecl_single_openssl3_abi_and_tls(
    series: str, php_image_resolver, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    if "cli" not in VARIANTS_LIST:
        pytest.skip("cli variant excluded via OPENELS_PHP_VARIANTS")
    img = php_image_resolver(series, "cli")
    pecl_redis = "redis-6.0.2" if series == "7.4" else "redis-6.3.0"
    child_tag = docker_cleanup.track_image(docker_cleanup.unique(f"php{series.replace('.', '')}ext"))
    build_dir = tmp_path / f"ext-{series}"
    build_dir.mkdir()
    (build_dir / "Dockerfile").write_text(
        f"""FROM {img}
RUN set -eux; \\
    apt-get update; \\
    apt-get install -y --no-install-recommends \\
      libfreetype6-dev libicu-dev libjpeg62-turbo-dev libpng-dev libxml2-dev libzip-dev; \\
    docker-php-ext-configure gd --with-freetype --with-jpeg; \\
    docker-php-ext-install -j"$(nproc)" pdo_mysql mysqli gd zip intl soap opcache; \\
    pecl install {pecl_redis}; \\
    docker-php-ext-enable redis; \\
    rm -rf /var/lib/apt/lists/*
""",
        encoding="utf-8",
    )
    run_cmd(["docker", "build", "-t", child_tag, "."], cwd=build_dir, timeout=600)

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
            libs="$(ldd /usr/local/bin/php /usr/local/bin/phpdbg /usr/local/lib/libphp*.so /usr/local/lib/php/extensions/*/*.so 2>/dev/null | grep -E 'libssl|libcrypto' || true)"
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

    # 2. Verify extensions + expanded OpenSSL 3 crypto matrix (AES-256-GCM, RSA-2048 export/sign,
    #    CSR/X.509 sign & parse, ECDSA P-256 sign/verify, curl TLS 1.3 HTTPS) with zero segfaults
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
    $pem = '';
    if (!openssl_pkey_export($rsa, $pem) || strpos($pem, 'BEGIN PRIVATE KEY') === false) { exit(30); }
    $sig = '';
    openssl_sign('payload', $sig, $rsa, OPENSSL_ALGO_SHA256);
    $pub = openssl_pkey_get_details($rsa)['key'];
    if (openssl_verify('payload', $sig, $pub, OPENSSL_ALGO_SHA256) !== 1) { exit(3); }
    $csr = openssl_csr_new(['commonName' => 'openels.test'], $rsa);
    $x509 = openssl_csr_sign($csr, null, $rsa, 7);
    $parsed = openssl_x509_parse($x509);
    if (($parsed['subject']['CN'] ?? '') !== 'openels.test') { exit(31); }
    $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $ecSig = '';
    if (!openssl_sign('ec-payload', $ecSig, $ec, OPENSSL_ALGO_SHA256)) { exit(32); }
    $ecDetails = openssl_pkey_get_details($ec);
    $ecPub = $ecDetails['key'] ?? '';
    $ecHasRawD = isset($ecDetails['ec']['d']) && strlen((string)$ecDetails['ec']['d']) > 0;
    if ($ecPub === '' || openssl_verify('ec-payload', $ecSig, $ecPub, OPENSSL_ALGO_SHA256) !== 1) { exit(33); }
    $ch = curl_init('https://www.cloudflare.com/cdn-cgi/trace');
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15]);
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if ($code !== 200 || strpos((string)$body, 'tls=TLSv1.3') === false) {
        fwrite(STDERR, "TLS check failed: code=$code body=$body\n");
        exit(4);
    }
    echo json_encode(['openssl' => OPENSSL_VERSION_TEXT, 'status' => 'ok', 'cn' => $parsed['subject']['CN'], 'ec_has_raw_d' => $ecHasRawD]);
    """
    res = run_cmd(["docker", "run", "--rm", child_tag, "php", "-r", php_test])
    data = json.loads(res.stdout)
    assert data["status"] == "ok"
    assert "OpenSSL 3." in data["openssl"]
    recipe = _load_php_recipe(series)
    if recipe.upstream.openssl3_native:
        assert data["ec_has_raw_d"] is True
    else:
        assert data["ec_has_raw_d"] is False


@pytest.mark.parametrize("series", SERIES_LIST)
def test_g2_fpm_live_fastcgi_request(
    series: str, php_image_resolver, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    if "fpm" not in VARIANTS_LIST:
        pytest.skip("fpm variant excluded via OPENELS_PHP_VARIANTS")
    recipe = _load_php_recipe(series)
    img = php_image_resolver(series, "fpm")

    www = tmp_path / f"www-fpm-{series}"
    www.mkdir()
    (www / "index.php").write_text(
        '<?php header("Content-Type: application/json"); echo json_encode(["sapi" => PHP_SAPI, "ver" => PHP_VERSION]);',
        encoding="utf-8",
    )
    c_fpm = docker_cleanup.track_container(docker_cleanup.unique(f"php{series.replace('.', '')}fpm"))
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
            img,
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
    assert f'"ver":"{recipe.upstream.upstream_base_version}"' in response


@pytest.mark.parametrize("series", SERIES_LIST)
def test_g2_apache_mpm_prefork_single_abi_and_live_http(
    series: str, php_image_resolver, docker_cleanup: DockerCleanup, tmp_path: Path
) -> None:
    if "apache" not in VARIANTS_LIST:
        pytest.skip("apache variant excluded via OPENELS_PHP_VARIANTS")
    recipe = _load_php_recipe(series)
    img = php_image_resolver(series, "apache")

    # 1. Verify mpm_prefork + mod_php loaded & single OpenSSL 3 ABI on libphp*.so
    mod_check = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            img,
            "-c",
            r"""
            set -eu
            test "$(stat -c '%a' /var/www/html)" = "755"
            apache2ctl -M 2>&1 | grep -q 'mpm_prefork'
            apache2ctl -M 2>&1 | grep -qE 'php7?_module'
            libs="$(ldd /usr/lib/apache2/modules/libphp*.so /usr/local/bin/php 2>/dev/null | grep -E 'libssl|libcrypto' || true)"
            echo "$libs" | grep -q 'libssl.so.3'
            if echo "$libs" | grep -q 'libssl.so.1.1\|libcrypto.so.1.1'; then
              echo "DUAL OPENSSL ABI DETECTED IN APACHE MOD_PHP!" >&2
              exit 1
            fi
            """,
        ]
    )
    assert mod_check.returncode == 0

    # 2. Live HTTP 200 test serving PHP via Apache2
    www = tmp_path / f"www-apache-{series}"
    www.mkdir()
    (www / "index.php").write_text(
        '<?php header("Content-Type: application/json"); '
        'echo json_encode(["sapi" => PHP_SAPI, "ver" => PHP_VERSION, "openssl" => OPENSSL_VERSION_TEXT]);',
        encoding="utf-8",
    )
    c_ap = docker_cleanup.track_container(docker_cleanup.unique(f"php{series.replace('.', '')}apache"))
    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_ap,
            "-p",
            "127.0.0.1::80",
            "-v",
            f"{www}:/var/www/html:ro",
            img,
        ]
    )
    port_line = run_cmd(["docker", "port", c_ap, "80/tcp"]).stdout.strip().splitlines()[0]
    host_port = int(port_line.rsplit(":", 1)[-1])

    deadline = time.monotonic() + 30
    body = ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{host_port}/index.php", timeout=5) as resp:
                if resp.status == 200:
                    body = resp.read().decode("utf-8")
                    break
        except Exception:
            time.sleep(0.5)
    assert body != "", "Apache failed to respond HTTP 200 in time"
    payload = json.loads(body)
    assert payload["sapi"] == "apache2handler"
    assert payload["ver"] == recipe.upstream.upstream_base_version
    assert "OpenSSL 3." in payload["openssl"]


@pytest.mark.parametrize("series", SERIES_LIST)
def test_g2_cross_container_pdo_tls13_to_mysql80(
    series: str,
    mysql80_image: str,
    php_image_resolver,
    docker_cleanup: DockerCleanup,
    tmp_path: Path,
) -> None:
    if "cli" not in VARIANTS_LIST:
        pytest.skip("cli variant excluded via OPENELS_PHP_VARIANTS")
    img = php_image_resolver(series, "cli")

    net = docker_cleanup.track_network(docker_cleanup.unique("xstack"))
    c_db = docker_cleanup.track_container(docker_cleanup.unique("xmysql"))
    run_cmd(["docker", "network", "create", net])

    # Generate ephemeral CA + server certificate with SAN=DNS:<c_db> so PDO verifies full TLS chain & hostname
    certs_dir = tmp_path / f"tls-{series}"
    certs_dir.mkdir()
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            "-v",
            f"{certs_dir}:/certs",
            mysql80_image,
            "-c",
            f"""
            set -eu
            openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
              -keyout /certs/ca-key.pem -out /certs/ca.pem -subj "/CN=openels-test-ca"
            openssl req -newkey rsa:2048 -nodes \
              -keyout /certs/server-key.pem -out /certs/server.csr -subj "/CN={c_db}"
            printf 'subjectAltName=DNS:%s\n' "{c_db}" > /certs/ext.cnf
            openssl x509 -req -in /certs/server.csr -CA /certs/ca.pem -CAkey /certs/ca-key.pem \
              -CAcreateserial -out /certs/server-cert.pem -days 2 -extfile /certs/ext.cnf
            chmod 644 /certs/ca.pem /certs/server-cert.pem
            chown 999:999 /certs/server-key.pem
            chmod 600 /certs/server-key.pem
            """,
        ]
    )

    run_cmd(
        [
            "docker",
            "run",
            "-d",
            "--name",
            c_db,
            "--network",
            net,
            "-v",
            f"{certs_dir}:/etc/mysql/tls:ro",
            "-e",
            "MYSQL_ROOT_PASSWORD=CrossPass#2026",
            "-e",
            "MYSQL_DATABASE=testdb",
            "-e",
            "MYSQL_USER=tester",
            "-e",
            "MYSQL_PASSWORD=TesterPass#2026",
            mysql80_image,
            "--ssl-ca=/etc/mysql/tls/ca.pem",
            "--ssl-cert=/etc/mysql/tls/server-cert.pem",
            "--ssl-key=/etc/mysql/tls/server-key.pem",
            "--require-secure-transport=ON",
        ]
    )
    _wait_mysql_ready(c_db, "CrossPass#2026")

    php_cmd = (
        f"set -eu; docker-php-ext-install -j$(nproc) pdo_mysql >/dev/null 2>&1; "
        f"php -r '"
        f"$pdo = new PDO(\"mysql:host={c_db};dbname=testdb\", \"tester\", \"TesterPass#2026\", ["
        f"PDO::MYSQL_ATTR_SSL_CA => \"/tls/ca.pem\", "
        f"PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true, "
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
            "-v",
            f"{certs_dir}:/tls:ro",
            "--entrypoint",
            "/bin/sh",
            img,
            "-c",
            php_cmd,
        ],
        timeout=300,
    )
    data = json.loads(res.stdout.strip().splitlines()[-1])
    assert data["val"] == "tls-ok"
    assert data["tls_ver"] == "TLSv1.3"
    assert data["cipher"] != ""


@pytest.mark.parametrize("series,variant", SERIES_VARIANT_PAIRS)
def test_g4_g5_trivy_zero_os_cve_custom_sbom_openvex_and_gpl_manifest(
    series: str,
    variant: str,
    php_image_resolver,
    repo_root: Path,
    tmp_path: Path,
) -> None:
    if not shutil.which("trivy") or not shutil.which("syft"):
        if os.environ.get("OPENELS_REQUIRE_SUPPLYCHAIN") == "1":
            pytest.fail("OPENELS_REQUIRE_SUPPLYCHAIN=1 is set, but trivy and/or syft are missing")
        pytest.skip("trivy and syft are required for G4/G5 supply-chain tests")

    recipe = _load_php_recipe(series)
    img = php_image_resolver(series, variant)
    slug = f"{series.replace('.', '_')}_{variant}"

    trivy_out = tmp_path / f"trivy_php_{slug}.json"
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
        f"Expected 0 fixable CRITICAL/HIGH OS CVEs in {series}-{variant}, found: "
        f"{[(v['PkgName'], v['VulnerabilityID']) for v in vulns]}"
    )

    syft_out = tmp_path / f"syft_php_{slug}.spdx.json"
    run_cmd(["syft", img, "-o", f"spdx-json={syft_out}"], timeout=300)

    merged_spdx = tmp_path / f"merged_php_{slug}.spdx.json"
    vex_out = tmp_path / f"php_{slug}.openvex.json"
    gpl_out = tmp_path / f"php_{slug}.gpl-source-manifest.json"
    inspected_id = run_cmd(["docker", "inspect", "-f", "{{.Id}}", img]).stdout.strip()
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
            str(repo_root / f"recipes/runtime-php/{series}.yaml"),
            "--image-ref",
            img,
            "--image-digest",
            img_digest,
            "--variant",
            variant,
            "--syft-spdx",
            str(syft_out),
            "--out-spdx",
            str(merged_spdx),
            "--out-vex",
            str(vex_out),
        ]
    )
    spdx = json.loads(merged_spdx.read_text(encoding="utf-8"))
    expected_spdx_id = f"SPDXRef-OpenELS-{recipe.image_repo}-{series.replace('.', '-')}-{variant}"
    assert expected_spdx_id in spdx["documentDescribes"]
    custom = [p for p in spdx["packages"] if p.get("SPDXID") == expected_spdx_id]
    assert len(custom) == 1
    assert (
        f"pkg:generic/{recipe.image_repo}@{recipe.upstream.upstream_base_version}"
        in custom[0]["externalRefs"][0]["referenceLocator"]
    )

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
            str(repo_root / f"recipes/runtime-php/{series}.yaml"),
            "--image-ref",
            img,
            "--image-digest",
            img_digest,
            "--image-local-tag",
            img,
            "--out",
            str(gpl_out),
        ]
    )
    manifest = json.loads(gpl_out.read_text(encoding="utf-8"))
    assert manifest["gpl_lgpl_source_package_count"] >= 15
    assert manifest["base_image"]["apt_snapshot"] == recipe.base_image.apt_snapshot
    srcs = {p["source_package"] for p in manifest["gpl_lgpl_source_packages"]}
    # Multi-Arch LGPL library (libc6:amd64 / libc6:arm64) MUST be captured
    assert "glibc" in srcs
