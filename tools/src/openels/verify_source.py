from __future__ import annotations

import gzip
import hashlib
import json
import lzma
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from openels.models import (
    ALLOWED_ALMALINUX_REPO_HOSTS,
    ALLOWED_DEBIAN_SOURCE_HOSTS,
    ALLOWED_UBUNTU_SOURCE_HOSTS,
    SAFE_TAG_RE,
    SHA256_HEX_RE,
    MysqlRecipe,
    NginxRecipe,
    PostgresRecipe,
    RedisRecipe,
    atomic_write_text,
    validate_strict_https_url,
)
from openels.rpm_utils import (
    RpmRepoPackage,
    decompress_bounded,
    parse_primary_xml,
    parse_repomd_xml,
)

DSC_SHA256_LINE_RE = re.compile(r"^\s+([0-9a-f]{64})\s+(\d+)\s+(\S+)\s*$")
DEFAULT_UBUNTU_KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
DEFAULT_DEBIAN_KEYRING = Path("/usr/share/keyrings/debian-archive-keyring.gpg")
MAX_SAFE_REDIRECTS = 5


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_dsc_metadata(dsc_text: str) -> dict[str, str]:
    """Extract top-level scalar headers (e.g. Source, Version) from a Debian .dsc file."""
    meta: dict[str, str] = {}
    for line in dsc_text.splitlines():
        if line.startswith("-----BEGIN PGP SIGNATURE-----"):
            break
        if ":" in line and not line.startswith(" ") and not line.startswith("-----"):
            key, val = line.split(":", 1)
            key = key.strip()
            if key in ("Source", "Version", "Format") and key not in meta:
                meta[key] = val.strip()
    return meta


def parse_dsc_sha256_checksums(dsc_text: str) -> dict[str, tuple[str, int]]:
    """Extract {filename: (sha256_hex, size_bytes)} from Debian .dsc Checksums-Sha256 section."""
    checksums: dict[str, tuple[str, int]] = {}
    in_section = False
    for line in dsc_text.splitlines():
        if line.startswith("Checksums-Sha256:"):
            in_section = True
            continue
        if in_section:
            if not line.startswith(" "):
                break
            m = DSC_SHA256_LINE_RE.match(line)
            if m:
                digest, size_str, filename = m.groups()
                checksums[filename] = (digest, int(size_str))
    return checksums


def parse_inrelease_sha256(inrelease_text: str, rel_path: str) -> tuple[str, int]:
    """Extract (sha256_hex, size_bytes) for a given relative index path from an InRelease file."""
    in_sha256 = False
    for line in inrelease_text.splitlines():
        if line.startswith("SHA256:"):
            in_sha256 = True
            continue
        if in_sha256:
            if not line.startswith(" "):
                break
            m = DSC_SHA256_LINE_RE.match(line)
            if m and m.group(3) == rel_path:
                return m.group(1), int(m.group(2))
    raise RuntimeError(f"Path {rel_path!r} not found in InRelease SHA256 section")


def parse_sources_index_checksums(
    sources_text: str, source_name: str, package_version: str
) -> dict[str, tuple[str, int]]:
    """Find a matching Package/Version stanza in Debian/Ubuntu Sources index and return Checksums-Sha256."""
    for stanza in sources_text.split("\n\n"):
        pkg = ""
        ver = ""
        for line in stanza.splitlines():
            if line.startswith("Package: "):
                pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version: "):
                ver = line.split(":", 1)[1].strip()
        if pkg == source_name and ver == package_version:
            checksums = parse_dsc_sha256_checksums(stanza)
            if checksums:
                return checksums
    raise RuntimeError(
        f"Source stanza {source_name}={package_version} not found in signed Sources index"
    )


def _assert_allowed_response_url(
    resp: httpx.Response,
    allowed_hosts: frozenset[str] = ALLOWED_UBUNTU_SOURCE_HOSTS,
) -> None:
    """Re-verify scheme, host, port, and userinfo after any HTTP response/redirect."""
    try:
        validate_strict_https_url(str(resp.url), allowed_hosts, "redirect target URL")
    except ValueError as exc:
        raise ValueError(f"Disallowed redirect target URL rejected: {exc}") from exc


def _request_with_safe_redirects(
    client: httpx.Client,
    method: str,
    url: str,
    allowed_hosts: frozenset[str],
    *,
    max_redirects: int = MAX_SAFE_REDIRECTS,
) -> httpx.Response:
    """Execute HTTP request manually following redirects with strict per-hop allowlist validation."""
    current = validate_strict_https_url(url, allowed_hosts, "request URL")
    for _ in range(max_redirects + 1):
        resp = client.request(method, current, follow_redirects=False)
        _assert_allowed_response_url(resp, allowed_hosts)
        if resp.is_redirect:
            location = resp.headers.get("location")
            if not location:
                raise RuntimeError(f"Redirect response from {current} missing Location header")
            current = validate_strict_https_url(
                urljoin(current, location), allowed_hosts, "redirect target URL"
            )
            continue
        return resp
    raise RuntimeError(f"Exceeded max safe redirects ({max_redirects}) for {url}")


@contextmanager
def _stream_with_safe_redirects(
    client: httpx.Client,
    url: str,
    allowed_hosts: frozenset[str],
    *,
    max_redirects: int = MAX_SAFE_REDIRECTS,
) -> Iterator[httpx.Response]:
    """Stream an HTTPS GET response while validating every intermediate redirect hop before following."""
    current = validate_strict_https_url(url, allowed_hosts, "download URL")
    for _ in range(max_redirects + 1):
        with client.stream("GET", current, follow_redirects=False) as resp:
            _assert_allowed_response_url(resp, allowed_hosts)
            if resp.is_redirect:
                location = resp.headers.get("location")
                if not location:
                    raise RuntimeError(f"Redirect response from {current} missing Location header")
                current = validate_strict_https_url(
                    urljoin(current, location), allowed_hosts, "redirect target URL"
                )
                continue
            yield resp
            return
    raise RuntimeError(f"Exceeded max safe redirects ({max_redirects}) for {url}")


def _verify_inrelease_chain(
    client: httpx.Client,
    *,
    base_url: str,
    component: str,
    source_name: str,
    package_version: str,
    keyring: Path,
    allowed_hosts: frozenset[str],
) -> dict[str, tuple[str, int]]:
    """Anchor source archive checksums to a GPG-signed InRelease -> Sources.xz trust chain."""
    inrelease_url = f"{base_url}/InRelease"
    rel_sources = f"{component}/source/Sources.xz"
    sources_url = f"{base_url}/{rel_sources}"

    r_rel = _request_with_safe_redirects(client, "GET", inrelease_url, allowed_hosts)
    r_rel.raise_for_status()
    inrelease_bytes = r_rel.content

    with tempfile.NamedTemporaryFile(prefix="openels-inrelease-", delete=True) as tf:
        tf.write(inrelease_bytes)
        tf.flush()
        proc = subprocess.run(
            ["gpgv", "--keyring", str(keyring), tf.name],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"GPG signature verification failed for {inrelease_url} using {keyring}: "
                f"{proc.stderr.strip()}"
            )

    expected_src_sha, expected_src_size = parse_inrelease_sha256(
        inrelease_bytes.decode("utf-8", errors="replace"), rel_sources
    )

    r_src = _request_with_safe_redirects(client, "GET", sources_url, allowed_hosts)
    r_src.raise_for_status()
    src_bytes = r_src.content
    actual_src_sha = hashlib.sha256(src_bytes).hexdigest()
    if actual_src_sha != expected_src_sha or len(src_bytes) != expected_src_size:
        raise RuntimeError(
            f"Signed Sources.xz integrity mismatch for {sources_url}: "
            f"expected ({expected_src_sha}, {expected_src_size}B), got ({actual_src_sha}, {len(src_bytes)}B)"
        )

    sources_text = decompress_bounded(src_bytes, "Sources.xz").decode("utf-8", errors="replace")
    return parse_sources_index_checksums(sources_text, source_name, package_version)


def _verify_ubuntu_inrelease_chain(
    client: httpx.Client,
    recipe: MysqlRecipe | NginxRecipe,
    ubuntu_keyring: Path,
) -> dict[str, tuple[str, int]]:
    """Anchor source archive checksums to Ubuntu's GPG-signed InRelease -> Sources.xz chain."""
    snap = recipe.base_image.apt_snapshot
    suite = f"{recipe.upstream.series}-{recipe.upstream.pocket.lower()}"
    base_url = f"https://snapshot.ubuntu.com/ubuntu/{snap}/dists/{suite}"
    return _verify_inrelease_chain(
        client,
        base_url=base_url,
        component=recipe.upstream.component,
        source_name=recipe.upstream.source_name,
        package_version=recipe.upstream.package_version,
        keyring=ubuntu_keyring,
        allowed_hosts=ALLOWED_UBUNTU_SOURCE_HOSTS,
    )


def _verify_debian_inrelease_chain(
    client: httpx.Client,
    recipe: RedisRecipe,
    debian_keyring: Path,
) -> dict[str, tuple[str, int]]:
    """Anchor Debian LTS source archive checksums to Debian's GPG-signed InRelease -> Sources.xz chain."""
    snap = recipe.base_image.apt_snapshot
    base_url = f"https://snapshot.debian.org/archive/debian-security/{snap}/dists/{recipe.upstream.suite}"
    return _verify_inrelease_chain(
        client,
        base_url=base_url,
        component=recipe.upstream.component,
        source_name=recipe.upstream.source_name,
        package_version=recipe.upstream.package_version,
        keyring=debian_keyring,
        allowed_hosts=ALLOWED_DEBIAN_SOURCE_HOSTS,
    )


def _safe_dest_path(
    out_dir: Path,
    filename: str,
    url: str,
    allowed_hosts: frozenset[str] = ALLOWED_UBUNTU_SOURCE_HOSTS,
) -> Path:
    resolved_out = out_dir.resolve()
    if "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError(f"Unsafe filename rejected (path traversal): {filename!r}")
    validate_strict_https_url(url, allowed_hosts, "source URL")
    parsed = urlparse(url)
    url_basename = PurePosixPath(parsed.path).name
    if url_basename != filename:
        raise ValueError(f"Filename {filename!r} does not match URL basename {url_basename!r}")
    dest = (resolved_out / filename).resolve()
    if not dest.is_relative_to(resolved_out) or dest.parent != resolved_out:
        raise ValueError(f"Destination path {dest} escapes output directory {resolved_out}")
    return dest


def _download_file_to_staged(
    client: httpx.Client,
    url: str,
    dest: Path,
    filename: str,
    allowed_hosts: frozenset[str],
) -> tuple[Path, str]:
    """Stream a verified download to a temp file in dest.parent without leaking file descriptors."""
    with _stream_with_safe_redirects(client, url, allowed_hosts) as resp:
        resp.raise_for_status()
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{filename}.", suffix=".part", dir=str(dest.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                    f.write(chunk)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_path, 0o644)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
    return tmp_path, sha256_file(tmp_path)


def verify_mysql_sources(
    recipe: MysqlRecipe | NginxRecipe,
    out_dir: Path | None = None,
    download: bool = False,
    ubuntu_keyring: Path | None = None,
    require_gpg: bool = False,
) -> dict[str, str]:
    """Verify reachability (HEAD) or download + cryptographically check Ubuntu source archives.

    When download=True:
      1. Enforces strict filename containment inside out_dir (anti path-traversal).
      2. Follows redirects only hop-by-hop inside ALLOWED_UBUNTU_SOURCE_HOSTS on HTTPS port 443.
      3. Verifies .dsc Source/Version headers match recipe and confirms PGP signature block.
      4. Performs bidirectional integrity verification between downloaded files and .dsc Checksums-Sha256.
      5. When Ubuntu archive keyring is present (or require_gpg=True), anchors ALL files (.dsc, .orig.tar.*,
         .debian.tar.*) to Ubuntu's GPG-signed snapshot InRelease -> Sources.xz trust chain.
    """
    results: dict[str, str] = {}
    with httpx.Client(timeout=60.0, follow_redirects=False) as client:
        if not download:
            for sf in recipe.upstream.source_files:
                r = _request_with_safe_redirects(client, "HEAD", sf.url, ALLOWED_UBUNTU_SOURCE_HOSTS)
                r.raise_for_status()
                results[sf.filename] = (
                    f"HTTP {r.status_code} ({r.headers.get('content-length', 'unknown')} bytes)"
                )
            return results

        if out_dir is None:
            raise ValueError("out_dir is required when download=True")
        out_dir.mkdir(parents=True, exist_ok=True)

        keyring = ubuntu_keyring or DEFAULT_UBUNTU_KEYRING
        signed_archive_checksums: dict[str, tuple[str, int]] | None = None
        if keyring.is_file():
            signed_archive_checksums = _verify_ubuntu_inrelease_chain(client, recipe, keyring)
        elif require_gpg:
            raise FileNotFoundError(
                f"Ubuntu archive keyring required for GPG trust verification but not found at {keyring}"
            )
        else:
            print(
                f"WARNING: Ubuntu archive keyring not found at {keyring}; skipping GPG InRelease "
                "verification (TLS-only + .dsc self-consistency). Pass --require-gpg to fail closed.",
                file=sys.stderr,
            )

        staged_files: dict[str, tuple[Path, Path]] = {}
        try:
            for sf in recipe.upstream.source_files:
                dest = _safe_dest_path(out_dir, sf.filename, sf.url, ALLOWED_UBUNTU_SOURCE_HOSTS)
                tmp_path, actual_sha = _download_file_to_staged(
                    client, sf.url, dest, sf.filename, ALLOWED_UBUNTU_SOURCE_HOSTS
                )
                staged_files[sf.filename] = (tmp_path, dest)
                results[sf.filename] = actual_sha

            _verify_dsc_and_archive_consistency(
                staged_files=staged_files,
                results=results,
                source_name=recipe.upstream.source_name,
                package_version=recipe.upstream.package_version,
                signed_archive_checksums=signed_archive_checksums,
                distro_label="Ubuntu",
            )

            for _, (tmp_path, dest) in staged_files.items():
                os.replace(tmp_path, dest)

            sums_lines = [f"{results[name]}  {name}" for name in sorted(results)]
            atomic_write_text(out_dir / "SHA256SUMS", "\n".join(sums_lines) + "\n")
            return results
        except Exception:
            for _, (tmp_path, _) in staged_files.items():
                tmp_path.unlink(missing_ok=True)
            raise



def _verify_dsc_and_archive_consistency(
    *,
    staged_files: dict[str, tuple[Path, Path]],
    results: dict[str, str],
    source_name: str,
    package_version: str,
    signed_archive_checksums: dict[str, tuple[str, int]] | None,
    distro_label: str,
) -> None:
    """Verify .dsc OpenPGP header, metadata, bidirectional file hashes, and optional GPG archive index."""
    dsc_entries = [(name, pair[0]) for name, pair in staged_files.items() if name.endswith(".dsc")]
    if len(dsc_entries) != 1:
        raise RuntimeError(f"Expected exactly 1 .dsc file, found {len(dsc_entries)}")
    dsc_name, dsc_tmp_path = dsc_entries[0]
    dsc_text = dsc_tmp_path.read_text(encoding="utf-8", errors="replace")
    if "-----BEGIN PGP SIGNED MESSAGE-----" not in dsc_text:
        raise RuntimeError(f"{dsc_name} is missing an OpenPGP clearsign header")

    dsc_meta = parse_dsc_metadata(dsc_text)
    if dsc_meta.get("Source") != source_name:
        raise RuntimeError(
            f".dsc Source mismatch: expected {source_name!r}, got {dsc_meta.get('Source')!r}"
        )
    if dsc_meta.get("Version") != package_version:
        raise RuntimeError(
            f".dsc Version mismatch: expected {package_version!r}, got {dsc_meta.get('Version')!r}"
        )

    dsc_checksums = parse_dsc_sha256_checksums(dsc_text)
    if not dsc_checksums:
        raise RuntimeError(f"Failed to parse Checksums-Sha256 from {dsc_name}")

    non_dsc_downloaded = {name for name in staged_files if name != dsc_name}
    extra_unverified = non_dsc_downloaded - set(dsc_checksums.keys())
    if extra_unverified:
        raise RuntimeError(
            f"Downloaded files not listed in .dsc Checksums-Sha256 (refusing unverified files): "
            f"{sorted(extra_unverified)}"
        )

    for fname, (expected_sha, expected_size) in dsc_checksums.items():
        if fname not in staged_files:
            raise RuntimeError(f"Missing file listed in .dsc: {fname}")
        actual_sha = results[fname]
        actual_size = staged_files[fname][0].stat().st_size
        if actual_sha != expected_sha or actual_size != expected_size:
            raise RuntimeError(
                f"Integrity mismatch for {fname}: expected ({expected_sha}, {expected_size}B), "
                f"got ({actual_sha}, {actual_size}B)"
            )

    if signed_archive_checksums is not None:
        for fname, (tmp_path, _) in staged_files.items():
            if fname not in signed_archive_checksums:
                raise RuntimeError(
                    f"File {fname} missing from GPG-verified {distro_label} Sources.xz for "
                    f"{source_name}={package_version}"
                )
            exp_sha, exp_size = signed_archive_checksums[fname]
            act_sha = results[fname]
            act_size = tmp_path.stat().st_size
            if act_sha != exp_sha or act_size != exp_size:
                raise RuntimeError(
                    f"GPG-verified {distro_label} archive mismatch for {fname}: "
                    f"expected ({exp_sha}, {exp_size}B), got ({act_sha}, {act_size}B)"
                )


def verify_debian_sources(
    recipe: RedisRecipe,
    out_dir: Path | None = None,
    download: bool = False,
    debian_keyring: Path | None = None,
    require_gpg: bool = False,
) -> dict[str, str]:
    """Verify reachability (HEAD) or download + GPG/SHA-256 verify Debian LTS source archives."""
    results: dict[str, str] = {}
    with httpx.Client(timeout=60.0, follow_redirects=False) as client:
        if not download:
            for sf in recipe.upstream.source_files:
                r = _request_with_safe_redirects(client, "HEAD", sf.url, ALLOWED_DEBIAN_SOURCE_HOSTS)
                r.raise_for_status()
                results[sf.filename] = (
                    f"HTTP {r.status_code} ({r.headers.get('content-length', 'unknown')} bytes)"
                )
            return results

        if out_dir is None:
            raise ValueError("out_dir is required when download=True")
        out_dir.mkdir(parents=True, exist_ok=True)

        keyring = debian_keyring or DEFAULT_DEBIAN_KEYRING
        signed_archive_checksums: dict[str, tuple[str, int]] | None = None
        if keyring.is_file():
            signed_archive_checksums = _verify_debian_inrelease_chain(client, recipe, keyring)
        elif require_gpg:
            raise FileNotFoundError(
                f"Debian archive keyring required for GPG trust verification but not found at {keyring}"
            )
        else:
            print(
                f"WARNING: Debian archive keyring not found at {keyring}; skipping GPG InRelease "
                "verification (recipe SHA256 + .dsc self-consistency). Pass --require-gpg to fail closed.",
                file=sys.stderr,
            )

        staged_files: dict[str, tuple[Path, Path]] = {}
        try:
            for sf in recipe.upstream.source_files:
                dest = _safe_dest_path(out_dir, sf.filename, sf.url, ALLOWED_DEBIAN_SOURCE_HOSTS)
                tmp_path, actual_sha = _download_file_to_staged(
                    client, sf.url, dest, sf.filename, ALLOWED_DEBIAN_SOURCE_HOSTS
                )
                staged_files[sf.filename] = (tmp_path, dest)
                if actual_sha != sf.sha256:
                    raise RuntimeError(
                        f"Pinned Debian source SHA256 mismatch for {sf.filename}: "
                        f"expected {sf.sha256}, got {actual_sha}"
                    )
                results[sf.filename] = actual_sha

            _verify_dsc_and_archive_consistency(
                staged_files=staged_files,
                results=results,
                source_name=recipe.upstream.source_name,
                package_version=recipe.upstream.package_version,
                signed_archive_checksums=signed_archive_checksums,
                distro_label="Debian",
            )

            for _, (tmp_path, dest) in staged_files.items():
                os.replace(tmp_path, dest)

            sums_lines = [f"{results[name]}  {name}" for name in sorted(results)]
            atomic_write_text(out_dir / "SHA256SUMS", "\n".join(sums_lines) + "\n")
            return results
        except Exception:
            for _, (tmp_path, _) in staged_files.items():
                tmp_path.unlink(missing_ok=True)
            raise


_ALMALINUX_REPO_DIR_NAME: dict[str, str] = {
    "baseos": "BaseOS",
    "appstream": "AppStream",
}


def _parse_single_primary_gpg_fingerprint(colon_output: str) -> str:
    """Extract the primary pubkey fingerprint from `gpg --with-colons`, rejecting multi-key bundles."""
    pub_count = 0
    in_primary = False
    primary_fpr = ""
    for line in colon_output.splitlines():
        fields = line.split(":")
        rec_type = fields[0] if fields else ""
        if rec_type == "pub":
            pub_count += 1
            if pub_count > 1:
                raise RuntimeError(
                    "Refusing GPG key bundle containing multiple public keys (expected exactly 1 primary key)"
                )
            in_primary = True
        elif rec_type == "sub":
            in_primary = False
        elif rec_type == "fpr" and in_primary and not primary_fpr and len(fields) > 9:
            primary_fpr = fields[9].strip().upper()
    if pub_count != 1 or not primary_fpr:
        raise RuntimeError(
            f"Unable to extract a single primary GPG key fingerprint (pub_count={pub_count})"
        )
    return primary_fpr


def _dearmor_and_verify_gpg_key(
    key_bytes: bytes,
    expected_fingerprint: str,
    keyring_path: Path,
) -> None:
    """Verify key file contains exactly one primary PGP key matching expected_fingerprint, then dearmor."""
    with tempfile.NamedTemporaryFile(prefix="openels-gpgkey-", delete=True) as tf:
        tf.write(key_bytes)
        tf.flush()
        proc = subprocess.run(
            ["gpg", "--show-keys", "--with-fingerprint", "--with-colons", tf.name],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to inspect AlmaLinux GPG key: {proc.stderr.strip()}")
        primary_fpr = _parse_single_primary_gpg_fingerprint(proc.stdout)
        if primary_fpr != expected_fingerprint.upper():
            raise RuntimeError(
                f"AlmaLinux primary GPG key fingerprint mismatch: expected {expected_fingerprint.upper()}, "
                f"got {primary_fpr!r}"
            )
        dearmor = subprocess.run(
            ["gpg", "--batch", "--yes", "--dearmor", "-o", str(keyring_path), tf.name],
            capture_output=True,
            text=True,
        )
        if dearmor.returncode != 0:
            raise RuntimeError(f"Failed to dearmor AlmaLinux GPG key: {dearmor.stderr.strip()}")


def _fetch_verified_rpm_primary_packages(
    client: httpx.Client,
    repo_base_url: str,
    keyring_path: Path | None,
    *,
    require_gpg: bool,
) -> list[RpmRepoPackage]:
    """Fetch repomd.xml (+ GPG verify repomd.xml.asc) and SHA256-verified primary.xml.gz."""
    base = repo_base_url.rstrip("/")
    repomd_url = f"{base}/repodata/repomd.xml"
    r_md = _request_with_safe_redirects(client, "GET", repomd_url, ALLOWED_ALMALINUX_REPO_HOSTS)
    r_md.raise_for_status()
    repomd_bytes = r_md.content

    if keyring_path is not None:
        asc_url = f"{base}/repodata/repomd.xml.asc"
        r_asc = _request_with_safe_redirects(client, "GET", asc_url, ALLOWED_ALMALINUX_REPO_HOSTS)
        r_asc.raise_for_status()
        with (
            tempfile.NamedTemporaryFile(prefix="openels-repomd-", delete=True) as f_md,
            tempfile.NamedTemporaryFile(prefix="openels-repomd-asc-", delete=True) as f_asc,
        ):
            f_md.write(repomd_bytes)
            f_md.flush()
            f_asc.write(r_asc.content)
            f_asc.flush()
            proc = subprocess.run(
                ["gpgv", "--keyring", str(keyring_path), f_asc.name, f_md.name],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"GPG signature verification failed for {repomd_url} ({asc_url}): {proc.stderr.strip()}"
                )
    elif require_gpg:
        raise RuntimeError(f"GPG keyring required to verify {repomd_url}")

    repomd_entries = parse_repomd_xml(repomd_bytes)
    primary_entry = repomd_entries.get("primary")
    if primary_entry is None:
        raise RuntimeError(f"repomd.xml at {repomd_url} missing 'primary' metadata entry")
    if primary_entry.checksum_type != "sha256":
        raise RuntimeError(
            f"Unsupported checksum type {primary_entry.checksum_type!r} for {repomd_url} primary metadata"
        )

    primary_url = f"{base}/{primary_entry.href.lstrip('/')}"
    r_pri = _request_with_safe_redirects(client, "GET", primary_url, ALLOWED_ALMALINUX_REPO_HOSTS)
    r_pri.raise_for_status()
    compressed = r_pri.content
    actual_sha = hashlib.sha256(compressed).hexdigest()
    if actual_sha != primary_entry.checksum:
        raise RuntimeError(
            f"primary metadata SHA256 mismatch for {primary_url}: "
            f"expected {primary_entry.checksum}, got {actual_sha}"
        )

    xml_bytes = decompress_bounded(compressed, primary_entry.href)

    if primary_entry.open_checksum:
        actual_open = hashlib.sha256(xml_bytes).hexdigest()
        if actual_open != primary_entry.open_checksum:
            raise RuntimeError(
                f"Decompressed primary.xml SHA256 mismatch for {primary_url}: "
                f"expected {primary_entry.open_checksum}, got {actual_open}"
            )

    return parse_primary_xml(xml_bytes)


def _prepare_almalinux_keyring(
    client: httpx.Client,
    recipe: PostgresRecipe,
    tmp_dir: Path,
) -> Path:
    r_key = _request_with_safe_redirects(
        client, "GET", recipe.base_image.gpg_key_url, ALLOWED_ALMALINUX_REPO_HOSTS
    )
    r_key.raise_for_status()
    keyring = tmp_dir / f"almalinux-{recipe.base_image.el_major}.gpg"
    _dearmor_and_verify_gpg_key(r_key.content, recipe.base_image.gpg_key_fingerprint, keyring)
    return keyring


def verify_almalinux_sources(
    recipe: PostgresRecipe,
    out_dir: Path | None = None,
    download: bool = False,
    require_gpg: bool = False,
    download_rpms: bool = False,
) -> dict[str, str]:
    """Verify reachability or download + GPG/SHA256-verify AlmaLinux primary SRPM and locked RPMs.

    Anchors all checksums to AlmaLinux's fingerprint-verified RPM-GPG-KEY -> repomd.xml.asc ->
    repomd.xml -> primary.xml.gz chain before trusting or archiving downloaded packages.
    """
    results: dict[str, str] = {}
    with httpx.Client(timeout=90.0, follow_redirects=False) as client:
        if not download:
            r = _request_with_safe_redirects(
                client, "HEAD", recipe.upstream.primary_srpm.url, ALLOWED_ALMALINUX_REPO_HOSTS
            )
            r.raise_for_status()
            results[recipe.upstream.primary_srpm.filename] = (
                f"HTTP {r.status_code} ({r.headers.get('content-length', 'unknown')} bytes)"
            )
            return results

        if out_dir is None:
            raise ValueError("out_dir is required when download=True")
        out_dir.mkdir(parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory(prefix="openels-alma-gpg-") as tmp_str:
            tmp_dir = Path(tmp_str)
            keyring = _prepare_almalinux_keyring(client, recipe, tmp_dir)

            # 1. Verify primary SRPM via GPG-signed vault Source repodata
            srpm_ref = recipe.upstream.primary_srpm
            srpm_repo_dir = _ALMALINUX_REPO_DIR_NAME[srpm_ref.repo_id]
            srpm_repo_base = (
                f"https://vault.almalinux.org/{recipe.base_image.el_minor}/{srpm_repo_dir}/Source"
            )
            source_pkgs = _fetch_verified_rpm_primary_packages(
                client, srpm_repo_base, keyring, require_gpg=require_gpg
            )
            srpm_by_name = {PurePosixPath(p.location_href).name: p for p in source_pkgs}
            signed_srpm = srpm_by_name.get(srpm_ref.filename)
            if signed_srpm is None:
                raise RuntimeError(
                    f"Primary SRPM {srpm_ref.filename!r} not found in GPG-signed {srpm_repo_base}"
                )
            if signed_srpm.checksum_type != "sha256" or signed_srpm.checksum != srpm_ref.sha256:
                raise RuntimeError(
                    f"GPG-signed SRPM SHA256 mismatch for {srpm_ref.filename}: "
                    f"recipe={srpm_ref.sha256}, repodata={signed_srpm.checksum}"
                )

            staged_files: dict[str, tuple[Path, Path]] = {}
            try:
                dest_srpm = _safe_dest_path(
                    out_dir, srpm_ref.filename, srpm_ref.url, ALLOWED_ALMALINUX_REPO_HOSTS
                )
                tmp_srpm, actual_sha = _download_file_to_staged(
                    client, srpm_ref.url, dest_srpm, srpm_ref.filename, ALLOWED_ALMALINUX_REPO_HOSTS
                )
                staged_files[srpm_ref.filename] = (tmp_srpm, dest_srpm)
                if actual_sha != srpm_ref.sha256:
                    raise RuntimeError(
                        f"Downloaded SRPM SHA256 mismatch for {srpm_ref.filename}: "
                        f"expected {srpm_ref.sha256}, got {actual_sha}"
                    )
                results[srpm_ref.filename] = actual_sha

                # 2. Verify locked binary RPMs against GPG-signed binary repodata (and optionally download)
                rpm_cache: dict[tuple[str, str], tuple[str, dict[str, RpmRepoPackage]]] = {}
                for rpm_ref in recipe.upstream.locked_rpms:
                    cache_key = (rpm_ref.repo_id, rpm_ref.arch)
                    if cache_key not in rpm_cache:
                        rdir = _ALMALINUX_REPO_DIR_NAME[rpm_ref.repo_id]
                        candidates = [
                            f"https://repo.almalinux.org/almalinux/{recipe.base_image.el_major}/{rdir}/{rpm_ref.arch}/os",
                            f"https://vault.almalinux.org/{recipe.base_image.el_minor}/{rdir}/{rpm_ref.arch}/os",
                        ]
                        loaded_base = ""
                        loaded_map: dict[str, RpmRepoPackage] = {}
                        last_err: Exception | None = None
                        for cand_base in candidates:
                            try:
                                pkgs = _fetch_verified_rpm_primary_packages(
                                    client, cand_base, keyring, require_gpg=True
                                )
                                pkg_map = {PurePosixPath(p.location_href).name: p for p in pkgs}
                                if rpm_ref.filename in pkg_map:
                                    loaded_base = cand_base
                                    loaded_map = pkg_map
                                    break
                            except Exception as exc:
                                last_err = exc
                        if not loaded_map:
                            raise RuntimeError(
                                f"Unable to locate locked RPM {rpm_ref.filename!r} in GPG-signed "
                                f"AlmaLinux {recipe.base_image.el_major}/{rdir}/{rpm_ref.arch} repos"
                                + (f" (last error: {last_err})" if last_err else "")
                            )
                        rpm_cache[cache_key] = (loaded_base, loaded_map)

                    repo_base, pkg_map = rpm_cache[cache_key]
                    signed_rpm = pkg_map.get(rpm_ref.filename)
                    if signed_rpm is None:
                        raise RuntimeError(
                            f"Locked RPM {rpm_ref.filename!r} missing from GPG-signed {repo_base}"
                        )
                    if signed_rpm.checksum_type != "sha256" or signed_rpm.checksum != rpm_ref.sha256:
                        raise RuntimeError(
                            f"GPG-signed RPM SHA256 mismatch for {rpm_ref.filename}: "
                            f"recipe={rpm_ref.sha256}, repodata={signed_rpm.checksum}"
                        )

                    if download_rpms:
                        rpm_url = f"{repo_base}/{signed_rpm.location_href.lstrip('/')}"
                        rpm_dir = out_dir / "rpms" / rpm_ref.arch
                        rpm_dir.mkdir(parents=True, exist_ok=True)
                        dest_rpm = _safe_dest_path(
                            rpm_dir, rpm_ref.filename, rpm_url, ALLOWED_ALMALINUX_REPO_HOSTS
                        )
                        tmp_rpm, actual_rpm_sha = _download_file_to_staged(
                            client, rpm_url, dest_rpm, rpm_ref.filename, ALLOWED_ALMALINUX_REPO_HOSTS
                        )
                        staged_files[f"rpms/{rpm_ref.arch}/{rpm_ref.filename}"] = (tmp_rpm, dest_rpm)
                        if actual_rpm_sha != rpm_ref.sha256:
                            raise RuntimeError(
                                f"Downloaded RPM SHA256 mismatch for {rpm_ref.filename}: "
                                f"expected {rpm_ref.sha256}, got {actual_rpm_sha}"
                            )
                        results[f"rpms/{rpm_ref.arch}/{rpm_ref.filename}"] = actual_rpm_sha
                    else:
                        results[f"repodata-verified/{rpm_ref.filename}"] = rpm_ref.sha256

                for _, (tmp_path, dest) in staged_files.items():
                    os.replace(tmp_path, dest)

                sums_lines = [
                    f"{results[k]}  {k}"
                    for k in sorted(results)
                    if not k.startswith("repodata-verified/")
                ]
                atomic_write_text(out_dir / "SHA256SUMS", "\n".join(sums_lines) + "\n")
                return results
            except Exception:
                for _, (tmp_path, _) in staged_files.items():
                    tmp_path.unlink(missing_ok=True)
                raise


def _build_deterministic_tar(src_files: list[tuple[str, Path]], out_tar: Path) -> str:
    """Create a deterministic uncompressed tar bundle of already-compressed SRPMs and return SHA256."""
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out_tar.name}.", suffix=".tmp", dir=str(out_tar.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with tarfile.open(tmp_path, "w") as tf:
            for arcname, fpath in sorted(src_files, key=lambda x: x[0]):
                tinfo = tf.gettarinfo(str(fpath), arcname=arcname)
                tinfo.uid = 0
                tinfo.gid = 0
                tinfo.uname = "root"
                tinfo.gname = "root"
                tinfo.mtime = 0
                tinfo.mode = 0o644
                with fpath.open("rb") as fh:
                    tf.addfile(tinfo, fh)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, out_tar)
        return sha256_file(out_tar)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def archive_almalinux_copyleft_srpms(
    *,
    recipe: PostgresRecipe,
    image_copyleft_srpms: set[str],
    base_copyleft_srpms: set[str],
    out_dir: Path,
    app_release_tag: str,
    existing_base_index: dict[str, Any] | None = None,
    download_base: bool = True,
    download_incremental: bool = True,
) -> dict[str, Any]:
    """Resolve, GPG-verify, and archive 100% of installed Copyleft SRPMs (deduplicated by base digest).

    Implements Option A deduplication per docs/PHASE2_4_MULTI_ELS_PLAN.md §4.1:
      - Base-layer Copyleft SRPMs (those present verbatim in almalinux:9-minimal@<digest>) are
        bundled once per base image digest under release tag `srpms-almalinux9-<short_digest>`.
      - Incremental/upgraded Copyleft SRPMs (including any base SRPM upgraded during image build)
        are bundled into the stack release's incremental tarball.
      - Every single Copyleft SRPM in `image_copyleft_srpms` MUST resolve to a GPG-signed vault
        Source entry and verified SHA-256 (fail-closed if any SRPM is missing).
    """
    if not SAFE_TAG_RE.match(app_release_tag) or "/" in app_release_tag or ".." in app_release_tag:
        raise ValueError(f"Invalid app_release_tag (must match SAFE_TAG_RE): {app_release_tag!r}")

    out_dir.mkdir(parents=True, exist_ok=True)
    base_release_tag = recipe.base_srpm_release_tag()
    base_bundle_name = f"{base_release_tag}-copyleft-srpms.tar"
    inc_bundle_name = f"{app_release_tag}-incremental-copyleft-srpms.tar"

    # Exact filename equality ensures upgraded packages (e.g. glibc-2.34-290.el9_9.3 vs .el9_9)
    # automatically land in incremental_set rather than falsely assuming base archival covers them.
    base_set = sorted(image_copyleft_srpms & base_copyleft_srpms)
    incremental_set = sorted(image_copyleft_srpms - base_copyleft_srpms)

    existing_base_map: dict[str, dict[str, Any]] = {}
    existing_base_bundle_sha: str | None = None
    if existing_base_index is not None:
        if existing_base_index.get("base_image_digest") != recipe.base_image.digest:
            raise ValueError(
                f"Existing base SRPM index digest mismatch: "
                f"{existing_base_index.get('base_image_digest')!r} != {recipe.base_image.digest!r}"
            )
        if existing_base_index.get("base_release_tag") != base_release_tag:
            raise ValueError(
                f"Existing base SRPM index release tag mismatch: "
                f"{existing_base_index.get('base_release_tag')!r} != {base_release_tag!r}"
            )
        raw_bsha = str(existing_base_index.get("base_bundle_sha256") or "")
        if not SHA256_HEX_RE.match(raw_bsha):
            raise ValueError(
                f"Existing base SRPM index has invalid base_bundle_sha256: {raw_bsha!r}"
            )
        existing_base_bundle_sha = raw_bsha
        for item in existing_base_index.get("srpms", []):
            existing_base_map[item["filename"]] = item

    with httpx.Client(timeout=120.0, follow_redirects=False) as client:
        with tempfile.TemporaryDirectory(prefix="openels-srpm-arch-") as tmp_str:
            tmp_dir = Path(tmp_str)
            keyring = _prepare_almalinux_keyring(client, recipe, tmp_dir)

            # Load GPG-verified vault Source indexes for BaseOS + AppStream
            srpm_catalog: dict[str, tuple[str, str, RpmRepoPackage]] = {}
            for repo_id in ("baseos", "appstream"):
                rdir = _ALMALINUX_REPO_DIR_NAME[repo_id]
                sbase = f"https://vault.almalinux.org/{recipe.base_image.el_minor}/{rdir}/Source"
                pkgs = _fetch_verified_rpm_primary_packages(client, sbase, keyring, require_gpg=True)
                for p in pkgs:
                    fname = PurePosixPath(p.location_href).name
                    if fname.endswith(".src.rpm") and fname not in srpm_catalog:
                        srpm_catalog[fname] = (repo_id, f"{sbase}/{p.location_href.lstrip('/')}", p)

            # Fail closed if ANY required Copyleft SRPM is absent from GPG-signed Source repodata
            missing = sorted(s for s in image_copyleft_srpms if s not in srpm_catalog)
            if missing:
                raise RuntimeError(
                    f"Gate G5 failure: {len(missing)} Copyleft SRPM(s) missing from GPG-signed "
                    f"AlmaLinux {recipe.base_image.el_minor} Source vault: {missing}"
                )

            # Cross-check every reused base index entry against live GPG-signed repodata (P1-4)
            if existing_base_index is not None:
                for fname in base_set:
                    if fname not in existing_base_map:
                        continue
                    ext_item = existing_base_map[fname]
                    _, _, signed_pkg = srpm_catalog[fname]
                    if signed_pkg.checksum_type != "sha256":
                        raise RuntimeError(
                            f"Unsupported SRPM checksum type {signed_pkg.checksum_type!r} for {fname}"
                        )
                    if ext_item.get("sha256") != signed_pkg.checksum:
                        raise RuntimeError(
                            f"Existing base SRPM index SHA-256 mismatch against GPG-signed vault for {fname}: "
                            f"index={ext_item.get('sha256')!r} != gpg_repodata={signed_pkg.checksum!r}"
                        )
                    if ext_item.get("downloaded_and_bundled") is not True:
                        raise RuntimeError(
                            f"Existing base SRPM index entry for {fname} was not downloaded_and_bundled=True"
                        )

            def _fetch_group(
                names: list[str],
                layer_name: str,
                release_tag: str,
                bundle_name: str,
                should_download: bool,
                reusing_verified_base: bool = False,
            ) -> tuple[list[dict[str, Any]], str | None]:
                entries: list[dict[str, Any]] = []
                downloaded_paths: list[tuple[str, Path]] = []
                dl_dir = tmp_dir / layer_name
                dl_dir.mkdir(parents=True, exist_ok=True)
                for fname in names:
                    repo_id, url, pkg = srpm_catalog[fname]
                    if pkg.checksum_type != "sha256":
                        raise RuntimeError(
                            f"Unsupported SRPM checksum type {pkg.checksum_type!r} for {fname}"
                        )
                    if reusing_verified_base and fname in existing_base_map:
                        reused_entry = dict(existing_base_map[fname])
                        reused_entry["verified_against_gpg_repodata"] = True
                        entries.append(reused_entry)
                        continue
                    if should_download:
                        dest = _safe_dest_path(dl_dir, fname, url, ALLOWED_ALMALINUX_REPO_HOSTS)
                        tmp_f, actual_sha = _download_file_to_staged(
                            client, url, dest, fname, ALLOWED_ALMALINUX_REPO_HOSTS
                        )
                        if actual_sha != pkg.checksum:
                            tmp_f.unlink(missing_ok=True)
                            raise RuntimeError(
                                f"Downloaded Copyleft SRPM SHA256 mismatch for {fname}: "
                                f"expected {pkg.checksum}, got {actual_sha}"
                            )
                        os.replace(tmp_f, dest)
                        downloaded_paths.append((fname, dest))
                    entries.append(
                        {
                            "filename": fname,
                            "sha256": pkg.checksum,
                            "size_bytes": pkg.size,
                            "repo_id": repo_id,
                            "upstream_url": url,
                            "layer": layer_name,
                            "archive_release_tag": release_tag,
                            "archive_asset_name": bundle_name,
                            "verified_against_gpg_repodata": True,
                            "downloaded_and_bundled": should_download,
                        }
                    )
                bundle_sha: str | None = None
                if should_download and downloaded_paths:
                    bundle_sha = _build_deterministic_tar(downloaded_paths, out_dir / bundle_name)
                return entries, bundle_sha

            # If existing_base_index already covers 100% of base_set (all GPG cross-checked above), reuse it
            base_fully_covered = bool(base_set) and all(s in existing_base_map for s in base_set)
            need_base_download = download_base and not base_fully_covered

            base_entries, base_bundle_sha = _fetch_group(
                base_set,
                "base",
                base_release_tag,
                base_bundle_name,
                need_base_download,
                reusing_verified_base=base_fully_covered,
            )
            if base_fully_covered:
                base_bundle_sha = existing_base_bundle_sha

            inc_entries, inc_bundle_sha = _fetch_group(
                incremental_set, "incremental", app_release_tag, inc_bundle_name, download_incremental
            )

            all_entries = sorted(base_entries + inc_entries, key=lambda e: e["filename"])
            index_payload: dict[str, Any] = {
                "schema_version": 1,
                "base_image": f"{recipe.base_image.repository}:{recipe.base_image.tag}",
                "base_image_digest": recipe.base_image.digest,
                "el_minor": recipe.base_image.el_minor,
                "base_release_tag": base_release_tag,
                "base_bundle_name": base_bundle_name if base_entries else None,
                "base_bundle_sha256": base_bundle_sha,
                "base_bundle_reused": base_fully_covered,
                "app_release_tag": app_release_tag,
                "incremental_bundle_name": inc_bundle_name if inc_entries else None,
                "incremental_bundle_sha256": inc_bundle_sha,
                "base_srpm_count": len(base_entries),
                "incremental_srpm_count": len(inc_entries),
                "total_copyleft_srpm_count": len(all_entries),
                "srpms": all_entries,
            }
            atomic_write_text(
                out_dir / "srpm-archive-index.json",
                json.dumps(index_payload, indent=2, ensure_ascii=False) + "\n",
            )
            if base_entries and need_base_download:
                base_only_index = {
                    "schema_version": 1,
                    "base_image": f"{recipe.base_image.repository}:{recipe.base_image.tag}",
                    "base_image_digest": recipe.base_image.digest,
                    "el_minor": recipe.base_image.el_minor,
                    "base_release_tag": base_release_tag,
                    "base_bundle_name": base_bundle_name,
                    "base_bundle_sha256": base_bundle_sha,
                    "srpm_count": len(base_entries),
                    "srpms": base_entries,
                }
                atomic_write_text(
                    out_dir / f"{base_release_tag}-index.json",
                    json.dumps(base_only_index, indent=2, ensure_ascii=False) + "\n",
                )
            return index_payload
