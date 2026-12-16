from __future__ import annotations

import hashlib
import lzma
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlparse

import httpx

from openels.models import (
    ALLOWED_DEBIAN_SOURCE_HOSTS,
    ALLOWED_UBUNTU_SOURCE_HOSTS,
    MysqlRecipe,
    NginxRecipe,
    RedisRecipe,
    atomic_write_text,
    validate_strict_https_url,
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

    sources_text = lzma.decompress(src_bytes).decode("utf-8", errors="replace")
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
