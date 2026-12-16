from __future__ import annotations

import hashlib
import lzma
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

import httpx

from openels.models import (
    ALLOWED_DEBIAN_SOURCE_HOSTS,
    ALLOWED_UBUNTU_SOURCE_HOSTS,
    MysqlRecipe,
    NginxRecipe,
    RedisRecipe,
    atomic_write_text,
)

DSC_SHA256_LINE_RE = re.compile(r"^\s+([0-9a-f]{64})\s+(\d+)\s+(\S+)\s*$")
DEFAULT_UBUNTU_KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")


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
    """Find a matching Package/Version stanza in Debian Sources index and return Checksums-Sha256."""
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
        f"Source stanza {source_name}={package_version} not found in signed Ubuntu Sources index"
    )


def _assert_allowed_response_url(
    resp: httpx.Response,
    allowed_hosts: frozenset[str] = ALLOWED_UBUNTU_SOURCE_HOSTS,
) -> None:
    """Re-verify scheme and host after any HTTP redirect so redirects cannot escape the allowlist."""
    final_url = resp.url
    if final_url.scheme != "https" or final_url.host not in allowed_hosts:
        raise ValueError(
            f"Disallowed redirect target URL rejected: {str(final_url)!r} "
            f"(allowed hosts: {sorted(allowed_hosts)})"
        )


def _verify_ubuntu_inrelease_chain(
    client: httpx.Client,
    recipe: MysqlRecipe | NginxRecipe,
    ubuntu_keyring: Path,
) -> dict[str, tuple[str, int]]:
    """Anchor source archive checksums to Ubuntu's GPG-signed InRelease -> Sources.xz chain."""
    snap = recipe.base_image.apt_snapshot
    suite = f"{recipe.upstream.series}-{recipe.upstream.pocket.lower()}"
    base_url = f"https://snapshot.ubuntu.com/ubuntu/{snap}/dists/{suite}"
    inrelease_url = f"{base_url}/InRelease"
    rel_sources = f"{recipe.upstream.component}/source/Sources.xz"
    sources_url = f"{base_url}/{rel_sources}"

    r_rel = client.get(inrelease_url)
    _assert_allowed_response_url(r_rel)
    r_rel.raise_for_status()
    inrelease_bytes = r_rel.content

    with tempfile.NamedTemporaryFile(prefix="openels-inrelease-", delete=True) as tf:
        tf.write(inrelease_bytes)
        tf.flush()
        proc = subprocess.run(
            ["gpgv", "--keyring", str(ubuntu_keyring), tf.name],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"GPG signature verification failed for {inrelease_url} using {ubuntu_keyring}: "
                f"{proc.stderr.strip()}"
            )

    expected_src_sha, expected_src_size = parse_inrelease_sha256(
        inrelease_bytes.decode("utf-8", errors="replace"), rel_sources
    )

    r_src = client.get(sources_url)
    _assert_allowed_response_url(r_src)
    r_src.raise_for_status()
    src_bytes = r_src.content
    actual_src_sha = hashlib.sha256(src_bytes).hexdigest()
    if actual_src_sha != expected_src_sha or len(src_bytes) != expected_src_size:
        raise RuntimeError(
            f"Signed Sources.xz integrity mismatch for {sources_url}: "
            f"expected ({expected_src_sha}, {expected_src_size}B), got ({actual_src_sha}, {len(src_bytes)}B)"
        )

    sources_text = lzma.decompress(src_bytes).decode("utf-8", errors="replace")
    return parse_sources_index_checksums(
        sources_text, recipe.upstream.source_name, recipe.upstream.package_version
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
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in allowed_hosts:
        raise ValueError(f"Disallowed source URL host: {url!r}")
    url_basename = PurePosixPath(parsed.path).name
    if url_basename != filename:
        raise ValueError(f"Filename {filename!r} does not match URL basename {url_basename!r}")
    dest = (resolved_out / filename).resolve()
    if not dest.is_relative_to(resolved_out) or dest.parent != resolved_out:
        raise ValueError(f"Destination path {dest} escapes output directory {resolved_out}")
    return dest


def verify_mysql_sources(
    recipe: MysqlRecipe | NginxRecipe,
    out_dir: Path | None = None,
    download: bool = False,
    ubuntu_keyring: Path | None = None,
    require_gpg: bool = False,
) -> dict[str, str]:
    """Verify reachability (HEAD) or download + cryptographically check GPLv2 source archives.

    When download=True:
      1. Enforces strict filename containment inside out_dir (anti path-traversal).
      2. Verifies .dsc Source/Version headers match recipe and confirms PGP signature block.
      3. Performs bidirectional integrity verification between downloaded files and .dsc Checksums-Sha256.
      4. When Ubuntu archive keyring is present (or require_gpg=True), anchors ALL files (.dsc, .orig.tar.*,
         .debian.tar.*) to Ubuntu's GPG-signed snapshot InRelease -> Sources.xz trust chain.
    """
    results: dict[str, str] = {}
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        if not download:
            for sf in recipe.upstream.source_files:
                r = client.head(sf.url)
                _assert_allowed_response_url(r)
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
                dest = _safe_dest_path(out_dir, sf.filename, sf.url)
                fd, tmp_name = tempfile.mkstemp(
                    prefix=f".{sf.filename}.", suffix=".part", dir=str(dest.parent)
                )
                tmp_path = Path(tmp_name)
                staged_files[sf.filename] = (tmp_path, dest)
                with client.stream("GET", sf.url) as resp:
                    _assert_allowed_response_url(resp)
                    resp.raise_for_status()
                    with os.fdopen(fd, "wb") as f:
                        for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                            f.write(chunk)
                        f.flush()
                        os.fsync(f.fileno())
                os.chmod(tmp_path, 0o644)
                results[sf.filename] = sha256_file(tmp_path)

            # Verify .dsc metadata, PGP block presence, and bidirectional checksum alignment
            dsc_entries = [(name, pair[0]) for name, pair in staged_files.items() if name.endswith(".dsc")]
            if len(dsc_entries) != 1:
                raise RuntimeError(f"Expected exactly 1 .dsc file, found {len(dsc_entries)}")
            dsc_name, dsc_tmp_path = dsc_entries[0]
            dsc_text = dsc_tmp_path.read_text(encoding="utf-8", errors="replace")
            if "-----BEGIN PGP SIGNED MESSAGE-----" not in dsc_text:
                raise RuntimeError(f"{dsc_name} is missing an OpenPGP clearsign header")

            dsc_meta = parse_dsc_metadata(dsc_text)
            if dsc_meta.get("Source") != recipe.upstream.source_name:
                raise RuntimeError(
                    f".dsc Source mismatch: expected {recipe.upstream.source_name!r}, got {dsc_meta.get('Source')!r}"
                )
            if dsc_meta.get("Version") != recipe.upstream.package_version:
                raise RuntimeError(
                    f".dsc Version mismatch: expected {recipe.upstream.package_version!r}, got {dsc_meta.get('Version')!r}"
                )

            dsc_checksums = parse_dsc_sha256_checksums(dsc_text)
            if not dsc_checksums:
                raise RuntimeError(f"Failed to parse Checksums-Sha256 from {dsc_name}")

            # Bidirectional set check: downloaded non-dsc files MUST exactly equal .dsc Checksums-Sha256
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

            # Anchor ALL files (including the .dsc itself!) to Ubuntu's GPG-signed InRelease -> Sources.xz
            if signed_archive_checksums is not None:
                for fname, (tmp_path, _) in staged_files.items():
                    if fname not in signed_archive_checksums:
                        raise RuntimeError(
                            f"File {fname} missing from GPG-verified Ubuntu Sources.xz for "
                            f"{recipe.upstream.source_name}={recipe.upstream.package_version}"
                        )
                    exp_sha, exp_size = signed_archive_checksums[fname]
                    act_sha = results[fname]
                    act_size = tmp_path.stat().st_size
                    if act_sha != exp_sha or act_size != exp_size:
                        raise RuntimeError(
                            f"GPG-verified Ubuntu archive mismatch for {fname}: "
                            f"expected ({exp_sha}, {exp_size}B), got ({act_sha}, {act_size}B)"
                        )

            # Only promote verified temporary files into final paths once all checks succeed
            for _, (tmp_path, dest) in staged_files.items():
                os.replace(tmp_path, dest)

            sums_lines = [f"{results[name]}  {name}" for name in sorted(results)]
            atomic_write_text(out_dir / "SHA256SUMS", "\n".join(sums_lines) + "\n")
            return results
        except Exception:
            for _, (tmp_path, _) in staged_files.items():
                tmp_path.unlink(missing_ok=True)
            raise


def verify_debian_sources(
    recipe: RedisRecipe,
    out_dir: Path | None = None,
    download: bool = False,
) -> dict[str, str]:
    """Verify reachability (HEAD) or download + SHA-256 verify Debian LTS source archives."""
    results: dict[str, str] = {}
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        if not download:
            for sf in recipe.upstream.source_files:
                r = client.head(sf.url)
                _assert_allowed_response_url(r, ALLOWED_DEBIAN_SOURCE_HOSTS)
                r.raise_for_status()
                results[sf.filename] = (
                    f"HTTP {r.status_code} ({r.headers.get('content-length', 'unknown')} bytes)"
                )
            return results

        if out_dir is None:
            raise ValueError("out_dir is required when download=True")
        out_dir.mkdir(parents=True, exist_ok=True)

        staged_files: dict[str, tuple[Path, Path]] = {}
        try:
            for sf in recipe.upstream.source_files:
                dest = _safe_dest_path(out_dir, sf.filename, sf.url, ALLOWED_DEBIAN_SOURCE_HOSTS)
                fd, tmp_name = tempfile.mkstemp(
                    prefix=f".{sf.filename}.", suffix=".part", dir=str(dest.parent)
                )
                tmp_path = Path(tmp_name)
                staged_files[sf.filename] = (tmp_path, dest)
                with client.stream("GET", sf.url) as resp:
                    _assert_allowed_response_url(resp, ALLOWED_DEBIAN_SOURCE_HOSTS)
                    resp.raise_for_status()
                    with os.fdopen(fd, "wb") as f:
                        for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                            f.write(chunk)
                        f.flush()
                        os.fsync(f.fileno())
                os.chmod(tmp_path, 0o644)
                actual_sha = sha256_file(tmp_path)
                if actual_sha != sf.sha256:
                    raise RuntimeError(
                        f"Pinned Debian source SHA256 mismatch for {sf.filename}: "
                        f"expected {sf.sha256}, got {actual_sha}"
                    )
                results[sf.filename] = actual_sha

            dsc_entries = [(name, pair[0]) for name, pair in staged_files.items() if name.endswith(".dsc")]
            if len(dsc_entries) != 1:
                raise RuntimeError(f"Expected exactly 1 .dsc file, found {len(dsc_entries)}")
            dsc_name, dsc_tmp_path = dsc_entries[0]
            dsc_text = dsc_tmp_path.read_text(encoding="utf-8", errors="replace")
            dsc_meta = parse_dsc_metadata(dsc_text)
            if dsc_meta.get("Source") != recipe.upstream.source_name:
                raise RuntimeError(
                    f".dsc Source mismatch: expected {recipe.upstream.source_name!r}, got {dsc_meta.get('Source')!r}"
                )
            if dsc_meta.get("Version") != recipe.upstream.package_version:
                raise RuntimeError(
                    f".dsc Version mismatch: expected {recipe.upstream.package_version!r}, got {dsc_meta.get('Version')!r}"
                )
            dsc_checksums = parse_dsc_sha256_checksums(dsc_text)
            for fname, (expected_sha, expected_size) in dsc_checksums.items():
                if fname not in staged_files:
                    raise RuntimeError(f"Missing file listed in .dsc: {fname}")
                if results[fname] != expected_sha or staged_files[fname][0].stat().st_size != expected_size:
                    raise RuntimeError(f".dsc checksum mismatch for {fname}")

            for _, (tmp_path, dest) in staged_files.items():
                os.replace(tmp_path, dest)

            sums_lines = [f"{results[name]}  {name}" for name in sorted(results)]
            atomic_write_text(out_dir / "SHA256SUMS", "\n".join(sums_lines) + "\n")
            return results
        except Exception:
            for _, (tmp_path, _) in staged_files.items():
                tmp_path.unlink(missing_ok=True)
            raise
