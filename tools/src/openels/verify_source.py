from __future__ import annotations

import hashlib
import re
from pathlib import Path

import httpx

from openels.models import MysqlRecipe

DSC_SHA256_LINE_RE = re.compile(r"^\s+([0-9a-f]{64})\s+(\d+)\s+(\S+)\s*$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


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


def verify_mysql_sources(
    recipe: MysqlRecipe,
    out_dir: Path | None = None,
    download: bool = False,
) -> dict[str, str]:
    """Verify reachability (HEAD) or download + cryptographically check GPLv2 source archives.

    When download=True, parses the Ubuntu .dsc Checksums-Sha256 block and verifies that
    every downloaded .orig.tar.* and .debian.tar.* matches the signed .dsc manifest,
    and writes SHA256SUMS into out_dir.
    """
    results: dict[str, str] = {}
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        if not download:
            for sf in recipe.upstream.source_files:
                r = client.head(sf.url)
                r.raise_for_status()
                results[sf.filename] = f"HTTP {r.status_code} ({r.headers.get('content-length', 'unknown')} bytes)"
            return results

        if out_dir is None:
            raise ValueError("out_dir is required when download=True")
        out_dir.mkdir(parents=True, exist_ok=True)

        downloaded: dict[str, Path] = {}
        for sf in recipe.upstream.source_files:
            dest = out_dir / sf.filename
            with client.stream("GET", sf.url) as resp:
                resp.raise_for_status()
                with dest.open("wb") as f:
                    for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                        f.write(chunk)
            downloaded[sf.filename] = dest
            results[sf.filename] = sha256_file(dest)

        # Cryptographically cross-verify downloaded tarballs against the .dsc Checksums-Sha256 section
        dsc_files = [p for name, p in downloaded.items() if name.endswith(".dsc")]
        if not dsc_files:
            raise RuntimeError("No .dsc file found in downloaded source archives")
        dsc_checksums = parse_dsc_sha256_checksums(dsc_files[0].read_text(encoding="utf-8", errors="replace"))
        if not dsc_checksums:
            raise RuntimeError(f"Failed to parse Checksums-Sha256 from {dsc_files[0].name}")

        for fname, (expected_sha, expected_size) in dsc_checksums.items():
            if fname not in downloaded:
                raise RuntimeError(f"Missing file listed in .dsc: {fname}")
            actual_sha = results[fname]
            actual_size = downloaded[fname].stat().st_size
            if actual_sha != expected_sha or actual_size != expected_size:
                raise RuntimeError(
                    f"Integrity mismatch for {fname}: expected ({expected_sha}, {expected_size}B), "
                    f"got ({actual_sha}, {actual_size}B)"
                )

        sums_lines = [f"{results[name]}  {name}" for name in sorted(results)]
        (out_dir / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
        return results
