from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from openels.models import MysqlRecipe, RuntimePhpRecipe


def merge_custom_spdx(
    syft_spdx: dict[str, Any],
    recipe: MysqlRecipe | RuntimePhpRecipe,
    image_ref: str,
    image_digest: str,
    variant: str | None = None,
) -> dict[str, Any]:
    """Enrich a Syft OS-layer SPDX SBOM with OpenELS source-compiled component metadata.

    For source-compiled runtimes (where OS package scanners like Trivy/Syft cannot see
    /usr/local/bin/php version or backport commit), this injects an explicit SPDX package
    record with purl, pinned upstream commit, and patch_level.
    """
    merged = json.loads(json.dumps(syft_spdx))
    packages: list[dict[str, Any]] = merged.setdefault("packages", [])
    relationships: list[dict[str, Any]] = merged.setdefault("relationships", [])

    if isinstance(recipe, RuntimePhpRecipe):
        variant_suffix = f"-{variant}" if variant else ""
        spdx_id = f"SPDXRef-OpenELS-for-PHP-{recipe.series.replace('.', '-')}{variant_suffix}"
        purl = (
            f"pkg:generic/openels-for-php@{recipe.upstream.upstream_base_version}"
            f"?series={recipe.series}&patch_level={recipe.upstream.patch_level}"
            f"&commit={recipe.upstream.commit}"
        )
        custom_pkg: dict[str, Any] = {
            "name": "openels-for-php",
            "SPDXID": spdx_id,
            "versionInfo": f"{recipe.upstream.upstream_base_version}+{recipe.upstream.patch_level}",
            "supplier": "Organization: OpenELS (https://openels.org)",
            "downloadLocation": f"{recipe.upstream.repository}/commit/{recipe.upstream.commit}",
            "filesAnalyzed": False,
            "licenseConcluded": recipe.licensing.primary_license,
            "licenseDeclared": recipe.licensing.primary_license,
            "copyrightText": "NOASSERTION",
            "comment": (
                f"Source-compiled community build (OpenELS for PHP {recipe.series}) from "
                f"{recipe.upstream.repository} branch {recipe.upstream.branch} @ {recipe.upstream.commit}. "
                f"Image: {image_ref} ({image_digest}). "
                "Named using the 'Foo for PHP' pattern per PHP License 3.01 Clause 4."
            ),
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl,
                }
            ],
        }
        # Avoid duplicate injection if re-run
        if not any(p.get("SPDXID") == spdx_id for p in packages):
            packages.append(custom_pkg)
            doc_targets = merged.get("documentDescribes") or ["SPDXRef-DOCUMENT"]
            parent_id = doc_targets[0]
            relationships.append(
                {
                    "spdxElementId": parent_id,
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": spdx_id,
                }
            )
    elif isinstance(recipe, MysqlRecipe):
        # Record OpenELS provenance annotation on the SPDX document
        annotations = merged.setdefault("annotations", [])
        annotations.append(
            {
                "annotationDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "annotationType": "OTHER",
                "annotator": "Organization: OpenELS (https://openels.org)",
                "comment": (
                    f"OpenELS MySQL {recipe.series} Compat ({image_ref}@{image_digest}) "
                    f"packaging {recipe.upstream.provider} "
                    f"{recipe.upstream.source_name}={recipe.upstream.package_version} "
                    f"(snapshot={recipe.base_image.apt_snapshot})"
                ),
            }
        )

    return merged


def generate_openvex(
    recipe: MysqlRecipe | RuntimePhpRecipe,
    image_ref: str,
    image_digest: str,
    vuln_ids: list[str],
    verified_cross_checked_ids: set[str] | None = None,
    variant: str | None = None,
) -> dict[str, Any]:
    """Generate a standards-compliant OpenVEX v0.2.0 document.

    Explicitly separates cross-checked advisories from upstream changelog/NEWS claimed
    backports so downstream auditors never confuse claim provenance.
    """
    verified = verified_cross_checked_ids or set()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    product_id = f"pkg:oci/{recipe.image_repo}@{image_digest}?repository_url=ghcr.io/{recipe.org}"
    if isinstance(recipe, RuntimePhpRecipe):
        subcomponent = (
            f"pkg:generic/openels-for-php@{recipe.upstream.upstream_base_version}"
            f"?series={recipe.series}&patch_level={recipe.upstream.patch_level}"
            f"&commit={recipe.upstream.commit}"
        )
        upstream_ref = f"{recipe.upstream.repository}/commit/{recipe.upstream.commit}"
        doc_tag = recipe.immutable_tag(variant or recipe.variants[0])
    else:
        subcomponent = (
            f"pkg:deb/ubuntu/mysql-server-{recipe.series}@{recipe.upstream.package_version}"
            f"?distro=ubuntu-24.04"
        )
        upstream_ref = recipe.upstream.changelog_url
        doc_tag = recipe.tags.immutable

    statements: list[dict[str, Any]] = []
    for vid in sorted(set(vuln_ids)):
        verification_tier = (
            "verified_upstream_advisory_cross_checked"
            if vid in verified
            else "upstream_changelog_or_news_claimed_backport"
        )
        statements.append(
            {
                "vulnerability": {"name": vid},
                "timestamp": now_iso,
                "products": [
                    {
                        "@id": product_id,
                        "subcomponents": [{"@id": subcomponent}],
                    }
                ],
                "status": "fixed",
                "status_notes": (
                    f"Verification tier: {verification_tier}. "
                    f"Backport present in {recipe.upstream.provider} ({upstream_ref})."
                ),
            }
        )

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://openels.org/vex/{recipe.image_repo}/{doc_tag}",
        "author": "OpenELS Security Team (https://openels.org)",
        "timestamp": now_iso,
        "version": 1,
        "tooling": "openels-tools/0.1.0",
        "statements": statements,
    }


@dataclass(frozen=True)
class InstalledDebPackage:
    binary_package: str
    source_package: str
    source_version: str
    binary_version: str
    is_gpl_or_lgpl: bool


# Read-only shell snippet executed inside a container to inspect dpkg database + copyright files
_CONTAINER_DPKG_INSPECT_SCRIPT = r"""
dpkg-query -W -f='${binary:Package}\t${source:Package}\t${source:Version}\t${Version}\n' | \
while IFS="$(printf '\t')" read -r bin src sver bver; do
  [ -n "$src" ] || src="$bin"
  [ -n "$sver" ] || sver="$bver"
  cfile="/usr/share/doc/${bin}/copyright"
  gpl="0"
  if [ -f "$cfile" ] && grep -qiE 'GNU (Lesser |Library )?General Public License|\bL?GPL(-[0-9]|v[0-9]|\b)' "$cfile"; then
    gpl="1"
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$bin" "$src" "$sver" "$bver" "$gpl"
done
"""


def parse_dpkg_inspection_tsv(tsv_text: str) -> list[InstalledDebPackage]:
    rows: list[InstalledDebPackage] = []
    for line in tsv_text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        bin_pkg, src_pkg, src_ver, bin_ver = parts[0], parts[1], parts[2], parts[3]
        src_pkg = src_pkg or bin_pkg
        src_ver = src_ver or bin_ver
        # Default True if 5th column omitted (conservative GPL fallback)
        is_gpl = True if len(parts) < 5 else (parts[4].strip() == "1")
        rows.append(
            InstalledDebPackage(
                binary_package=bin_pkg,
                source_package=src_pkg,
                source_version=src_ver,
                binary_version=bin_ver,
                is_gpl_or_lgpl=is_gpl,
            )
        )
    return rows


def inspect_image_dpkg_packages(local_image_tag: str) -> list[InstalledDebPackage]:
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            local_image_tag,
            "-c",
            _CONTAINER_DPKG_INSPECT_SCRIPT,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return parse_dpkg_inspection_tsv(proc.stdout)


def _snapshot_pool_hint(recipe: MysqlRecipe | RuntimePhpRecipe, source_pkg: str) -> str:
    prefix = source_pkg[:4] if source_pkg.startswith("lib") else source_pkg[:1]
    snap = recipe.base_image.apt_snapshot
    if isinstance(recipe, MysqlRecipe):
        return f"https://snapshot.ubuntu.com/ubuntu/{snap}/pool/main/{prefix}/{source_pkg}/"
    return f"http://snapshot.debian.org/archive/debian/{snap}/pool/main/{prefix}/{source_pkg}/"


def build_gpl_source_manifest(
    recipe: MysqlRecipe | RuntimePhpRecipe,
    recipe_rel_path: str,
    image_ref: str,
    image_digest: str,
    packages: list[InstalledDebPackage],
) -> dict[str, Any]:
    """Generate full-image GPL/LGPL corresponding source manifest (Gate G5)."""
    now = datetime.now(timezone.utc)
    offer_years = max(3, recipe.licensing.written_offer_years)
    valid_until = (now + timedelta(days=365 * offer_years + 1)).strftime("%Y-%m-%d")

    grouped: dict[tuple[str, str], list[str]] = {}
    for pkg in packages:
        if not pkg.is_gpl_or_lgpl:
            continue
        key = (pkg.source_package, pkg.source_version)
        grouped.setdefault(key, []).append(pkg.binary_package)

    source_entries = [
        {
            "source_package": src_pkg,
            "source_version": src_ver,
            "binary_packages": sorted(set(bins)),
            "snapshot_pool_url": _snapshot_pool_hint(recipe, src_pkg),
        }
        for (src_pkg, src_ver), bins in sorted(grouped.items())
    ]

    primary_sources: list[dict[str, str]] = []
    if isinstance(recipe, MysqlRecipe):
        primary_sources = [sf.model_dump() for sf in recipe.upstream.source_files]
    elif isinstance(recipe, RuntimePhpRecipe):
        primary_sources = [
            {
                "filename": f"php-src-security-{recipe.upstream.commit}.tar.gz",
                "url": f"{recipe.upstream.repository}/archive/{recipe.upstream.commit}.tar.gz",
            }
        ]

    return {
        "schema_version": 1,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image_ref": image_ref,
        "image_digest": image_digest,
        "recipe": recipe_rel_path,
        "base_image": recipe.base_image.model_dump(),
        "total_dpkg_packages_inspected": len(packages),
        "gpl_lgpl_source_package_count": len(source_entries),
        "written_offer": {
            "gpl_section": "GPLv2 Section 3(b) / LGPL",
            "valid_years": offer_years,
            "valid_until": valid_until,
            "embedded_in_image_path": "/usr/share/doc/openels/SOURCE-OFFER.txt",
            "request_channel": f"https://github.com/{recipe.org}/openels/issues",
        },
        "primary_source_archives": primary_sources,
        "gpl_lgpl_source_packages": source_entries,
    }
