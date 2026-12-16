from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from openels.models import (
    DIGEST_RE,
    SHA256_HEX_RE,
    MysqlRecipe,
    NginxRecipe,
    PostgresRecipe,
    Recipe,
    RedisRecipe,
    RuntimePhpRecipe,
)
from openels.rpm_utils import evaluate_rpm_license

SPDX_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9.-]+")


def _validate_variant_for_recipe(recipe: Recipe, variant: str | None) -> str | None:
    if variant is None:
        return None
    if variant not in recipe.variants:
        raise ValueError(
            f"Invalid --variant {variant!r} for {recipe.product_type} {recipe.series}; "
            f"allowed variants: {list(recipe.variants)}"
        )
    return variant


def _sanitize_spdx_id(raw: str) -> str:
    return SPDX_ID_SAFE_RE.sub("-", raw)


def _build_purl(base_type_and_name: str, version: str, qualifiers: dict[str, str] | None = None) -> str:
    """Build a purl-spec compliant Package URL with percent-encoded, key-sorted qualifiers."""
    encoded_ver = quote(version, safe=".:+-~")
    purl = f"{base_type_and_name}@{encoded_ver}"
    if qualifiers:
        parts = [f"{k}={quote(v, safe='')}" for k, v in sorted(qualifiers.items())]
        purl = f"{purl}?{'&'.join(parts)}"
    return purl


def merge_custom_spdx(
    syft_spdx: dict[str, Any],
    recipe: Recipe,
    image_ref: str,
    image_digest: str,
    variant: str | None = None,
) -> dict[str, Any]:
    """Enrich a Syft OS-layer SPDX SBOM with OpenELS source-compiled component metadata.

    For source-compiled runtimes (where OS package scanners like Trivy/Syft cannot see
    /usr/local/bin/php version or backport commit), this injects an explicit SPDX package
    record with canonical purl, pinned upstream commit, and patch_level.
    """
    if not DIGEST_RE.match(image_digest):
        raise ValueError(f"image_digest must match sha256:<64hex>, got: {image_digest!r}")
    variant = _validate_variant_for_recipe(recipe, variant)

    merged = json.loads(json.dumps(syft_spdx))
    packages: list[dict[str, Any]] = merged.setdefault("packages", [])
    relationships: list[dict[str, Any]] = merged.setdefault("relationships", [])
    doc_describes: list[str] = merged.setdefault("documentDescribes", [])

    if isinstance(recipe, RuntimePhpRecipe):
        variant_suffix = f"-{variant}" if variant else ""
        spdx_id = _sanitize_spdx_id(
            f"SPDXRef-OpenELS-{recipe.image_repo}-{recipe.series.replace('.', '-')}{variant_suffix}"
        )
        purl = _build_purl(
            f"pkg:generic/{recipe.image_repo}",
            recipe.upstream.upstream_base_version,
            {
                "commit": recipe.upstream.commit,
                "patch_level": recipe.upstream.patch_level,
                "series": recipe.series,
            },
        )
        custom_pkg: dict[str, Any] = {
            "name": recipe.image_repo,
            "SPDXID": spdx_id,
            "versionInfo": f"{recipe.upstream.upstream_base_version}+{recipe.upstream.patch_level}",
            "supplier": "Organization: OpenELS (https://openels.org)",
            "downloadLocation": f"git+{recipe.upstream.repository}.git@{recipe.upstream.commit}",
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
            parent_id = doc_describes[0] if doc_describes else "SPDXRef-DOCUMENT"
            relationships.append(
                {
                    "spdxElementId": parent_id,
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": spdx_id,
                }
            )
        if spdx_id not in doc_describes:
            doc_describes.append(spdx_id)
    elif isinstance(recipe, (MysqlRecipe, NginxRecipe, RedisRecipe)):
        # Record OpenELS provenance annotation on the SPDX document (idempotent)
        annotations = merged.setdefault("annotations", [])
        comment = (
            f"OpenELS {recipe.product_type} {recipe.series} Compat ({image_ref}@{image_digest}) "
            f"packaging {recipe.upstream.provider} "
            f"{recipe.upstream.source_name}={recipe.upstream.package_version} "
            f"(snapshot={recipe.base_image.apt_snapshot})"
        )
        if not any(a.get("comment") == comment for a in annotations):
            annotations.append(
                {
                    "annotationDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "annotationType": "OTHER",
                    "annotator": "Organization: OpenELS (https://openels.org)",
                    "comment": comment,
                }
            )
    elif isinstance(recipe, PostgresRecipe):
        annotations = merged.setdefault("annotations", [])
        comment = (
            f"OpenELS PostgreSQL {recipe.series} Compat ({image_ref}@{image_digest}) "
            f"packaging {recipe.upstream.provider} "
            f"{recipe.upstream.source_name}={recipe.upstream.package_evr} "
            f"(AlmaLinux {recipe.base_image.el_minor}, glibc={recipe.base_image.glibc_version}, "
            f"openssl={recipe.base_image.openssl_series}.x)"
        )
        if not any(a.get("comment") == comment for a in annotations):
            annotations.append(
                {
                    "annotationDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "annotationType": "OTHER",
                    "annotator": "Organization: OpenELS (https://openels.org)",
                    "comment": comment,
                }
            )

    return merged


def generate_openvex(
    recipe: Recipe,
    image_ref: str,
    image_digest: str,
    vuln_ids: list[str],
    verified_fixed_ids: set[str] | None = None,
    not_affected_ids: set[str] | None = None,
    advisory_details: dict[str, str] | None = None,
    variant: str | None = None,
    doc_version: int = 1,
) -> dict[str, Any]:
    """Generate a standards-compliant OpenVEX v0.2.0 document.

    Strictly avoids false-negative suppression:
      - Only emits status="fixed" for IDs explicitly verified via structured upstream advisories
        (e.g. Ubuntu CVE API status=released & image_version >= fixed_version, or published php-src GHSA).
      - Emits status="not_affected" (with justification) when upstream confirms not-affected.
      - Emits status="under_investigation" for changelog/NEWS-only mentions that have not been
        independently cross-verified via structured advisory APIs.
    """
    if not DIGEST_RE.match(image_digest):
        raise ValueError(f"image_digest must match sha256:<64hex>, got: {image_digest!r}")
    variant = _validate_variant_for_recipe(recipe, variant)

    verified_fixed = verified_fixed_ids or set()
    not_affected = (not_affected_ids or set()) - verified_fixed
    details = advisory_details or {}
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    short_digest = image_digest.removeprefix("sha256:")[:12]

    product_id = _build_purl(
        f"pkg:oci/{recipe.image_repo}",
        image_digest,
        {"repository_url": f"ghcr.io/{recipe.org}"},
    )
    if isinstance(recipe, RuntimePhpRecipe):
        subcomponent = _build_purl(
            f"pkg:generic/{recipe.image_repo}",
            recipe.upstream.upstream_base_version,
            {
                "commit": recipe.upstream.commit,
                "patch_level": recipe.upstream.patch_level,
                "series": recipe.series,
            },
        )
        upstream_ref = f"{recipe.upstream.repository}/commit/{recipe.upstream.commit}"
        doc_tag = recipe.immutable_tag(variant or recipe.variants[0])
    elif isinstance(recipe, RedisRecipe):
        subcomponent = _build_purl(
            f"pkg:deb/debian/{recipe.upstream.source_name}",
            recipe.upstream.package_version,
            {"distro": f"debian-{recipe.upstream.suite}"},
        )
        upstream_ref = recipe.upstream.security_tracker_url
        doc_tag = recipe.tags.immutable
    elif isinstance(recipe, PostgresRecipe):
        subcomponent = _build_purl(
            f"pkg:rpm/almalinux/{recipe.upstream.source_name}",
            recipe.upstream.package_evr,
            {"distro": f"almalinux-{recipe.base_image.el_major}"},
        )
        upstream_ref = recipe.upstream.errata_feed_url
        doc_tag = recipe.tags.immutable
    else:
        subcomponent = _build_purl(
            f"pkg:deb/ubuntu/{recipe.upstream.source_name}",
            recipe.upstream.package_version,
            {"distro": f"ubuntu-{recipe.upstream.series}"},
        )
        upstream_ref = recipe.upstream.changelog_url
        doc_tag = recipe.tags.immutable

    statements: list[dict[str, Any]] = []
    for vid in sorted(set(vuln_ids)):
        extra = f" Evidence: {details[vid]}." if vid in details else ""
        if vid in verified_fixed:
            stmt: dict[str, Any] = {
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
                    f"Verification tier: verified_upstream_advisory_cross_checked. "
                    f"Fix confirmed in {recipe.upstream.provider} ({upstream_ref}).{extra}"
                ),
            }
        elif vid in not_affected:
            # OpenVEX v0.2.0 permits impact_statement on not_affected without fabricating a specific
            # justification code when upstream only declares a release-level 'not-affected' status.
            stmt = {
                "vulnerability": {"name": vid},
                "timestamp": now_iso,
                "products": [
                    {
                        "@id": product_id,
                        "subcomponents": [{"@id": subcomponent}],
                    }
                ],
                "status": "not_affected",
                "impact_statement": (
                    f"Upstream security tracker ({recipe.upstream.provider}) explicitly marks "
                    f"this series/package as not-affected ({upstream_ref}).{extra}"
                ),
                "status_notes": (
                    f"Verification tier: verified_upstream_advisory_cross_checked. "
                    f"Upstream advisory marks this series not-affected ({upstream_ref}).{extra}"
                ),
            }
        else:
            stmt = {
                "vulnerability": {"name": vid},
                "timestamp": now_iso,
                "products": [
                    {
                        "@id": product_id,
                        "subcomponents": [{"@id": subcomponent}],
                    }
                ],
                "status": "under_investigation",
                "status_notes": (
                    f"Verification tier: upstream_changelog_or_news_claimed_backport. "
                    f"Referenced in {recipe.upstream.provider} ({upstream_ref}) but not yet "
                    f"independently confirmed via structured advisory API; left under_investigation "
                    f"to avoid premature alert suppression.{extra}"
                ),
            }
        statements.append(stmt)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://openels.org/vex/{recipe.image_repo}/{doc_tag}/{short_digest}",
        "author": "OpenELS Security Team (https://openels.org)",
        "timestamp": now_iso,
        "version": doc_version,
        "tooling": "openels-tools/0.2.0",
        "statements": statements,
    }


@dataclass(frozen=True)
class InstalledDebPackage:
    binary_package: str
    source_package: str
    source_version: str
    binary_version: str
    is_gpl_or_lgpl: bool


# Read-only shell snippet executed inside a container to inspect dpkg database + copyright files.
# Uses ${Package} (arch-unqualified, e.g. 'libc6') for /usr/share/doc/${pkg}/copyright so
# Multi-Arch packages (whose ${binary:Package} is 'libc6:amd64') are never missed.
_CONTAINER_DPKG_INSPECT_SCRIPT = r"""
dpkg-query -W -f='${binary:Package}\t${Package}\t${source:Package}\t${source:Version}\t${Version}\n' | \
while IFS="$(printf '\t')" read -r bin pkg src sver bver; do
  [ -n "$pkg" ] || pkg="${bin%%:*}"
  [ -n "$src" ] || src="$pkg"
  [ -n "$sver" ] || sver="$bver"
  cfile="/usr/share/doc/${pkg}/copyright"
  if [ ! -f "$cfile" ] && [ -f "/usr/share/doc/${bin}/copyright" ]; then
    cfile="/usr/share/doc/${bin}/copyright"
  fi
  gpl="0"
  if [ ! -f "$cfile" ]; then
    gpl="1"
  elif grep -qiE '(GNU )?(Lesser |Library |Affero )?General Public License|\b(A|L)?GPL([-v]?[0-9]|\b)' "$cfile"; then
    gpl="1"
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$bin" "$src" "$sver" "$bver" "$gpl"
done
"""


def parse_dpkg_inspection_tsv(tsv_text: str) -> list[InstalledDebPackage]:
    rows: list[InstalledDebPackage] = []
    for lineno, raw_line in enumerate(tsv_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) not in (4, 5):
            raise ValueError(
                f"Malformed dpkg inspection TSV at line {lineno}: expected 4 or 5 tab-separated fields, "
                f"got {len(parts)}: {raw_line!r}"
            )
        bin_pkg, src_pkg, src_ver, bin_ver = parts[0], parts[1], parts[2], parts[3]
        if not bin_pkg or not bin_ver:
            raise ValueError(f"Empty binary package or version in dpkg TSV at line {lineno}: {raw_line!r}")
        src_pkg = src_pkg or bin_pkg.split(":", 1)[0]
        src_ver = src_ver or bin_ver
        if len(parts) == 4:
            is_gpl = True
        else:
            flag = parts[4].strip()
            if flag not in ("0", "1"):
                raise ValueError(f"Invalid GPL flag {flag!r} at line {lineno}: expected '0' or '1'")
            is_gpl = flag == "1"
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
            "--network",
            "none",
            "--read-only",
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


def _snapshot_pool_hints(recipe: Recipe, source_pkg: str, source_ver: str = "") -> list[str]:
    prefix = source_pkg[:4] if source_pkg.startswith("lib") else source_pkg[:1]
    snap = recipe.base_image.apt_snapshot
    if isinstance(recipe, (MysqlRecipe, NginxRecipe)):
        return [f"https://snapshot.ubuntu.com/ubuntu/{snap}/pool/main/{prefix}/{source_pkg}/"]
    deb_main = f"https://snapshot.debian.org/archive/debian/{snap}/pool/main/{prefix}/{source_pkg}/"
    deb_sec = f"https://snapshot.debian.org/archive/debian-security/{snap}/pool/updates/main/{prefix}/{source_pkg}/"
    if isinstance(recipe, RedisRecipe) or "+deb" in source_ver or "~deb" in source_ver:
        return [deb_sec, deb_main]
    return [deb_main, deb_sec]


def build_gpl_source_manifest(
    recipe: Recipe,
    recipe_rel_path: str,
    image_ref: str,
    image_digest: str,
    packages: list[InstalledDebPackage],
    primary_source_sha256s: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Generate full-image GPL/LGPL corresponding source manifest (Gate G5)."""
    if not DIGEST_RE.match(image_digest):
        raise ValueError(f"image_digest must match sha256:<64hex>, got: {image_digest!r}")

    now = datetime.now(timezone.utc)
    offer_years = max(3, recipe.licensing.written_offer_years)
    valid_until = (now + timedelta(days=365 * offer_years + 1)).strftime("%Y-%m-%d")
    sha_map = primary_source_sha256s or {}

    grouped: dict[tuple[str, str], list[str]] = {}
    for pkg in packages:
        if not pkg.is_gpl_or_lgpl:
            continue
        key = (pkg.source_package, pkg.source_version)
        grouped.setdefault(key, []).append(pkg.binary_package)

    source_entries = []
    for (src_pkg, src_ver), bins in sorted(grouped.items()):
        urls = _snapshot_pool_hints(recipe, src_pkg, src_ver)
        source_entries.append(
            {
                "source_package": src_pkg,
                "source_version": src_ver,
                "binary_packages": sorted(set(bins)),
                "snapshot_pool_url": urls[0],
                "snapshot_pool_urls": urls,
            }
        )

    primary_sources: list[dict[str, str]] = []
    if isinstance(recipe, (MysqlRecipe, NginxRecipe, RedisRecipe)):
        for sf in recipe.upstream.source_files:
            entry = sf.model_dump()
            if sf.filename in sha_map:
                entry["sha256"] = sha_map[sf.filename]
            primary_sources.append(entry)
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


@dataclass(frozen=True)
class InstalledRpmPackage:
    name: str
    evr: str
    arch: str
    sourcerpm: str
    license_expr: str
    requires_copyleft: bool
    contains_any_copyleft: bool
    copyleft_atoms: tuple[str, ...]
    license_parse_error: str | None = None


_CONTAINER_RPM_INSPECT_CMD = (
    "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t%{LICENSE}\\n' | sort"
)


def parse_rpm_inspection_tsv(tsv_text: str) -> list[InstalledRpmPackage]:
    """Parse rpm -qa TSV output and evaluate every %{LICENSE} via structured SPDX/Fedora AST parser."""
    rows: list[InstalledRpmPackage] = []
    for lineno, raw_line in enumerate(tsv_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 5:
            raise ValueError(
                f"Malformed rpm inspection TSV at line {lineno}: expected 5 tab-separated fields, "
                f"got {len(parts)}: {raw_line!r}"
            )
        name, evr, arch, srpm, lic_expr = (p.strip() for p in parts)
        if not name or not evr:
            raise ValueError(f"Empty package name or EVR in rpm TSV at line {lineno}: {raw_line!r}")
        if name == "gpg-pubkey":
            # RPM database GPG pubkey pseudo-entry (no binary payload or SRPM)
            continue
        if not srpm or srpm == "(none)":
            # Never silently drop real installed RPMs lacking SOURCERPM (Gate G5 fail-closed, P1-1)
            srpm = f"<MISSING-SOURCERPM:{name}-{evr}.{arch}>"
        lic_eval = evaluate_rpm_license(lic_expr)
        rows.append(
            InstalledRpmPackage(
                name=name,
                evr=evr,
                arch=arch,
                sourcerpm=srpm,
                license_expr=lic_expr,
                requires_copyleft=lic_eval.requires_copyleft,
                contains_any_copyleft=lic_eval.contains_any_copyleft,
                copyleft_atoms=lic_eval.copyleft_atoms,
                license_parse_error=lic_eval.parse_error,
            )
        )
    return rows


def inspect_image_rpm_packages(local_image_tag: str) -> list[InstalledRpmPackage]:
    """Inspect all installed RPMs inside an OCI container image (read-only, network-isolated)."""
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--entrypoint",
            "/bin/sh",
            local_image_tag,
            "-c",
            _CONTAINER_RPM_INSPECT_CMD,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return parse_rpm_inspection_tsv(proc.stdout)


def build_rpm_copyleft_source_manifest(
    *,
    recipe: PostgresRecipe,
    recipe_rel_path: str,
    image_ref: str,
    image_digest: str,
    packages: list[InstalledRpmPackage],
    srpm_archive_index: dict[str, Any] | None = None,
    primary_source_sha256s: dict[str, str] | None = None,
    require_complete_archive: bool = False,
) -> dict[str, Any]:
    """Generate full-image RPM Copyleft SRPM manifest & enforce Gate G5 100% archive mapping."""
    if not DIGEST_RE.match(image_digest):
        raise ValueError(f"image_digest must match sha256:<64hex>, got: {image_digest!r}")

    now = datetime.now(timezone.utc)
    offer_years = max(3, recipe.licensing.written_offer_years)
    valid_until = (now + timedelta(days=365 * offer_years + 1)).strftime("%Y-%m-%d")
    sha_map = primary_source_sha256s or {}

    archive_by_srpm: dict[str, dict[str, Any]] = {}
    if srpm_archive_index is not None:
        if srpm_archive_index.get("base_image_digest") != recipe.base_image.digest:
            raise ValueError(
                f"SRPM archive index base_image_digest mismatch: "
                f"{srpm_archive_index.get('base_image_digest')!r} != {recipe.base_image.digest!r}"
            )
        for item in srpm_archive_index.get("srpms", []):
            archive_by_srpm[item["filename"]] = item

    copyleft_grouped: dict[str, list[InstalledRpmPackage]] = {}
    dual_or_exempt_grouped: dict[str, list[InstalledRpmPackage]] = {}
    for pkg in packages:
        if pkg.requires_copyleft:
            copyleft_grouped.setdefault(pkg.sourcerpm, []).append(pkg)
        elif pkg.contains_any_copyleft:
            dual_or_exempt_grouped.setdefault(pkg.sourcerpm, []).append(pkg)

    # Remove any SRPM from dual_or_exempt if another subpackage from the same SRPM requires copyleft
    for srpm in list(dual_or_exempt_grouped):
        if srpm in copyleft_grouped:
            del dual_or_exempt_grouped[srpm]

    base_bundle_sha = ""
    inc_bundle_sha = ""
    base_reused = False
    if srpm_archive_index is not None:
        base_bundle_sha = str(srpm_archive_index.get("base_bundle_sha256") or "")
        inc_bundle_sha = str(srpm_archive_index.get("incremental_bundle_sha256") or "")
        base_reused = srpm_archive_index.get("base_bundle_reused") is True

    source_entries: list[dict[str, Any]] = []
    missing_archive: list[str] = []
    for srpm, bins in sorted(copyleft_grouped.items()):
        arch_info = archive_by_srpm.get(srpm)
        effectively_archived = False
        archive_gap_reason: str | None = None
        if srpm.startswith("<MISSING-SOURCERPM:"):
            archive_gap_reason = "no SOURCERPM recorded in rpmdb"
        elif arch_info is None:
            archive_gap_reason = "missing from srpm-archive-index.json"
        else:
            srpm_sha = str(arch_info.get("sha256") or "")
            layer = str(arch_info.get("layer") or "")
            bundled = arch_info.get("downloaded_and_bundled") is True
            if not SHA256_HEX_RE.match(srpm_sha):
                archive_gap_reason = "invalid or missing SRPM sha256"
            elif layer == "base":
                if not bundled:
                    archive_gap_reason = "base SRPM was not downloaded_and_bundled=True"
                elif not SHA256_HEX_RE.match(base_bundle_sha):
                    archive_gap_reason = "missing or invalid base_bundle_sha256"
                else:
                    effectively_archived = True
            elif layer == "incremental":
                if not bundled:
                    archive_gap_reason = "incremental SRPM was not downloaded_and_bundled=True"
                elif not SHA256_HEX_RE.match(inc_bundle_sha):
                    archive_gap_reason = "missing or invalid incremental_bundle_sha256"
                else:
                    effectively_archived = True
            else:
                archive_gap_reason = f"invalid archive layer {layer!r}"

        if not effectively_archived:
            missing_archive.append(f"{srpm} ({archive_gap_reason})")

        entry: dict[str, Any] = {
            "sourcerpm": srpm,
            "binary_packages": sorted({f"{b.name}-{b.evr}.{b.arch}" for b in bins}),
            "license_expressions": sorted({b.license_expr for b in bins}),
            "copyleft_atoms": sorted({a for b in bins for a in b.copyleft_atoms}),
            "license_parse_warnings": sorted(
                {b.license_parse_error for b in bins if b.license_parse_error}
            ),
            "archived": effectively_archived,
        }
        if archive_gap_reason:
            entry["archive_gap_reason"] = archive_gap_reason
        if arch_info is not None:
            entry["sha256"] = arch_info.get("sha256")
            entry["size_bytes"] = arch_info.get("size_bytes")
            entry["repo_id"] = arch_info.get("repo_id")
            entry["layer"] = arch_info.get("layer")
            entry["downloaded_and_bundled"] = arch_info.get("downloaded_and_bundled") is True
            entry["archive_release_tag"] = arch_info.get("archive_release_tag")
            entry["archive_asset_name"] = arch_info.get("archive_asset_name")
            entry["upstream_url"] = arch_info.get("upstream_url")
        source_entries.append(entry)

    if require_complete_archive and missing_archive:
        raise RuntimeError(
            f"Gate G5 failure: {len(missing_archive)} installed Copyleft SRPM(s) lack a verified "
            f"bundled archive entry with valid bundle SHA-256: {missing_archive}"
        )

    dual_exempt_entries = [
        {
            "sourcerpm": srpm,
            "binary_packages": sorted({f"{b.name}-{b.evr}.{b.arch}" for b in bins}),
            "license_expressions": sorted({b.license_expr for b in bins}),
            "note": "Disjunctive OR expression includes a non-copyleft branch elected under SPDX/Fedora semantics.",
        }
        for srpm, bins in sorted(dual_or_exempt_grouped.items())
    ]

    primary_srpm_entry = recipe.upstream.primary_srpm.model_dump()
    if recipe.upstream.primary_srpm.filename in sha_map:
        primary_srpm_entry["verified_download_sha256"] = sha_map[recipe.upstream.primary_srpm.filename]

    return {
        "schema_version": 2,
        "package_manager": "rpm",
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image_ref": image_ref,
        "image_digest": image_digest,
        "recipe": recipe_rel_path,
        "base_image": recipe.base_image.model_dump(),
        "total_rpm_packages_inspected": len(packages),
        "gpl_lgpl_source_package_count": len(source_entries),
        "copyleft_srpms_archived_count": len(source_entries) - len(missing_archive),
        "copyleft_srpms_missing_archive_count": len(missing_archive),
        "gate_g5_complete_archive_enforced": require_complete_archive,
        "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
        "srpm_archive_summary": (
            {
                "base_release_tag": srpm_archive_index.get("base_release_tag"),
                "base_bundle_name": srpm_archive_index.get("base_bundle_name"),
                "base_bundle_sha256": srpm_archive_index.get("base_bundle_sha256"),
                "base_bundle_reused": srpm_archive_index.get("base_bundle_reused"),
                "app_release_tag": srpm_archive_index.get("app_release_tag"),
                "incremental_bundle_name": srpm_archive_index.get("incremental_bundle_name"),
                "incremental_bundle_sha256": srpm_archive_index.get("incremental_bundle_sha256"),
            }
            if srpm_archive_index is not None
            else None
        ),
        "written_offer": {
            "gpl_section": "GPLv2 Section 3(b) / LGPL / Copyleft Corresponding Source",
            "valid_years": offer_years,
            "valid_until": valid_until,
            "embedded_in_image_path": "/usr/share/doc/openels/SOURCE-OFFER.txt",
            "request_channel": f"https://github.com/{recipe.org}/openels/issues",
        },
        "primary_source_archives": [primary_srpm_entry],
        "locked_binary_rpms": [r.model_dump() for r in recipe.upstream.locked_rpms],
        "gpl_lgpl_source_packages": source_entries,
        "dual_licensed_permissive_elected_packages": dual_exempt_entries,
    }
