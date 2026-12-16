from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from openels.models import (
    MysqlRecipe,
    NginxRecipe,
    PostgresRecipe,
    RedisRecipe,
    RuntimePhpRecipe,
    atomic_write_text,
    load_all_recipes,
    validate_repo_references,
)


@dataclass(frozen=True)
class RenderedArtifact:
    path: Path
    content: str


def _make_jinja_env(template_dir: Path) -> Environment:
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        undefined=StrictUndefined,
        keep_trailing_newline=True,
        trim_blocks=True,
        lstrip_blocks=True,
        autoescape=False,
    )


def _json_dumps(data: object) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _js_safe_json(data: object) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False).replace("</", "<\\/")


def _series_sort_key(series: str) -> tuple[int, ...]:
    return tuple(int(part) for part in series.split("."))


def _build_website_data_js(
    mysql_items: list[tuple[MysqlRecipe, dict[str, object]]],
    php_items: list[tuple[RuntimePhpRecipe, dict[str, object]]],
    nginx_items: list[tuple[NginxRecipe, dict[str, object]]],
    redis_items: list[tuple[RedisRecipe, dict[str, object]]],
    postgres_items: list[tuple[PostgresRecipe, dict[str, object]]],
    catalog_payload: dict[str, object],
) -> str:
    stacks: list[dict[str, object]] = []
    snapshots: list[str] = []

    for recipe, _payload in sorted(
        mysql_items, key=lambda item: _series_sort_key(item[0].series), reverse=True
    ):
        snapshots.append(recipe.base_image.apt_snapshot)
        alt_floating = (
            recipe.tags.floating[1] if len(recipe.tags.floating) > 1 else recipe.tags.floating[0]
        )
        stacks.append(
            {
                "id": f"mysql-{recipe.series}",
                "productType": recipe.product_type,
                "name": f"MySQL {recipe.series} Compat",
                "shortName": f"MySQL {recipe.series}",
                "series": recipe.series,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": [
                    {
                        "id": "standard",
                        "label": "standard",
                        "immutableTag": recipe.tags.immutable,
                        "floatingTag": recipe.tags.floating[0],
                        "altFloatingTag": alt_floating,
                        "dockerfile": f"images/mysql/{recipe.series}/Dockerfile",
                    }
                ],
                "baseImage": f"{recipe.base_image.repository}:{recipe.base_image.tag}",
                "aptSnapshot": recipe.base_image.apt_snapshot,
                "upstreamProvider": recipe.upstream.provider,
                "upstreamVersion": recipe.upstream.package_version,
                "baseVersion": recipe.upstream.upstream_base_version,
                "supportUntil": recipe.upstream.support_until,
                "supportHorizon": f"Through {recipe.upstream.support_until} (Ubuntu 24.04 Standard Support)",
                "postEolCveCount": recipe.upstream.post_eol_cve_count,
                "patchSummary": (
                    f"{recipe.upstream.post_eol_cve_count} post-EOL CVEs tracked "
                    f"({len(recipe.upstream.security_patches)} Ubuntu security patch series)"
                ),
                "cveMetricLabel": f"{recipe.upstream.post_eol_cve_count} Post-EOL CVEs",
                "license": recipe.licensing.primary_license,
                "writtenOfferYears": recipe.licensing.written_offer_years,
                "detailApi": f"/api/v1/mysql/{recipe.series}.json",
                "upstreamRefLabel": f"Canonical Security Pocket ({recipe.upstream.component})",
                "upstreamRefUrl": recipe.upstream.changelog_url,
                "officialReplaceFrom": f"mysql:{recipe.upstream.upstream_base_version}",
            }
        )

    variant_order = {"fpm": 0, "cli": 1, "apache": 2}
    for recipe, _payload in sorted(
        php_items, key=lambda item: _series_sort_key(item[0].series), reverse=True
    ):
        snapshots.append(recipe.base_image.apt_snapshot)
        ordered_variants = sorted(
            recipe.variants, key=lambda v: (variant_order.get(v, 99), v)
        )
        variants_list = [
            {
                "id": variant,
                "label": variant,
                "immutableTag": recipe.immutable_tag(variant),
                "floatingTag": recipe.floating_tag(variant),
                "dockerfile": f"images/runtime-php/{recipe.series}/{variant}/Dockerfile",
            }
            for variant in ordered_variants
        ]
        patch_count = len(recipe.upstream.extra_patches)
        upstream_provider = (
            recipe.upstream.provider
            if recipe.upstream.openssl3_native
            else f"{recipe.upstream.provider} + {patch_count} Debian Salsa patches"
        )
        stacks.append(
            {
                "id": f"php-{recipe.series}",
                "productType": recipe.product_type,
                "name": f"OpenELS for PHP {recipe.series}",
                "shortName": f"PHP {recipe.series}",
                "series": recipe.series,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": variants_list,
                "baseImage": f"{recipe.base_image.repository}:{recipe.base_image.tag}",
                "aptSnapshot": recipe.base_image.apt_snapshot,
                "upstreamProvider": upstream_provider,
                "upstreamVersion": f"{recipe.upstream.upstream_base_version} + {recipe.upstream.patch_level}",
                "baseVersion": recipe.upstream.upstream_base_version,
                "commit": recipe.upstream.commit,
                "branch": recipe.upstream.branch,
                "backportedGhsaCount": recipe.upstream.backported_ghsa_count,
                "backportedCveCount": recipe.upstream.backported_cve_count,
                "extraPatchCount": patch_count,
                "supportHorizon": (
                    "Community backport branch (native OpenSSL 3.0)"
                    if recipe.upstream.openssl3_native
                    else "Community backport branch (OpenSSL 3.0 patched)"
                ),
                "cveMetricLabel": (
                    f"{recipe.upstream.backported_ghsa_count} GHSAs / "
                    f"{recipe.upstream.backported_cve_count} CVEs"
                ),
                "license": recipe.licensing.primary_license,
                "writtenOfferYears": recipe.licensing.written_offer_years,
                "openssl3Native": recipe.upstream.openssl3_native,
                "detailApi": f"/api/v1/runtime/{recipe.series}.json",
                "upstreamRefLabel": f"commit {recipe.upstream.commit[:12]}",
                "upstreamRefUrl": f"{recipe.upstream.repository}/commit/{recipe.upstream.commit}",
                "officialReplaceFrom": f"php:{recipe.series}-{ordered_variants[0]}",
            }
        )

    for recipe, _payload in sorted(
        nginx_items, key=lambda item: _series_sort_key(item[0].series), reverse=True
    ):
        snapshots.append(recipe.base_image.apt_snapshot)
        alt_floating = (
            recipe.tags.floating[1] if len(recipe.tags.floating) > 1 else recipe.tags.floating[0]
        )
        stacks.append(
            {
                "id": f"nginx-{recipe.series}",
                "productType": recipe.product_type,
                "name": f"Nginx {recipe.series} Compat",
                "shortName": f"Nginx {recipe.series}",
                "series": recipe.series,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": [
                    {
                        "id": "standard",
                        "label": "standard",
                        "immutableTag": recipe.tags.immutable,
                        "floatingTag": recipe.tags.floating[0],
                        "altFloatingTag": alt_floating,
                        "dockerfile": f"images/nginx/{recipe.series}/Dockerfile",
                    }
                ],
                "baseImage": f"{recipe.base_image.repository}:{recipe.base_image.tag}",
                "aptSnapshot": recipe.base_image.apt_snapshot,
                "upstreamProvider": recipe.upstream.provider,
                "upstreamVersion": recipe.upstream.package_version,
                "baseVersion": recipe.upstream.upstream_base_version,
                "supportUntil": recipe.upstream.support_until,
                "supportHorizon": f"Through {recipe.upstream.support_until} (Ubuntu {recipe.base_image.tag} Standard Support)",
                "postEolCveCount": recipe.upstream.post_eol_cve_count,
                "cveMetricLabel": f"{recipe.upstream.post_eol_cve_count} Security CVEs",
                "license": recipe.licensing.primary_license,
                "writtenOfferYears": recipe.licensing.written_offer_years,
                "detailApi": f"/api/v1/nginx/{recipe.series}.json",
                "upstreamRefLabel": f"Canonical Security Pocket ({recipe.upstream.component})",
                "upstreamRefUrl": recipe.upstream.changelog_url,
                "officialReplaceFrom": f"nginx:{recipe.upstream.upstream_base_version}",
            }
        )

    for recipe, _payload in sorted(
        redis_items, key=lambda item: _series_sort_key(item[0].series), reverse=True
    ):
        snapshots.append(recipe.base_image.apt_snapshot)
        alt_floating = (
            recipe.tags.floating[1] if len(recipe.tags.floating) > 1 else recipe.tags.floating[0]
        )
        stacks.append(
            {
                "id": f"redis-{recipe.series}",
                "productType": recipe.product_type,
                "name": f"Redis {recipe.series} Compat (BSD-3)",
                "shortName": f"Redis {recipe.series}",
                "series": recipe.series,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": [
                    {
                        "id": "standard",
                        "label": "standard",
                        "immutableTag": recipe.tags.immutable,
                        "floatingTag": recipe.tags.floating[0],
                        "altFloatingTag": alt_floating,
                        "dockerfile": f"images/redis/{recipe.series}/Dockerfile",
                    }
                ],
                "baseImage": f"{recipe.base_image.repository}:{recipe.base_image.tag}",
                "aptSnapshot": recipe.base_image.apt_snapshot,
                "upstreamProvider": recipe.upstream.provider,
                "upstreamVersion": recipe.upstream.package_version,
                "baseVersion": recipe.upstream.upstream_base_version,
                "supportUntil": recipe.upstream.support_until,
                "supportHorizon": f"Through {recipe.upstream.support_until} (Debian LTS {recipe.upstream.lts_support_tier})",
                "cveMetricLabel": f"{len(recipe.upstream.recent_dlas)} Debian DLAs",
                "license": recipe.licensing.primary_license,
                "writtenOfferYears": recipe.licensing.written_offer_years,
                "detailApi": f"/api/v1/redis/{recipe.series}.json",
                "upstreamRefLabel": f"Debian Security Tracker ({recipe.upstream.suite})",
                "upstreamRefUrl": recipe.upstream.security_tracker_url,
                "officialReplaceFrom": f"redis:{recipe.upstream.upstream_base_version}",
            }
        )

    for recipe, _payload in sorted(
        postgres_items, key=lambda item: _series_sort_key(item[0].series), reverse=True
    ):
        alt_floating = (
            recipe.tags.floating[1] if len(recipe.tags.floating) > 1 else recipe.tags.floating[0]
        )
        stacks.append(
            {
                "id": f"postgres-{recipe.series}",
                "productType": recipe.product_type,
                "name": f"PostgreSQL {recipe.series} Compat",
                "shortName": f"PostgreSQL {recipe.series}",
                "series": recipe.series,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": [
                    {
                        "id": "standard",
                        "label": "standard",
                        "immutableTag": recipe.tags.immutable,
                        "floatingTag": recipe.tags.floating[0],
                        "altFloatingTag": alt_floating,
                        "dockerfile": f"images/postgres/{recipe.series}/Dockerfile",
                    }
                ],
                "baseImage": f"{recipe.base_image.repository}:{recipe.base_image.tag}",
                "elMinor": recipe.base_image.el_minor,
                "glibcVersion": recipe.base_image.glibc_version,
                "opensslSeries": f"{recipe.base_image.openssl_series}.x",
                "upstreamProvider": recipe.upstream.provider,
                "upstreamVersion": recipe.upstream.package_evr,
                "baseVersion": recipe.upstream.upstream_base_version,
                "supportUntil": recipe.upstream.support_until,
                "supportHorizon": (
                    f"Through {recipe.upstream.support_until} "
                    f"(AlmaLinux {recipe.base_image.el_major} Full-Life · OpenSSL {recipe.base_image.openssl_series}.x)"
                ),
                "postEolCveCount": recipe.upstream.post_eol_cve_count,
                "cveMetricLabel": f"{recipe.upstream.post_eol_cve_count} Post-EOL CVEs",
                "license": recipe.licensing.primary_license,
                "writtenOfferYears": recipe.licensing.written_offer_years,
                "detailApi": f"/api/v1/postgres/{recipe.series}.json",
                "upstreamRefLabel": f"AlmaLinux {recipe.base_image.el_major} Errata + OVAL",
                "upstreamRefUrl": recipe.upstream.errata_feed_url,
                "officialReplaceFrom": f"postgres:{recipe.upstream.upstream_base_version}",
            }
        )

    mysql_by_series = {r.series: p for r, p in mysql_items}
    php_by_series = {r.series: p for r, p in php_items}
    nginx_by_series = {r.series: p for r, p in nginx_items}
    redis_by_series = {r.series: p for r, p in redis_items}
    postgres_by_series = {r.series: p for r, p in postgres_items}

    api_endpoints: list[dict[str, object]] = [
        {
            "path": "/api/v1/catalog.json",
            "desc": "Master machine-readable index of all active stacks, tags, and upstream providers",
            "descZh": "所有维护栈的不可变标签、浮动标签与上游补丁源主索引",
            "sample": catalog_payload,
        }
    ]
    if "8.0" in mysql_by_series:
        api_endpoints.append(
            {
                "path": "/api/v1/mysql/8.0.json",
                "desc": "Full Ubuntu 24.04 LTS snapshot lockfile, CVE count, security patches, and GPLv2 licensing metadata",
                "descZh": "MySQL 8.0 Ubuntu 24.04 LTS 快照锁、CVE 追踪与 GPL-2.0-only 许可元数据",
                "sample": mysql_by_series["8.0"],
            }
        )
    php_endpoint_descs: dict[str, tuple[str, str]] = {
        "7.4": (
            "PHP 7.4 backport commit, SHA256-pinned Debian Salsa OpenSSL 3 patches, and disclosed limitations",
            "OpenELS for PHP 7.4 锁定 Commit、2 个 Debian Salsa 补丁哈希与边界说明",
        ),
        "8.0": (
            "PHP 8.0 backport commit, SHA256-pinned Debian Salsa OpenSSL 3 patches, and three-variant tags",
            "OpenELS for PHP 8.0 锁定 Commit、2 个 Debian Salsa OpenSSL 3 补丁与三变体清单",
        ),
        "8.1": (
            "Pinned commit SHA, variant tags, native OpenSSL 3 flag, and PHP License 3.01 compliance metadata",
            "OpenELS for PHP 8.1 锁定 Commit SHA、原生 OpenSSL 3 标记与三变体清单",
        ),
        "8.2": (
            "PHP 8.2 pre-EOL staging commit, native OpenSSL 3 support, and PHP License 3.01 compliance metadata",
            "OpenELS for PHP 8.2 预演锁定 Commit、原生 OpenSSL 3 支持与三变体清单",
        ),
    }
    for php_series in sorted(php_by_series, key=lambda s: tuple(int(p) for p in s.split("."))):
        desc_en, desc_zh = php_endpoint_descs.get(
            php_series,
            (
                f"OpenELS for PHP {php_series} pinned commit SHA, variant tags, and PHP License 3.01 metadata",
                f"OpenELS for PHP {php_series} 锁定 Commit SHA、变体标签与许可合规元数据",
            ),
        )
        api_endpoints.append(
            {
                "path": f"/api/v1/runtime/{php_series}.json",
                "desc": desc_en,
                "descZh": desc_zh,
                "sample": php_by_series[php_series],
            }
        )
    if "1.24" in nginx_by_series:
        api_endpoints.append(
            {
                "path": "/api/v1/nginx/1.24.json",
                "desc": "Ubuntu 24.04 LTS noble/main Nginx 1.24 snapshot lockfile, CVE count, and non-PQC OpenSSL 3.0 boundary",
                "descZh": "Nginx 1.24 Ubuntu 24.04 LTS 快照锁、安全 CVE 追踪与 OpenSSL 3.0 非 PQC 边界声明",
                "sample": nginx_by_series["1.24"],
            }
        )
    if "7.0" in redis_by_series:
        api_endpoints.append(
            {
                "path": "/api/v1/redis/7.0.json",
                "desc": "Debian 12 LTS bookworm-security pre-RSALv2 BSD-3-Clause Redis 7.0 lockfile and DLA metadata",
                "descZh": "Redis 7.0 (BSD-3-Clause) Debian 12 LTS 快照锁、best_effort 支持层级与 DLA 元数据",
                "sample": redis_by_series["7.0"],
            }
        )
    if "13" in postgres_by_series:
        api_endpoints.append(
            {
                "path": "/api/v1/postgres/13.json",
                "desc": "AlmaLinux 9 Full-Life PostgreSQL 13 locked RPM/SRPM hashes, OpenSSL 3.5.x PQC boundary, and pre-start glibc collation guard",
                "descZh": "PostgreSQL 13 AlmaLinux 9 Full-Life 锁定 RPM/SRPM、OpenSSL 3.5.x 与启动前 glibc 排序规则熔断元数据",
                "sample": postgres_by_series["13"],
            }
        )

    latest_snapshot = max(snapshots) if snapshots else "20261214T120000Z"
    snapshot_iso = f"{latest_snapshot[0:4]}-{latest_snapshot[4:6]}-{latest_snapshot[6:8]}"
    total_immutable_tags = sum(len(s["variants"]) for s in stacks)

    website_data = {
        "project": "OpenELS",
        "portal": "https://openels.org",
        "organization": "https://github.com/open-els",
        "repoUrl": "https://github.com/open-els/openels",
        "releasesUrl": "https://github.com/open-els/openels/releases",
        "securityUrl": "https://github.com/open-els/openels/blob/main/SECURITY.md",
        "legalUrl": "https://github.com/open-els/openels/blob/main/docs/LEGAL_AND_COMPLIANCE.md",
        "roadmapUrl": "https://github.com/open-els/openels/blob/main/docs/PHASE2_4_MULTI_ELS_PLAN.md",
        "snapshotDate": latest_snapshot,
        "snapshotDateIso": snapshot_iso,
        "totalSeries": len(stacks),
        "totalImmutableTags": total_immutable_tags,
        "oidcIssuer": "https://token.actions.githubusercontent.com",
        "oidcIdentityRegex": r"^https://github\.com/open-els/openels/\.github/workflows/release\.yml@refs/heads/main$",
        "nonAffiliation": (
            "OpenELS is an independent community project and is not affiliated with, sponsored by, "
            "or endorsed by Oracle, Canonical, Debian, Red Hat, AlmaLinux, Percona, The PHP Group, "
            "or CloudLinux/TuxCare."
        ),
        "phpClause6": "This product includes PHP software, freely available from <http://www.php.net/software/>.",
        "stacks": stacks,
        "apiEndpoints": api_endpoints,
    }
    return (
        "// AUTO-GENERATED BY `openels render` FROM recipes/*.yaml — DO NOT EDIT BY HAND.\n"
        f"window.OPENELS_DATA = {_js_safe_json(website_data)};\n"
    )


def _assert_inside_repo(repo_root: Path, target: Path) -> Path:
    resolved_root = repo_root.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise ValueError(f"Rendered artifact path escapes repository root: {target}")
    return target


def compute_rendered_artifacts(repo_root: Path) -> list[RenderedArtifact]:
    repo_root = repo_root.resolve()
    artifacts: list[RenderedArtifact] = []
    catalog_entries: list[dict[str, object]] = []
    mysql_items: list[tuple[MysqlRecipe, dict[str, object]]] = []
    php_items: list[tuple[RuntimePhpRecipe, dict[str, object]]] = []
    nginx_items: list[tuple[NginxRecipe, dict[str, object]]] = []
    redis_items: list[tuple[RedisRecipe, dict[str, object]]] = []
    postgres_items: list[tuple[PostgresRecipe, dict[str, object]]] = []

    mysql_env = _make_jinja_env(repo_root / "images" / "mysql" / "templates")
    runtime_env = _make_jinja_env(repo_root / "images" / "runtime-php" / "templates")
    nginx_tmpl_dir = repo_root / "images" / "nginx" / "templates"
    nginx_env = _make_jinja_env(nginx_tmpl_dir) if nginx_tmpl_dir.is_dir() else None
    redis_tmpl_dir = repo_root / "images" / "redis" / "templates"
    redis_env = _make_jinja_env(redis_tmpl_dir) if redis_tmpl_dir.is_dir() else None
    postgres_tmpl_dir = repo_root / "images" / "postgres" / "templates"
    postgres_env = _make_jinja_env(postgres_tmpl_dir) if postgres_tmpl_dir.is_dir() else None

    for recipe_path, recipe in load_all_recipes(repo_root):
        validate_repo_references(repo_root, recipe)
        rel_recipe = recipe_path.relative_to(repo_root).as_posix()

        if isinstance(recipe, MysqlRecipe):
            tmpl = mysql_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "mysql" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            api_payload: dict[str, object] = {
                "schema_version": 1,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "series": recipe.upstream.series,
                    "pocket": recipe.upstream.pocket,
                    "component": recipe.upstream.component,
                    "package_version": recipe.upstream.package_version,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_version": recipe.upstream.eol_baseline_version,
                    "date_published": recipe.upstream.date_published,
                    "changelog_url": recipe.upstream.changelog_url,
                    "security_patches": recipe.upstream.security_patches,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    "Independent community build; not affiliated with or endorsed by "
                    "Oracle or Canonical."
                ),
            }
            api_path = _assert_inside_repo(
                repo_root,
                repo_root / "website" / "public" / "api" / "v1" / "mysql" / f"{recipe.series}.json",
            )
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            mysql_items.append((recipe, api_payload))
            catalog_entries.append(
                {
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/v1/mysql/{recipe.series}.json",
                }
            )

        elif isinstance(recipe, RuntimePhpRecipe):
            tmpl = runtime_env.get_template("Dockerfile.j2")
            variants_meta: list[dict[str, object]] = []
            immutable_tags: list[str] = []
            floating_tags: list[str] = []

            for variant in recipe.variants:
                imm_tag = recipe.immutable_tag(variant)
                flt_tag = recipe.floating_tag(variant)
                immutable_tags.append(imm_tag)
                floating_tags.append(flt_tag)

                dockerfile_content = tmpl.render(
                    recipe=recipe,
                    variant=variant,
                    immutable_tag=imm_tag,
                    floating_tag=flt_tag,
                )
                dockerfile_path = _assert_inside_repo(
                    repo_root,
                    repo_root / "images" / "runtime-php" / recipe.series / variant / "Dockerfile",
                )
                artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))
                variants_meta.append(
                    {
                        "variant": variant,
                        "immutable_tag": imm_tag,
                        "floating_tag": flt_tag,
                        "dockerfile": f"images/runtime-php/{recipe.series}/{variant}/Dockerfile",
                    }
                )

            known_limitations: list[str] = []
            if not recipe.upstream.openssl3_native:
                known_limitations = [
                    "Built against Debian 12 OpenSSL 3.0 using two SHA256-pinned Debian Salsa compatibility patches (minimal OpenSSL 3.0 patch + bug 79589 EOF patch) because full legacy OpenSSL 3 patchsets conflict with newer remicollet security backports.",
                    "OpenSSL 3 default security policy disables legacy ciphers/protocols (RC4, Blowfish, RC2-40-CBC, TLS 1.0/1.1) unless a custom OPENSSL_CONF enables the legacy provider.",
                    "Bug-79589 compatibility patch sets SSL_OP_IGNORE_UNEXPECTED_EOF on OpenSSL 3 streams (matching upstream PHP 8.1.7+ default behavior for legacy peer compatibility), which means unexpected TLS EOF truncation is not treated as a fatal stream error.",
                    "Known minimal-patch limitation verified in Phase 0 PHPT testing: raw EC key-parameter import via openssl_pkey_new(['ec' => ...]) (ecc.phpt) is not backported. Standard EC key generation, openssl_pkey_get_details(), ECDSA sign/verify, modern TLS 1.3, AES-256-GCM, RSA-2048/CSR/X509, curl HTTPS, and PDO MySQL TLS 1.3 are tested and supported.",
                ]

            api_payload = {
                "schema_version": 1,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "variants": variants_meta,
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "repository": recipe.upstream.repository,
                    "branch": recipe.upstream.branch,
                    "commit": recipe.upstream.commit,
                    "commit_date": recipe.upstream.commit_date,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "patch_level": recipe.upstream.patch_level,
                    "backported_ghsa_count": recipe.upstream.backported_ghsa_count,
                    "backported_cve_count": recipe.upstream.backported_cve_count,
                    "openssl3_native": recipe.upstream.openssl3_native,
                    "extra_patches": [p.model_dump() for p in recipe.upstream.extra_patches],
                },
                "known_limitations": known_limitations,
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    "Independent community build named 'OpenELS for PHP' per PHP License 3.01 "
                    "Clause 4 ('Foo for PHP'); not affiliated with or endorsed by The PHP Group."
                ),
            }
            api_path = _assert_inside_repo(
                repo_root,
                repo_root / "website" / "public" / "api" / "v1" / "runtime" / f"{recipe.series}.json",
            )
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            php_items.append((recipe, api_payload))
            catalog_entries.append(
                {
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": immutable_tags,
                    "floating_tags": floating_tags,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/v1/runtime/{recipe.series}.json",
                }
            )

        elif isinstance(recipe, NginxRecipe):
            if nginx_env is None:
                raise FileNotFoundError(f"Missing Nginx Dockerfile template directory: {nginx_tmpl_dir}")
            tmpl = nginx_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "nginx" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            api_payload = {
                "schema_version": 1,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "series": recipe.upstream.series,
                    "pocket": recipe.upstream.pocket,
                    "component": recipe.upstream.component,
                    "package_version": recipe.upstream.package_version,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_version": recipe.upstream.eol_baseline_version,
                    "date_published": recipe.upstream.date_published,
                    "changelog_url": recipe.upstream.changelog_url,
                    "security_patches": recipe.upstream.security_patches,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "known_limitations": [
                    f"Built against Ubuntu {recipe.base_image.tag} LTS OpenSSL 3.0.x (classical TLS 1.3 only; does not include NIST ML-KEM/ML-DSA post-quantum algorithms). For public edge TLS termination requiring hybrid post-quantum key exchange (X25519MLKEM768), terminate behind a PQC-capable OpenSSL 3.5+ proxy."
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    "Independent community build; not affiliated with or endorsed by "
                    "F5, Inc., NGINX, or Canonical."
                ),
            }
            api_path = _assert_inside_repo(
                repo_root,
                repo_root / "website" / "public" / "api" / "v1" / "nginx" / f"{recipe.series}.json",
            )
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            nginx_items.append((recipe, api_payload))
            catalog_entries.append(
                {
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/v1/nginx/{recipe.series}.json",
                }
            )

        elif isinstance(recipe, RedisRecipe):
            if redis_env is None:
                raise FileNotFoundError(f"Missing Redis Dockerfile template directory: {redis_tmpl_dir}")
            tmpl = redis_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "redis" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            api_payload = {
                "schema_version": 1,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "lts_support_tier": recipe.upstream.lts_support_tier,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "suite": recipe.upstream.suite,
                    "component": recipe.upstream.component,
                    "package_version": recipe.upstream.package_version,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "security_tracker_url": recipe.upstream.security_tracker_url,
                    "recent_dlas": recipe.upstream.recent_dlas,
                },
                "known_limitations": [
                    f"{recipe.upstream.provider} provides community {recipe.upstream.lts_support_tier} maintenance through {recipe.upstream.support_until}, monitored against debian-security-support; not equivalent to commercial vendor SLA. For a longer enterprise LTS horizon, consider AlmaLinux 9 Full-Life (2032-05) or Valkey."
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    f"Independent community build of {recipe.licensing.primary_license} Redis {recipe.series}; "
                    "not affiliated with or endorsed by Redis Ltd. or the Debian Project."
                ),
            }
            api_path = _assert_inside_repo(
                repo_root,
                repo_root / "website" / "public" / "api" / "v1" / "redis" / f"{recipe.series}.json",
            )
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            redis_items.append((recipe, api_payload))
            catalog_entries.append(
                {
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/v1/redis/{recipe.series}.json",
                }
            )

        elif isinstance(recipe, PostgresRecipe):
            if postgres_env is None:
                raise FileNotFoundError(
                    f"Missing PostgreSQL Dockerfile template directory: {postgres_tmpl_dir}"
                )
            tmpl = postgres_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = _assert_inside_repo(
                repo_root, repo_root / "images" / "postgres" / recipe.series / "Dockerfile"
            )
            artifacts.append(RenderedArtifact(path=dockerfile_path, content=dockerfile_content))

            api_payload = {
                "schema_version": 1,
                "product_type": recipe.product_type,
                "series": recipe.series,
                "recipe": rel_recipe,
                "repository": recipe.full_image_repo(),
                "architectures": recipe.architectures,
                "tags": {
                    "immutable": recipe.tags.immutable,
                    "floating": recipe.tags.floating,
                },
                "base_image": recipe.base_image.model_dump(),
                "upstream": {
                    "provider": recipe.upstream.provider,
                    "maintenance_tier": recipe.upstream.maintenance_tier,
                    "maintenance_note": recipe.upstream.maintenance_note,
                    "support_until": recipe.upstream.support_until,
                    "source_name": recipe.upstream.source_name,
                    "repo_ids": recipe.upstream.repo_ids,
                    "module_stream": recipe.upstream.module_stream,
                    "package_evr": recipe.upstream.package_evr,
                    "upstream_base_version": recipe.upstream.upstream_base_version,
                    "eol_baseline_evr": recipe.upstream.eol_baseline_evr,
                    "errata_feed_url": recipe.upstream.errata_feed_url,
                    "oval_url": recipe.upstream.oval_url,
                    "primary_srpm": recipe.upstream.primary_srpm.model_dump(),
                    "recent_alsas": recipe.upstream.recent_alsas,
                    "post_eol_cve_count": recipe.upstream.post_eol_cve_count,
                },
                "deduplicated_base_srpm_release_tag": recipe.base_srpm_release_tag(),
                "known_limitations": [
                    f"Built on AlmaLinux {recipe.base_image.el_minor} (glibc {recipe.base_image.glibc_version}). Migrating an existing PostgreSQL {recipe.series} PGDATA volume from Debian/Ubuntu (e.g. glibc 2.31 or 2.36) is blocked by default via the pre-start collation guard to prevent silent B-tree/UNIQUE index corruption; use logical pg_dumpall migration or follow the documented PostgreSQL {recipe.series} REINDEX + ALTER COLLATION REFRESH VERSION + openels-stamp-pgdata procedure.",
                    f"Includes system OpenSSL {recipe.base_image.openssl_series}.x supporting hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768) when peers negotiate it, mitigating harvest-now-decrypt-later (HNDL) risk; this does not constitute NSA CNSA 2.0 compliance.",
                    "Includes postgresql-contrib extensions (pg_stat_statements, pgcrypto, uuid-ossp, pg_trgm, hstore); third-party binary extensions such as PostGIS or pgvector are not bundled.",
                ],
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    f"Independent community build of PostgreSQL {recipe.series}; "
                    "not affiliated with or endorsed by the PostgreSQL Global Development Group (PGDG), "
                    "AlmaLinux OS Foundation, or Red Hat, Inc."
                ),
            }
            api_path = _assert_inside_repo(
                repo_root,
                repo_root / "website" / "public" / "api" / "v1" / "postgres" / f"{recipe.series}.json",
            )
            artifacts.append(RenderedArtifact(path=api_path, content=_json_dumps(api_payload)))
            postgres_items.append((recipe, api_payload))
            catalog_entries.append(
                {
                    "product_type": recipe.product_type,
                    "series": recipe.series,
                    "repository": recipe.full_image_repo(),
                    "immutable_tags": [recipe.tags.immutable],
                    "floating_tags": recipe.tags.floating,
                    "upstream_provider": recipe.upstream.provider,
                    "detail_api": f"/api/v1/postgres/{recipe.series}.json",
                }
            )

    catalog_payload = {
        "schema_version": 1,
        "project": "OpenELS",
        "portal": "https://openels.org",
        "organization": "https://github.com/open-els",
        "stacks": catalog_entries,
    }
    catalog_path = _assert_inside_repo(
        repo_root, repo_root / "website" / "public" / "api" / "v1" / "catalog.json"
    )
    artifacts.append(RenderedArtifact(path=catalog_path, content=_json_dumps(catalog_payload)))
    website_data_path = _assert_inside_repo(
        repo_root, repo_root / "website" / "public" / "assets" / "openels-data.js"
    )
    artifacts.append(
        RenderedArtifact(
            path=website_data_path,
            content=_build_website_data_js(
                mysql_items, php_items, nginx_items, redis_items, postgres_items, catalog_payload
            ),
        )
    )
    return artifacts


def render_all(repo_root: Path, check_only: bool = False) -> list[Path]:
    """Render all Dockerfiles and static API files.

    Returns the list of files that were written (when check_only=False)
    or that drifted / were missing (when check_only=True).
    """
    artifacts = compute_rendered_artifacts(repo_root)
    changed_or_drifted: list[Path] = []

    for artifact in artifacts:
        _assert_inside_repo(repo_root, artifact.path)
        existing = artifact.path.read_text(encoding="utf-8") if artifact.path.exists() else None
        if existing != artifact.content:
            changed_or_drifted.append(artifact.path)
            if not check_only:
                atomic_write_text(artifact.path, artifact.content)

    return changed_or_drifted
