from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from openels.models import (
    MysqlRecipe,
    NginxRecipe,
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

    mysql_env = _make_jinja_env(repo_root / "images" / "mysql" / "templates")
    runtime_env = _make_jinja_env(repo_root / "images" / "runtime-php" / "templates")
    nginx_tmpl_dir = repo_root / "images" / "nginx" / "templates"
    nginx_env = _make_jinja_env(nginx_tmpl_dir) if nginx_tmpl_dir.is_dir() else None
    redis_tmpl_dir = repo_root / "images" / "redis" / "templates"
    redis_env = _make_jinja_env(redis_tmpl_dir) if redis_tmpl_dir.is_dir() else None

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
