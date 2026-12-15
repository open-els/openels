from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from openels.models import MysqlRecipe, RuntimePhpRecipe, load_all_recipes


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


def compute_rendered_artifacts(repo_root: Path) -> list[RenderedArtifact]:
    artifacts: list[RenderedArtifact] = []
    catalog_entries: list[dict[str, object]] = []

    mysql_env = _make_jinja_env(repo_root / "images" / "mysql" / "templates")
    runtime_env = _make_jinja_env(repo_root / "images" / "runtime-php" / "templates")

    for recipe_path, recipe in load_all_recipes(repo_root):
        rel_recipe = recipe_path.relative_to(repo_root).as_posix()

        if isinstance(recipe, MysqlRecipe):
            tmpl = mysql_env.get_template("Dockerfile.j2")
            dockerfile_content = tmpl.render(recipe=recipe)
            dockerfile_path = repo_root / "images" / "mysql" / recipe.series / "Dockerfile"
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
            api_path = repo_root / "website" / "public" / "api" / "v1" / "mysql" / f"{recipe.series}.json"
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
                dockerfile_path = (
                    repo_root / "images" / "runtime-php" / recipe.series / variant / "Dockerfile"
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
                },
                "licensing": recipe.licensing.model_dump(),
                "disclaimer": (
                    "Independent community build named 'OpenELS for PHP' per PHP License 3.01 "
                    "Clause 4 ('Foo for PHP'); not affiliated with or endorsed by The PHP Group."
                ),
            }
            api_path = repo_root / "website" / "public" / "api" / "v1" / "runtime" / f"{recipe.series}.json"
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

    catalog_payload = {
        "schema_version": 1,
        "project": "OpenELS",
        "portal": "https://openels.org",
        "organization": "https://github.com/open-els",
        "stacks": catalog_entries,
    }
    catalog_path = repo_root / "website" / "public" / "api" / "v1" / "catalog.json"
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
        existing = artifact.path.read_text(encoding="utf-8") if artifact.path.exists() else None
        if existing != artifact.content:
            changed_or_drifted.append(artifact.path)
            if not check_only:
                artifact.path.parent.mkdir(parents=True, exist_ok=True)
                artifact.path.write_text(artifact.content, encoding="utf-8")

    return changed_or_drifted
