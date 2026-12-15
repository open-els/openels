from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Literal, Union

import yaml
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SNAPSHOT_RE = re.compile(r"^\d{8}T\d{6}Z$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
YEAR_MONTH_RE = re.compile(r"^\d{4}-\d{2}$")
PATCH_LEVEL_RE = re.compile(r"^sec\d{8}$")
SAFE_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BaseImageSpec(StrictModel):
    repository: str = Field(..., min_length=3)
    tag: str = Field(..., min_length=1)
    digest: str
    apt_snapshot: str

    @field_validator("digest")
    @classmethod
    def validate_digest(cls, v: str) -> str:
        if not DIGEST_RE.match(v):
            raise ValueError(f"base_image.digest must be a pinned sha256 digest, got: {v!r}")
        return v

    @field_validator("apt_snapshot")
    @classmethod
    def validate_snapshot(cls, v: str) -> str:
        if not SNAPSHOT_RE.match(v):
            raise ValueError(
                f"base_image.apt_snapshot must use UTC format YYYYMMDDTHHMMSSZ, got: {v!r}"
            )
        return v


class SourceFileRef(StrictModel):
    filename: str = Field(..., min_length=3)
    url: str

    @field_validator("url")
    @classmethod
    def validate_https(cls, v: str) -> str:
        if not v.startswith("https://"):
            raise ValueError(f"source_files.url must use https://, got: {v!r}")
        return v


class MysqlUpstreamSpec(StrictModel):
    provider: str
    maintenance_note: str
    support_until: str
    source_name: str
    series: str
    pocket: Literal["Security", "Updates"]
    component: str
    package_version: str
    upstream_base_version: str
    date_published: str
    changelog_url: str
    source_files: list[SourceFileRef] = Field(..., min_length=2)
    security_patches: list[str] = Field(default_factory=list)
    post_eol_cve_count: int = Field(..., ge=0)

    @field_validator("component")
    @classmethod
    def validate_main_only(cls, v: str) -> str:
        if v != "main":
            raise ValueError(
                f"Policy violation (G5): Ubuntu source component must be 'main' (Standard Support), got: {v!r}"
            )
        return v

    @field_validator("support_until")
    @classmethod
    def validate_support_until(cls, v: str) -> str:
        if not YEAR_MONTH_RE.match(v):
            raise ValueError(f"support_until must be YYYY-MM, got: {v!r}")
        return v

    @field_validator("changelog_url")
    @classmethod
    def validate_changelog_url(cls, v: str) -> str:
        if not v.startswith("https://"):
            raise ValueError("changelog_url must use https://")
        return v

    @model_validator(mode="after")
    def validate_source_archives(self) -> MysqlUpstreamSpec:
        names = [f.filename for f in self.source_files]
        has_dsc = any(n.endswith(".dsc") for n in names)
        has_orig = any(".orig.tar." in n for n in names)
        has_debian = any(".debian.tar." in n for n in names)
        if not (has_dsc and has_orig and has_debian):
            raise ValueError(
                "GPLv2 corresponding source check failed: source_files must include .dsc, .orig.tar.*, and .debian.tar.*"
            )
        return self


class MysqlLicensingSpec(StrictModel):
    primary_license: Literal["GPL-2.0-only"]
    entrypoint_upstream: str
    entrypoint_commit: str
    written_offer_years: int = Field(..., ge=3)

    @field_validator("entrypoint_commit")
    @classmethod
    def validate_commit(cls, v: str) -> str:
        if not COMMIT_RE.match(v):
            raise ValueError(f"entrypoint_commit must be a 40-char git SHA, got: {v!r}")
        return v


class MysqlTagsSpec(StrictModel):
    immutable: str
    floating: list[str] = Field(..., min_length=1)

    @field_validator("immutable")
    @classmethod
    def validate_immutable(cls, v: str) -> str:
        if not SAFE_TAG_RE.match(v) or v.lower() == "latest":
            raise ValueError(f"Invalid immutable tag: {v!r}")
        return v

    @field_validator("floating")
    @classmethod
    def validate_floating(cls, tags: list[str]) -> list[str]:
        for t in tags:
            if not SAFE_TAG_RE.match(t):
                raise ValueError(f"Invalid floating tag: {t!r}")
            if t.lower() == "latest":
                raise ValueError("Cross-major 'latest' floating tag is prohibited by OpenELS policy")
        return tags


class MysqlRecipe(StrictModel):
    schema_version: Literal[1]
    product_type: Literal["mysql"]
    series: str
    org: str
    image_repo: str
    revision: int = Field(..., ge=1)
    architectures: list[Literal["linux/amd64", "linux/arm64"]] = Field(..., min_length=1)
    variants: list[Literal["standard"]] = Field(..., min_length=1)
    base_image: BaseImageSpec
    upstream: MysqlUpstreamSpec
    licensing: MysqlLicensingSpec
    tags: MysqlTagsSpec

    @field_validator("image_repo")
    @classmethod
    def validate_repo(cls, v: str) -> str:
        if not SAFE_REPO_RE.match(v):
            raise ValueError(f"Invalid image_repo name: {v!r}")
        return v

    @model_validator(mode="after")
    def validate_revision_tag_consistency(self) -> MysqlRecipe:
        expected_suffix = f"-r{self.revision}"
        if not self.tags.immutable.endswith(expected_suffix):
            raise ValueError(
                f"tags.immutable ({self.tags.immutable!r}) must end with {expected_suffix!r}"
            )
        return self

    def full_image_repo(self) -> str:
        return f"ghcr.io/{self.org}/{self.image_repo}"


class ExtraPatchRef(StrictModel):
    file: str = Field(..., min_length=1)
    sha256: str
    source_url: str | None = None

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, v: str) -> str:
        if not SHA256_HEX_RE.match(v):
            raise ValueError(f"extra_patches.sha256 must be 64-char hex, got: {v!r}")
        return v


class RuntimePhpUpstreamSpec(StrictModel):
    provider: str
    maintenance_note: str
    repository: str
    branch: str
    commit: str
    commit_date: str
    upstream_base_version: str
    patch_level: str
    backported_ghsa_count: int = Field(..., ge=0)
    backported_cve_count: int = Field(..., ge=0)
    openssl3_native: bool
    extra_patches: list[ExtraPatchRef] = Field(default_factory=list)

    @field_validator("repository")
    @classmethod
    def validate_repo_url(cls, v: str) -> str:
        if not v.startswith("https://github.com/"):
            raise ValueError(f"upstream.repository must be a GitHub HTTPS URL, got: {v!r}")
        return v.rstrip("/")

    @field_validator("commit")
    @classmethod
    def validate_commit(cls, v: str) -> str:
        if not COMMIT_RE.match(v):
            raise ValueError(f"upstream.commit must be a 40-char git SHA, got: {v!r}")
        return v

    @field_validator("patch_level")
    @classmethod
    def validate_patch_level(cls, v: str) -> str:
        if not PATCH_LEVEL_RE.match(v):
            raise ValueError(f"upstream.patch_level must match secYYYYMMDD, got: {v!r}")
        return v


class RuntimePhpLicensingSpec(StrictModel):
    primary_license: Literal["PHP-3.01"]
    helper_scripts_upstream: str
    helper_scripts_commit: str
    helper_scripts_license: str
    php_group_written_permission_ref: str | None = None
    written_offer_years: int = Field(..., ge=3)

    @field_validator("helper_scripts_commit")
    @classmethod
    def validate_helper_commit(cls, v: str) -> str:
        if not COMMIT_RE.match(v):
            raise ValueError(f"helper_scripts_commit must be a 40-char git SHA, got: {v!r}")
        return v


class RuntimePhpTagsSpec(StrictModel):
    immutable_template: str
    floating_template: str

    @field_validator("immutable_template", "floating_template")
    @classmethod
    def validate_placeholder(cls, v: str) -> str:
        if "{variant}" not in v:
            raise ValueError(f"Tag template must contain '{{variant}}', got: {v!r}")
        return v


class RuntimePhpRecipe(StrictModel):
    schema_version: Literal[1]
    product_type: Literal["runtime-php"]
    series: str
    org: str
    image_repo: str
    revision: int = Field(..., ge=1)
    architectures: list[Literal["linux/amd64", "linux/arm64"]] = Field(..., min_length=1)
    variants: list[Literal["cli", "fpm", "apache"]] = Field(..., min_length=1)
    base_image: BaseImageSpec
    upstream: RuntimePhpUpstreamSpec
    licensing: RuntimePhpLicensingSpec
    tags: RuntimePhpTagsSpec

    @field_validator("image_repo")
    @classmethod
    def validate_repo(cls, v: str) -> str:
        if not SAFE_REPO_RE.match(v):
            raise ValueError(f"Invalid image_repo name: {v!r}")
        return v

    @model_validator(mode="after")
    def validate_php_license_clause4_and_tags(self) -> RuntimePhpRecipe:
        has_permission = bool(self.licensing.php_group_written_permission_ref)
        if not has_permission:
            repo_lower = self.image_repo.lower()
            is_foo_for_php = bool(re.match(r"^[a-z0-9][a-z0-9._-]*-for-php$", repo_lower))
            if "php" in repo_lower and not is_foo_for_php:
                raise ValueError(
                    "PHP License 3.01 Clause 4 violation (G5): without written permission in "
                    "licensing.php_group_written_permission_ref, image_repo must either omit 'php' "
                    "or follow the explicit '*-for-php' pattern (e.g. 'els-for-php'), "
                    f"never 'php', 'php-*', or 'phpfoo'; got {self.image_repo!r}"
                )
            for tmpl in (self.tags.immutable_template, self.tags.floating_template):
                if "php" in tmpl.lower():
                    raise ValueError(
                        f"PHP License 3.01 Clause 4 violation (G5): tag template {tmpl!r} cannot contain 'php' "
                        "without archived written permission from group@php.net"
                    )

        expected_suffix = f"-r{self.revision}"
        if not self.tags.immutable_template.endswith(expected_suffix):
            raise ValueError(
                f"tags.immutable_template ({self.tags.immutable_template!r}) must end with {expected_suffix!r}"
            )

        for variant in self.variants:
            imm = self.immutable_tag(variant)
            flt = self.floating_tag(variant)
            if not SAFE_TAG_RE.match(imm) or imm.lower() == "latest":
                raise ValueError(f"Invalid rendered immutable tag: {imm!r}")
            if not SAFE_TAG_RE.match(flt) or flt.lower() == "latest":
                raise ValueError(f"Invalid rendered floating tag: {flt!r}")
        return self

    def full_image_repo(self) -> str:
        return f"ghcr.io/{self.org}/{self.image_repo}"

    def immutable_tag(self, variant: str) -> str:
        return self.tags.immutable_template.format(variant=variant)

    def floating_tag(self, variant: str) -> str:
        return self.tags.floating_template.format(variant=variant)


Recipe = Annotated[Union[MysqlRecipe, RuntimePhpRecipe], Field(discriminator="product_type")]
RECIPE_ADAPTER: TypeAdapter[Recipe] = TypeAdapter(Recipe)


def load_recipe(path: Path) -> MysqlRecipe | RuntimePhpRecipe:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Recipe file {path} must contain a YAML mapping")
    return RECIPE_ADAPTER.validate_python(raw)


def discover_recipe_files(repo_root: Path) -> list[Path]:
    recipes_dir = repo_root / "recipes"
    if not recipes_dir.is_dir():
        return []
    return sorted(p for p in recipes_dir.rglob("*.yaml") if p.is_file())


def load_all_recipes(repo_root: Path) -> list[tuple[Path, MysqlRecipe | RuntimePhpRecipe]]:
    results: list[tuple[Path, MysqlRecipe | RuntimePhpRecipe]] = []
    for path in discover_recipe_files(repo_root):
        results.append((path, load_recipe(path)))
    return results
