from __future__ import annotations

import hashlib
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal, Union
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SNAPSHOT_RE = re.compile(r"^\d{8}T\d{6}Z$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
YEAR_MONTH_RE = re.compile(r"^\d{4}-\d{2}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PATCH_LEVEL_RE = re.compile(r"^sec\d{8}$")
SERIES_RE = re.compile(r"^\d+\.\d+$")
SAFE_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
BASE_IMAGE_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{1,127}$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$")
SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$")
SAFE_PKG_VER_RE = re.compile(r"^[0-9][0-9A-Za-z.+:~-]{1,80}$")
SAFE_SINGLE_LINE_TEXT_RE = re.compile(r'^[^\r\n"\\`]+$')
UPSTREAM_BASE_VER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[A-Za-z0-9._-]{0,32})?$")
GITHUB_REPO_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PATCH_REL_PATH_RE = re.compile(r"^\d+\.\d+/[A-Za-z0-9._+-]+\.patch$")
PERMISSION_REL_PATH_RE = re.compile(r"^docs/permissions/[A-Za-z0-9._-]+\.(txt|md|pdf|asc)$")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
GHSA_ID_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")
DLA_ID_RE = re.compile(r"^DLA-\d+-\d+$")
PLACEHOLDER_RE = re.compile(r"\{([^}]*)\}")

ALLOWED_UBUNTU_SOURCE_HOSTS = frozenset(
    {
        "launchpad.net",
        "launchpadlibrarian.net",
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "ports.ubuntu.com",
        "snapshot.ubuntu.com",
    }
)
ALLOWED_DEBIAN_SOURCE_HOSTS = frozenset(
    {
        "snapshot.debian.org",
        "deb.debian.org",
        "security.debian.org",
    }
)
ALLOWED_DEBIAN_TRACKER_HOSTS = frozenset({"security-tracker.debian.org"})
ALLOWED_CHANGELOG_HOSTS = frozenset({"changelogs.ubuntu.com"})
ALLOWED_BASE_IMAGE_REPOS = frozenset(
    {
        "docker.io/library/ubuntu",
        "docker.io/library/debian",
    }
)
UBUNTU_TAG_TO_CODENAME: dict[str, str] = {
    "22.04": "jammy",
    "24.04": "noble",
    "26.04": "resolute",
}
DEBIAN_TAG_TO_CODENAME: dict[str, str] = {
    "bookworm": "bookworm",
    "bookworm-slim": "bookworm",
    "trixie": "trixie",
    "trixie-slim": "trixie",
}


def validate_strict_https_url(v: str, allowed_hosts: frozenset[str], field_name: str) -> str:
    """Validate an HTTPS URL with strict host allowlist, no userinfo, and standard port 443 only."""
    parsed = urlparse(v)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"{field_name} must use https://, got: {v!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field_name} must not contain userinfo credentials: {v!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} has invalid port: {v!r}") from exc
    if port not in (None, 443):
        raise ValueError(f"{field_name} must use default HTTPS port 443, got port {port}: {v!r}")
    if parsed.hostname not in allowed_hosts:
        raise ValueError(
            f"{field_name} host {parsed.hostname!r} not in allowed hosts {sorted(allowed_hosts)}"
        )
    return v


def extract_deb_upstream_version(pkg_ver: str) -> str:
    """Extract the upstream version segment from a Debian/Ubuntu package version string."""
    no_epoch = pkg_ver.split(":", 1)[-1]
    return no_epoch.rsplit("-", 1)[0] if "-" in no_epoch else no_epoch


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    """Atomically write UTF-8 text via fsync + chmod + os.replace in the target directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _validate_single_line_text(v: str, field_name: str) -> str:
    if not SAFE_SINGLE_LINE_TEXT_RE.match(v):
        raise ValueError(
            f"{field_name} must be single-line text without quotes, backslashes, or backticks: {v!r}"
        )
    return v


def _validate_iso_timestamp(v: str, field_name: str) -> str:
    try:
        datetime.fromisoformat(v)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a valid ISO-8601 timestamp, got: {v!r}") from exc
    return v


def _validate_unique_list(values: list[str], field_name: str) -> list[str]:
    if len(set(values)) != len(values):
        raise ValueError(f"{field_name} must not contain duplicate entries: {values!r}")
    return values


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BaseImageSpec(StrictModel):
    repository: str = Field(..., min_length=3)
    tag: str = Field(..., min_length=1)
    digest: str
    apt_snapshot: str

    @field_validator("repository")
    @classmethod
    def validate_repository(cls, v: str) -> str:
        if not BASE_IMAGE_REPO_RE.match(v) or ".." in v or "//" in v:
            raise ValueError(f"Invalid base_image.repository: {v!r}")
        if v not in ALLOWED_BASE_IMAGE_REPOS:
            raise ValueError(
                f"base_image.repository {v!r} not in allowed official base image repos "
                f"{sorted(ALLOWED_BASE_IMAGE_REPOS)}"
            )
        return v

    @field_validator("tag")
    @classmethod
    def validate_tag(cls, v: str) -> str:
        if not SAFE_TAG_RE.match(v):
            raise ValueError(f"Invalid base_image.tag: {v!r}")
        return v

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

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, v: str) -> str:
        if not SAFE_FILENAME_RE.match(v) or "/" in v or "\\" in v or ".." in v:
            raise ValueError(f"Invalid source_files.filename (path traversal blocked): {v!r}")
        return v

    @field_validator("url")
    @classmethod
    def validate_https_and_host(cls, v: str) -> str:
        return validate_strict_https_url(v, ALLOWED_UBUNTU_SOURCE_HOSTS, "source_files.url")

    @model_validator(mode="after")
    def validate_filename_matches_url_basename(self) -> SourceFileRef:
        url_basename = PurePosixPath(urlparse(self.url).path).name
        if url_basename != self.filename:
            raise ValueError(
                f"source_files.filename ({self.filename!r}) must match URL basename ({url_basename!r})"
            )
        return self


class MysqlUpstreamSpec(StrictModel):
    provider: str = Field(..., min_length=3)
    maintenance_note: str = Field(..., min_length=3)
    support_until: str
    source_name: str
    series: str
    pocket: Literal["Security", "Updates"]
    component: str
    package_version: str
    upstream_base_version: str
    eol_baseline_version: str
    date_published: str
    changelog_url: str
    source_files: list[SourceFileRef] = Field(..., min_length=2)
    security_patches: list[str] = Field(default_factory=list)
    post_eol_cve_count: int = Field(..., ge=0)

    @field_validator("provider", "maintenance_note")
    @classmethod
    def validate_free_text(cls, v: str) -> str:
        return _validate_single_line_text(v, "upstream text field")

    @field_validator("source_name", "series")
    @classmethod
    def validate_identifier(cls, v: str) -> str:
        if not SAFE_IDENTIFIER_RE.match(v):
            raise ValueError(f"Invalid upstream identifier: {v!r}")
        return v

    @field_validator("package_version", "eol_baseline_version")
    @classmethod
    def validate_pkg_ver(cls, v: str) -> str:
        if not SAFE_PKG_VER_RE.match(v):
            raise ValueError(f"Invalid Ubuntu package version: {v!r}")
        return v

    @field_validator("upstream_base_version")
    @classmethod
    def validate_base_ver(cls, v: str) -> str:
        if not UPSTREAM_BASE_VER_RE.match(v):
            raise ValueError(f"Invalid upstream_base_version: {v!r}")
        return v

    @field_validator("date_published")
    @classmethod
    def validate_date_published(cls, v: str) -> str:
        return _validate_iso_timestamp(v, "date_published")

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
        return validate_strict_https_url(v, ALLOWED_CHANGELOG_HOSTS, "changelog_url")

    @field_validator("security_patches")
    @classmethod
    def validate_security_patches(cls, patches: list[str]) -> list[str]:
        for p in patches:
            if not SAFE_FILENAME_RE.match(p):
                raise ValueError(f"Invalid security patch filename: {p!r}")
        return patches

    @model_validator(mode="after")
    def validate_source_archives(self) -> MysqlUpstreamSpec:
        names = [f.filename for f in self.source_files]
        if len(set(names)) != len(names):
            raise ValueError(f"Duplicate filenames in source_files: {names!r}")
        dsc_files = [n for n in names if n.endswith(".dsc")]
        has_orig = any(".orig.tar." in n for n in names)
        has_debian = any(".debian.tar." in n for n in names)
        if len(dsc_files) != 1 or not (has_orig and has_debian):
            raise ValueError(
                "GPLv2 corresponding source check failed: source_files must include exactly one .dsc, "
                "plus .orig.tar.* and .debian.tar.*"
            )
        return self


class MysqlLicensingSpec(StrictModel):
    primary_license: Literal["GPL-2.0-only"]
    entrypoint_upstream: str
    entrypoint_commit: str
    written_offer_years: int = Field(..., ge=3)

    @field_validator("entrypoint_upstream")
    @classmethod
    def validate_entrypoint_upstream(cls, v: str) -> str:
        v = v.rstrip("/")
        if not GITHUB_REPO_URL_RE.match(v):
            raise ValueError(f"entrypoint_upstream must be a GitHub repo HTTPS URL, got: {v!r}")
        return v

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
        _validate_unique_list(tags, "tags.floating")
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

    @field_validator("series")
    @classmethod
    def validate_series(cls, v: str) -> str:
        if not SERIES_RE.match(v):
            raise ValueError(f"series must match MAJOR.MINOR (e.g. '8.0'), got: {v!r}")
        return v

    @field_validator("org", "image_repo")
    @classmethod
    def validate_repo(cls, v: str) -> str:
        if not SAFE_REPO_RE.match(v):
            raise ValueError(f"Invalid org/image_repo name: {v!r}")
        return v

    @field_validator("architectures")
    @classmethod
    def validate_unique_arches(cls, v: list[Literal["linux/amd64", "linux/arm64"]]) -> list[Literal["linux/amd64", "linux/arm64"]]:
        _validate_unique_list(list(v), "architectures")
        return v

    @field_validator("variants")
    @classmethod
    def validate_unique_variants(cls, v: list[Literal["standard"]]) -> list[Literal["standard"]]:
        _validate_unique_list(list(v), "variants")
        return v

    @model_validator(mode="after")
    def validate_revision_tag_consistency(self) -> MysqlRecipe:
        if self.base_image.repository != "docker.io/library/ubuntu":
            raise ValueError(
                f"MysqlRecipe requires Ubuntu base image, got: {self.base_image.repository!r}"
            )
        expected_codename = UBUNTU_TAG_TO_CODENAME.get(self.base_image.tag)
        if expected_codename and self.upstream.series != expected_codename:
            raise ValueError(
                f"base_image.tag {self.base_image.tag!r} maps to Ubuntu {expected_codename!r}, "
                f"which conflicts with upstream.series {self.upstream.series!r}"
            )
        if not self.upstream.upstream_base_version.startswith(f"{self.series}."):
            raise ValueError(
                f"upstream.upstream_base_version ({self.upstream.upstream_base_version!r}) "
                f"must belong to series {self.series!r}"
            )
        pkg_up = extract_deb_upstream_version(self.upstream.package_version)
        if not pkg_up.startswith(f"{self.series}."):
            raise ValueError(
                f"upstream.package_version ({self.upstream.package_version!r}) upstream segment "
                f"{pkg_up!r} must belong to series {self.series!r}"
            )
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

    @field_validator("file")
    @classmethod
    def validate_file(cls, v: str) -> str:
        if not PATCH_REL_PATH_RE.match(v) or ".." in v:
            raise ValueError(
                f"extra_patches.file must match '<series>/<name>.patch' without traversal, got: {v!r}"
            )
        return v

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, v: str) -> str:
        if not SHA256_HEX_RE.match(v):
            raise ValueError(f"extra_patches.sha256 must be 64-char hex, got: {v!r}")
        return v

    @field_validator("source_url")
    @classmethod
    def validate_source_url(cls, v: str | None) -> str | None:
        if v is not None:
            parsed = urlparse(v)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError(f"extra_patches.source_url must use https://, got: {v!r}")
        return v


class RuntimePhpUpstreamSpec(StrictModel):
    provider: str = Field(..., min_length=3)
    maintenance_note: str = Field(..., min_length=3)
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

    @field_validator("provider", "maintenance_note")
    @classmethod
    def validate_free_text(cls, v: str) -> str:
        return _validate_single_line_text(v, "upstream text field")

    @field_validator("repository")
    @classmethod
    def validate_repo_url(cls, v: str) -> str:
        v = v.rstrip("/")
        if not GITHUB_REPO_URL_RE.match(v):
            raise ValueError(f"upstream.repository must be a GitHub repo HTTPS URL, got: {v!r}")
        return v

    @field_validator("branch")
    @classmethod
    def validate_branch(cls, v: str) -> str:
        if not SAFE_IDENTIFIER_RE.match(v):
            raise ValueError(f"Invalid upstream.branch: {v!r}")
        return v

    @field_validator("commit")
    @classmethod
    def validate_commit(cls, v: str) -> str:
        if not COMMIT_RE.match(v):
            raise ValueError(f"upstream.commit must be a 40-char git SHA, got: {v!r}")
        return v

    @field_validator("commit_date")
    @classmethod
    def validate_commit_date(cls, v: str) -> str:
        return _validate_iso_timestamp(v, "commit_date")

    @field_validator("upstream_base_version")
    @classmethod
    def validate_base_ver(cls, v: str) -> str:
        if not UPSTREAM_BASE_VER_RE.match(v):
            raise ValueError(f"Invalid upstream_base_version: {v!r}")
        return v

    @field_validator("patch_level")
    @classmethod
    def validate_patch_level(cls, v: str) -> str:
        if not PATCH_LEVEL_RE.match(v):
            raise ValueError(f"upstream.patch_level must match secYYYYMMDD, got: {v!r}")
        return v


class WrittenPermissionEvidence(StrictModel):
    """Structured archived written permission from group@php.net (PHP License 3.01 Clause 4)."""

    path: str
    sha256: str
    granted_at: str

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        if not PERMISSION_REL_PATH_RE.match(v) or ".." in v:
            raise ValueError(
                "php_group_written_permission_ref.path must point to an archived file under "
                f"docs/permissions/*.{{txt,md,pdf,asc}}, got: {v!r}"
            )
        return v

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, v: str) -> str:
        if not SHA256_HEX_RE.match(v):
            raise ValueError(f"php_group_written_permission_ref.sha256 must be 64-char hex, got: {v!r}")
        return v

    @field_validator("granted_at")
    @classmethod
    def validate_granted_at(cls, v: str) -> str:
        if not ISO_DATE_RE.match(v):
            raise ValueError(f"php_group_written_permission_ref.granted_at must be YYYY-MM-DD, got: {v!r}")
        return v


class RuntimePhpLicensingSpec(StrictModel):
    primary_license: Literal["PHP-3.01"]
    helper_scripts_upstream: str
    helper_scripts_commit: str
    helper_scripts_license: str
    php_group_written_permission_ref: WrittenPermissionEvidence | None = None
    written_offer_years: int = Field(..., ge=3)

    @field_validator("helper_scripts_license")
    @classmethod
    def validate_helper_license(cls, v: str) -> str:
        return _validate_single_line_text(v, "helper_scripts_license")

    @field_validator("helper_scripts_upstream")
    @classmethod
    def validate_helper_upstream(cls, v: str) -> str:
        v = v.rstrip("/")
        if not GITHUB_REPO_URL_RE.match(v):
            raise ValueError(f"helper_scripts_upstream must be a GitHub repo HTTPS URL, got: {v!r}")
        return v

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
        placeholders = PLACEHOLDER_RE.findall(v)
        if not placeholders or any(p != "variant" for p in placeholders):
            raise ValueError(
                f"Tag template must contain only '{{variant}}' placeholders, got: {v!r}"
            )
        stripped = v.replace("{variant}", "")
        if "{" in stripped or "}" in stripped:
            raise ValueError(f"Unbalanced braces in tag template: {v!r}")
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

    @field_validator("series")
    @classmethod
    def validate_series(cls, v: str) -> str:
        if not SERIES_RE.match(v):
            raise ValueError(f"series must match MAJOR.MINOR (e.g. '8.1'), got: {v!r}")
        return v

    @field_validator("org", "image_repo")
    @classmethod
    def validate_repo(cls, v: str) -> str:
        if not SAFE_REPO_RE.match(v):
            raise ValueError(f"Invalid org/image_repo name: {v!r}")
        return v

    @field_validator("architectures")
    @classmethod
    def validate_unique_arches(cls, v: list[Literal["linux/amd64", "linux/arm64"]]) -> list[Literal["linux/amd64", "linux/arm64"]]:
        _validate_unique_list(list(v), "architectures")
        return v

    @field_validator("variants")
    @classmethod
    def validate_unique_variants(cls, v: list[Literal["cli", "fpm", "apache"]]) -> list[Literal["cli", "fpm", "apache"]]:
        _validate_unique_list(list(v), "variants")
        return v

    @model_validator(mode="after")
    def validate_php_license_clause4_and_tags(self) -> RuntimePhpRecipe:
        has_permission = self.licensing.php_group_written_permission_ref is not None
        if not has_permission:
            if "php" in self.org.lower():
                raise ValueError(
                    "PHP License 3.01 Clause 4 violation (G5): without structured archived written permission "
                    f"in licensing.php_group_written_permission_ref, org cannot contain 'php'; got {self.org!r}"
                )
            repo_lower = self.image_repo.lower()
            is_foo_for_php = bool(re.match(r"^[a-z0-9][a-z0-9._-]*-for-php$", repo_lower))
            if "php" in repo_lower and not is_foo_for_php:
                raise ValueError(
                    "PHP License 3.01 Clause 4 violation (G5): without structured archived written permission "
                    "in licensing.php_group_written_permission_ref, image_repo must either omit 'php' "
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
        return self.tags.immutable_template.replace("{variant}", variant)

    def floating_tag(self, variant: str) -> str:
        return self.tags.floating_template.replace("{variant}", variant)


class NginxLicensingSpec(StrictModel):
    primary_license: Literal["BSD-2-Clause"]
    entrypoint_upstream: str
    entrypoint_commit: str
    written_offer_years: int = Field(..., ge=3)

    @field_validator("entrypoint_upstream")
    @classmethod
    def validate_entrypoint_upstream(cls, v: str) -> str:
        v = v.rstrip("/")
        if not GITHUB_REPO_URL_RE.match(v):
            raise ValueError(f"entrypoint_upstream must be a GitHub repo HTTPS URL, got: {v!r}")
        return v

    @field_validator("entrypoint_commit")
    @classmethod
    def validate_commit(cls, v: str) -> str:
        if not COMMIT_RE.match(v):
            raise ValueError(f"entrypoint_commit must be a 40-char git SHA, got: {v!r}")
        return v


class NginxRecipe(StrictModel):
    schema_version: Literal[1]
    product_type: Literal["nginx"]
    series: str
    org: str
    image_repo: str
    revision: int = Field(..., ge=1)
    architectures: list[Literal["linux/amd64", "linux/arm64"]] = Field(..., min_length=1)
    variants: list[Literal["standard"]] = Field(..., min_length=1)
    base_image: BaseImageSpec
    upstream: MysqlUpstreamSpec
    licensing: NginxLicensingSpec
    tags: MysqlTagsSpec

    @field_validator("series")
    @classmethod
    def validate_series(cls, v: str) -> str:
        if not SERIES_RE.match(v):
            raise ValueError(f"series must match MAJOR.MINOR (e.g. '1.24'), got: {v!r}")
        return v

    @field_validator("org", "image_repo")
    @classmethod
    def validate_repo(cls, v: str) -> str:
        if not SAFE_REPO_RE.match(v):
            raise ValueError(f"Invalid org/image_repo name: {v!r}")
        return v

    @field_validator("architectures")
    @classmethod
    def validate_unique_arches(
        cls, v: list[Literal["linux/amd64", "linux/arm64"]]
    ) -> list[Literal["linux/amd64", "linux/arm64"]]:
        _validate_unique_list(list(v), "architectures")
        return v

    @field_validator("variants")
    @classmethod
    def validate_unique_variants(cls, v: list[Literal["standard"]]) -> list[Literal["standard"]]:
        _validate_unique_list(list(v), "variants")
        return v

    @model_validator(mode="after")
    def validate_nginx_invariants(self) -> NginxRecipe:
        if self.base_image.repository != "docker.io/library/ubuntu":
            raise ValueError(
                f"NginxRecipe requires Ubuntu base image, got: {self.base_image.repository!r}"
            )
        expected_codename = UBUNTU_TAG_TO_CODENAME.get(self.base_image.tag)
        if expected_codename and self.upstream.series != expected_codename:
            raise ValueError(
                f"base_image.tag {self.base_image.tag!r} maps to Ubuntu {expected_codename!r}, "
                f"which conflicts with upstream.series {self.upstream.series!r}"
            )
        if not self.upstream.upstream_base_version.startswith(f"{self.series}."):
            raise ValueError(
                f"upstream.upstream_base_version ({self.upstream.upstream_base_version!r}) "
                f"must belong to series {self.series!r}"
            )
        pkg_up = extract_deb_upstream_version(self.upstream.package_version)
        if not pkg_up.startswith(f"{self.series}."):
            raise ValueError(
                f"upstream.package_version ({self.upstream.package_version!r}) upstream segment "
                f"{pkg_up!r} must belong to series {self.series!r}"
            )
        expected_suffix = f"-r{self.revision}"
        if not self.tags.immutable.endswith(expected_suffix):
            raise ValueError(
                f"tags.immutable ({self.tags.immutable!r}) must end with {expected_suffix!r}"
            )
        return self

    def full_image_repo(self) -> str:
        return f"ghcr.io/{self.org}/{self.image_repo}"


class DebianSourceFileRef(StrictModel):
    filename: str = Field(..., min_length=3)
    url: str
    sha256: str

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, v: str) -> str:
        if not SAFE_FILENAME_RE.match(v) or "/" in v or "\\" in v or ".." in v:
            raise ValueError(f"Invalid Debian source filename (path traversal blocked): {v!r}")
        return v

    @field_validator("url")
    @classmethod
    def validate_https_and_host(cls, v: str) -> str:
        return validate_strict_https_url(v, ALLOWED_DEBIAN_SOURCE_HOSTS, "Debian source_files.url")

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, v: str) -> str:
        if not SHA256_HEX_RE.match(v):
            raise ValueError(f"Debian source_files.sha256 must be 64-char hex, got: {v!r}")
        return v

    @model_validator(mode="after")
    def validate_filename_matches_url_basename(self) -> DebianSourceFileRef:
        url_basename = PurePosixPath(urlparse(self.url).path).name
        if url_basename != self.filename:
            raise ValueError(
                f"source_files.filename ({self.filename!r}) must match URL basename ({url_basename!r})"
            )
        return self


class DebianAptUpstreamSpec(StrictModel):
    provider: str = Field(..., min_length=3)
    maintenance_note: str = Field(..., min_length=3)
    lts_support_tier: Literal["best_effort"]
    support_until: str
    source_name: str
    suite: Literal["bookworm-security", "trixie-security"]
    component: str
    package_version: str
    upstream_base_version: str
    security_tracker_url: str
    source_files: list[DebianSourceFileRef] = Field(..., min_length=2)
    recent_dlas: list[str] = Field(default_factory=list)

    @field_validator("provider", "maintenance_note")
    @classmethod
    def validate_free_text(cls, v: str) -> str:
        return _validate_single_line_text(v, "upstream text field")

    @field_validator("source_name")
    @classmethod
    def validate_identifier(cls, v: str) -> str:
        if not SAFE_IDENTIFIER_RE.match(v):
            raise ValueError(f"Invalid upstream source_name: {v!r}")
        return v

    @field_validator("package_version")
    @classmethod
    def validate_pkg_ver(cls, v: str) -> str:
        if not SAFE_PKG_VER_RE.match(v):
            raise ValueError(f"Invalid Debian package version: {v!r}")
        return v

    @field_validator("upstream_base_version")
    @classmethod
    def validate_base_ver(cls, v: str) -> str:
        if not UPSTREAM_BASE_VER_RE.match(v):
            raise ValueError(f"Invalid upstream_base_version: {v!r}")
        return v

    @field_validator("component")
    @classmethod
    def validate_main_only(cls, v: str) -> str:
        if v != "main":
            raise ValueError(f"Policy violation (G5): Debian component must be 'main', got: {v!r}")
        return v

    @field_validator("support_until")
    @classmethod
    def validate_support_until(cls, v: str) -> str:
        if not YEAR_MONTH_RE.match(v):
            raise ValueError(f"support_until must be YYYY-MM, got: {v!r}")
        return v

    @field_validator("security_tracker_url")
    @classmethod
    def validate_tracker_url(cls, v: str) -> str:
        return validate_strict_https_url(v, ALLOWED_DEBIAN_TRACKER_HOSTS, "security_tracker_url")

    @field_validator("recent_dlas")
    @classmethod
    def validate_dlas(cls, dlas: list[str]) -> list[str]:
        _validate_unique_list(dlas, "recent_dlas")
        for dla in dlas:
            if not DLA_ID_RE.match(dla):
                raise ValueError(f"Invalid DLA identifier: {dla!r}")
        return dlas

    @model_validator(mode="after")
    def validate_source_archives(self) -> DebianAptUpstreamSpec:
        names = [f.filename for f in self.source_files]
        if len(set(names)) != len(names):
            raise ValueError(f"Duplicate filenames in source_files: {names!r}")
        dsc_files = [n for n in names if n.endswith(".dsc")]
        has_orig = any(".orig.tar." in n for n in names)
        has_debian = any(".debian.tar." in n for n in names)
        if len(dsc_files) != 1 or not (has_orig and has_debian):
            raise ValueError(
                "Debian corresponding source check failed: source_files must include exactly one .dsc, "
                "plus .orig.tar.* and .debian.tar.*"
            )
        return self


class RedisLicensingSpec(StrictModel):
    primary_license: Literal["BSD-3-Clause"]
    entrypoint_upstream: str
    entrypoint_commit: str
    written_offer_years: int = Field(..., ge=3)

    @field_validator("entrypoint_upstream")
    @classmethod
    def validate_entrypoint_upstream(cls, v: str) -> str:
        v = v.rstrip("/")
        if not GITHUB_REPO_URL_RE.match(v):
            raise ValueError(f"entrypoint_upstream must be a GitHub repo HTTPS URL, got: {v!r}")
        return v

    @field_validator("entrypoint_commit")
    @classmethod
    def validate_commit(cls, v: str) -> str:
        if not COMMIT_RE.match(v):
            raise ValueError(f"entrypoint_commit must be a 40-char git SHA, got: {v!r}")
        return v


class RedisRecipe(StrictModel):
    schema_version: Literal[1]
    product_type: Literal["redis"]
    series: str
    org: str
    image_repo: str
    revision: int = Field(..., ge=1)
    architectures: list[Literal["linux/amd64", "linux/arm64"]] = Field(..., min_length=1)
    variants: list[Literal["standard"]] = Field(..., min_length=1)
    base_image: BaseImageSpec
    upstream: DebianAptUpstreamSpec
    licensing: RedisLicensingSpec
    tags: MysqlTagsSpec

    @field_validator("series")
    @classmethod
    def validate_series(cls, v: str) -> str:
        if not SERIES_RE.match(v):
            raise ValueError(f"series must match MAJOR.MINOR (e.g. '7.0'), got: {v!r}")
        return v

    @field_validator("org", "image_repo")
    @classmethod
    def validate_repo(cls, v: str) -> str:
        if not SAFE_REPO_RE.match(v):
            raise ValueError(f"Invalid org/image_repo name: {v!r}")
        return v

    @field_validator("architectures")
    @classmethod
    def validate_unique_arches(
        cls, v: list[Literal["linux/amd64", "linux/arm64"]]
    ) -> list[Literal["linux/amd64", "linux/arm64"]]:
        _validate_unique_list(list(v), "architectures")
        return v

    @field_validator("variants")
    @classmethod
    def validate_unique_variants(cls, v: list[Literal["standard"]]) -> list[Literal["standard"]]:
        _validate_unique_list(list(v), "variants")
        return v

    @model_validator(mode="after")
    def validate_redis_invariants(self) -> RedisRecipe:
        if self.base_image.repository != "docker.io/library/debian":
            raise ValueError(
                f"RedisRecipe (Stage 2A) requires Debian base image, got: {self.base_image.repository!r}"
            )
        expected_codename = DEBIAN_TAG_TO_CODENAME.get(self.base_image.tag)
        if expected_codename and not self.upstream.suite.startswith(f"{expected_codename}-"):
            raise ValueError(
                f"base_image.tag {self.base_image.tag!r} maps to Debian {expected_codename!r}, "
                f"which conflicts with upstream.suite {self.upstream.suite!r}"
            )
        if not self.upstream.upstream_base_version.startswith(f"{self.series}."):
            raise ValueError(
                f"upstream.upstream_base_version ({self.upstream.upstream_base_version!r}) "
                f"must belong to series {self.series!r}"
            )
        pkg_up = extract_deb_upstream_version(self.upstream.package_version)
        if not pkg_up.startswith(f"{self.series}."):
            raise ValueError(
                f"upstream.package_version ({self.upstream.package_version!r}) upstream segment "
                f"{pkg_up!r} must belong to series {self.series!r}"
            )
        expected_suffix = f"-r{self.revision}"
        if not self.tags.immutable.endswith(expected_suffix):
            raise ValueError(
                f"tags.immutable ({self.tags.immutable!r}) must end with {expected_suffix!r}"
            )
        return self

    def full_image_repo(self) -> str:
        return f"ghcr.io/{self.org}/{self.image_repo}"


Recipe = Annotated[
    Union[MysqlRecipe, RuntimePhpRecipe, NginxRecipe, RedisRecipe],
    Field(discriminator="product_type"),
]
RECIPE_ADAPTER: TypeAdapter[Recipe] = TypeAdapter(Recipe)


def _sha256_file_local(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_repo_references(repo_root: Path, recipe: Recipe) -> None:
    """Verify repository-local file references (guard, legal notices, patches & PHP Clause 4)."""
    resolved_root = repo_root.resolve()
    if isinstance(recipe, (NginxRecipe, RedisRecipe)):
        guard_file = (resolved_root / "images" / "common" / "openels-guard.sh").resolve()
        if not guard_file.is_file() or guard_file.stat().st_size == 0:
            raise FileNotFoundError(
                f"Missing shared container guard library required by {recipe.product_type}: {guard_file}"
            )
    if isinstance(recipe, NginxRecipe):
        nginx_dir = (resolved_root / "images" / "nginx" / recipe.series).resolve()
        required_docs = (
            nginx_dir / "SOURCE-OFFER.txt",
            nginx_dir / "LICENSE.NGINX",
            nginx_dir / "DOCKER-NGINX-LICENSE",
        )
        for doc in required_docs:
            if not doc.is_file() or doc.stat().st_size == 0:
                raise FileNotFoundError(f"Missing or empty Nginx legal document: {doc}")
        offer_text = (nginx_dir / "SOURCE-OFFER.txt").read_text(encoding="utf-8")
        if f"{recipe.licensing.written_offer_years}-Year Written Offer" not in offer_text:
            raise ValueError(
                f"{nginx_dir / 'SOURCE-OFFER.txt'} must document the "
                f"{recipe.licensing.written_offer_years}-Year Written Offer"
            )
        if recipe.licensing.primary_license not in offer_text:
            raise ValueError(
                f"{nginx_dir / 'SOURCE-OFFER.txt'} must reference primary license "
                f"{recipe.licensing.primary_license!r}"
            )
    if isinstance(recipe, RedisRecipe):
        redis_dir = (resolved_root / "images" / "redis" / recipe.series).resolve()
        offer_file = redis_dir / "SOURCE-OFFER.txt"
        if not offer_file.is_file() or offer_file.stat().st_size == 0:
            raise FileNotFoundError(f"Missing or empty Redis legal document: {offer_file}")
        offer_text = offer_file.read_text(encoding="utf-8")
        if f"{recipe.licensing.written_offer_years}-Year Written Offer" not in offer_text:
            raise ValueError(
                f"{offer_file} must document the {recipe.licensing.written_offer_years}-Year Written Offer"
            )
        if recipe.licensing.primary_license not in offer_text:
            raise ValueError(
                f"{offer_file} must reference primary license {recipe.licensing.primary_license!r}"
            )
    if isinstance(recipe, RuntimePhpRecipe):
        patches_root = (resolved_root / "images" / "runtime-php" / "common" / "patches").resolve()
        for patch_ref in recipe.upstream.extra_patches:
            patch_file = (patches_root / patch_ref.file).resolve()
            if not patch_file.is_relative_to(patches_root):
                raise ValueError(
                    f"Path traversal blocked for extra_patches.file={patch_ref.file!r}"
                )
            if not patch_file.is_file():
                raise FileNotFoundError(f"Missing patch file: {patch_ref.file}")
            actual_sha = _sha256_file_local(patch_file)
            if actual_sha != patch_ref.sha256:
                raise ValueError(
                    f"Patch SHA256 mismatch for {patch_ref.file}: "
                    f"expected {patch_ref.sha256}, got {actual_sha}"
                )

        perm = recipe.licensing.php_group_written_permission_ref
        if perm is not None:
            perm_root = (resolved_root / "docs" / "permissions").resolve()
            perm_file = (resolved_root / perm.path).resolve()
            if not perm_file.is_relative_to(perm_root):
                raise ValueError(
                    f"PHP License Clause 4 permission path escapes docs/permissions: {perm.path!r}"
                )
            if not perm_file.is_file() or perm_file.stat().st_size == 0:
                raise FileNotFoundError(
                    f"PHP License 3.01 Clause 4 gate failed: archived permission file missing or empty: {perm.path}"
                )
            actual_perm_sha = _sha256_file_local(perm_file)
            if actual_perm_sha != perm.sha256:
                raise ValueError(
                    f"PHP License 3.01 Clause 4 permission SHA256 mismatch for {perm.path}: "
                    f"expected {perm.sha256}, got {actual_perm_sha}"
                )


def load_recipe(path: Path, *, validate_filename: bool = False) -> Recipe:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Recipe file {path} must contain a YAML mapping")
    recipe = RECIPE_ADAPTER.validate_python(raw)
    if validate_filename or path.parent.parent.name == "recipes":
        if path.stem != recipe.series:
            raise ValueError(
                f"Recipe filename stem {path.stem!r} must match declared series {recipe.series!r} in {path}"
            )
    return recipe


def discover_recipe_files(repo_root: Path) -> list[Path]:
    recipes_dir = (repo_root / "recipes").resolve()
    if not recipes_dir.is_dir():
        return []
    found: list[Path] = []
    for p in sorted(recipes_dir.rglob("*.yaml")):
        if p.is_symlink():
            raise ValueError(f"Symlink recipe files are forbidden: {p}")
        resolved = p.resolve()
        if not resolved.is_relative_to(recipes_dir):
            raise ValueError(f"Recipe path escapes recipes directory: {p}")
        if resolved.is_file():
            found.append(p)
    return found


def load_all_recipes(repo_root: Path) -> list[tuple[Path, Recipe]]:
    results: list[tuple[Path, Recipe]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for path in discover_recipe_files(repo_root):
        recipe = load_recipe(path, validate_filename=True)
        key = (recipe.product_type, recipe.full_image_repo(), recipe.series)
        if key in seen_keys:
            raise ValueError(f"Duplicate recipe detected for {key} at {path}")
        seen_keys.add(key)
        results.append((path, recipe))
    return results
