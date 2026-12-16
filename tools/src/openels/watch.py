from __future__ import annotations

import hashlib
import lzma
import os
import re
import time
from datetime import datetime, timedelta, timezone
from functools import cmp_to_key
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.parse import urljoin, urlparse

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from openels.models import (
    ALLOWED_ALMALINUX_ERRATA_HOSTS,
    ALLOWED_ALMALINUX_OVAL_HOSTS,
    ALLOWED_ALMALINUX_REPO_HOSTS,
    ALLOWED_CHANGELOG_HOSTS,
    ALLOWED_DEBIAN_SOURCE_HOSTS,
    ALLOWED_DEBIAN_TRACKER_HOSTS,
    ALSA_ID_STRICT_RE,
    BASE_IMAGE_REPO_RE,
    COMMIT_RE,
    CVE_ID_RE,
    DIGEST_RE,
    DLA_ID_RE,
    GHSA_ID_RE,
    MAJOR_SERIES_RE,
    OCI_PLATFORM_TO_RPM_ARCH,
    PATCH_LEVEL_RE,
    RECIPE_ADAPTER,
    SAFE_FILENAME_RE,
    SAFE_IDENTIFIER_RE,
    SAFE_PKG_VER_RE,
    SAFE_TAG_RE,
    SERIES_RE,
    SNAPSHOT_RE,
    AlmalinuxLockedRpmRef,
    AlmalinuxSrpmRef,
    DebianSourceFileRef,
    MysqlRecipe,
    NginxRecipe,
    PostgresRecipe,
    Recipe,
    RedisRecipe,
    RuntimePhpRecipe,
    SourceFileRef,
    atomic_write_text,
    extract_deb_upstream_version,
    load_all_recipes,
    validate_strict_https_url,
)
from openels.rpm_utils import (
    RPM_MODULE_REL_RE,
    compare_rpm_evr,
    decompress_bounded,
    extract_rpm_upstream_version,
    format_el_immutable_tag,
    parse_almalinux_oval_xml,
    parse_primary_xml,
    parse_repomd_xml,
    split_rpm_evr,
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
GHSA_RE = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b")
DLA_RE = re.compile(r"\bDLA-\d+-\d+\b")
DEBIAN_VER_RE = re.compile(r"^(?:\d+:)?(\d+\.\d+\.\d+)-\d+~?(deb\d+u\d+)$")
PATCH_RE = re.compile(r"debian/patches/([A-Za-z0-9._-]+\.patch)")
BACKPORT_RE = re.compile(r"^Backported from ([0-9.]+)", re.MULTILINE)
UBUNTU_VER_RE = re.compile(r"^(\d+\.\d+\.\d+)-\d+ubuntu\d+\.(\d+\.\d+)\.(\d+)$")
RECIPE_REL_PATH_RE = re.compile(r"^recipes/[a-z0-9_-]+/\d+(?:\.\d+)?\.yaml$")
ALLOWED_LAUNCHPAD_API_HOSTS = frozenset({"api.launchpad.net"})
ALLOWED_UBUNTU_SECURITY_HOSTS = frozenset({"ubuntu.com", "www.ubuntu.com"})
ALLOWED_GITHUB_API_HOSTS = frozenset({"api.github.com"})
ALLOWED_GITHUB_RAW_HOSTS = frozenset({"raw.githubusercontent.com"})
ALLOWED_DOCKERHUB_HOSTS = frozenset({"auth.docker.io", "registry-1.docker.io"})
ALLOWED_SNAPSHOT_HOSTS = frozenset({"snapshot.ubuntu.com", "snapshot.debian.org"})
MAX_SAFE_REDIRECTS = 5


def _deb_char_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch == "":
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _compare_deb_fragment(a: str, b: str) -> int:
    ia, ib = 0, 0
    la, lb = len(a), len(b)
    while ia < la or ib < lb:
        # Compare non-digit prefix lexically using Debian ordering (~ sorts before everything)
        while (ia < la and not a[ia].isdigit()) or (ib < lb and not b[ib].isdigit()):
            ca = a[ia] if ia < la and not a[ia].isdigit() else ""
            cb = b[ib] if ib < lb and not b[ib].isdigit() else ""
            if ca != cb:
                return -1 if _deb_char_order(ca) < _deb_char_order(cb) else 1
            if ca:
                ia += 1
            if cb:
                ib += 1
        # Compare numeric run as integers
        sa = ia
        while ia < la and a[ia].isdigit():
            ia += 1
        sb = ib
        while ib < lb and b[ib].isdigit():
            ib += 1
        na = int(a[sa:ia]) if ia > sa else 0
        nb = int(b[sb:ib]) if ib > sb else 0
        if na != nb:
            return -1 if na < nb else 1
    return 0


def compare_deb_versions(a: str, b: str) -> int:
    """Compare two Debian/Ubuntu package versions per Debian Policy §5.6.12.

    Returns -1 if a < b, 0 if a == b, 1 if a > b.
    """

    def split_ver(v: str) -> tuple[int, str, str]:
        if ":" in v:
            ep_str, rest = v.split(":", 1)
            if not ep_str.isdigit():
                raise ValueError(f"Invalid non-numeric Debian epoch in version {v!r}")
            epoch = int(ep_str)
        else:
            epoch, rest = 0, v
        if "-" in rest:
            upstream, rev = rest.rsplit("-", 1)
        else:
            upstream, rev = rest, ""
        return epoch, upstream, rev

    ea, ua, ra = split_ver(a)
    eb, ub, rb = split_ver(b)
    if ea != eb:
        return -1 if ea < eb else 1
    cmp_u = _compare_deb_fragment(ua, ub)
    if cmp_u != 0:
        return cmp_u
    return _compare_deb_fragment(ra, rb)


def format_mysql_immutable_tag(package_version: str, revision: int) -> str:
    m = UBUNTU_VER_RE.match(package_version)
    if m:
        upstream_ver, ubuntu_rel, patch_num = m.groups()
        return f"{upstream_ver}-ubuntu{ubuntu_rel}.{patch_num}-r{revision}"
    sanitized = re.sub(r"[^A-Za-z0-9._-]", "-", package_version)
    return f"{sanitized}-r{revision}"


def format_debian_immutable_tag(package_version: str, revision: int) -> str:
    m = DEBIAN_VER_RE.match(package_version)
    if m:
        upstream_ver, deb_suffix = m.groups()
        return f"{upstream_ver}-{deb_suffix}-r{revision}"
    no_epoch = package_version.split(":", 1)[-1]
    sanitized = re.sub(r"[^A-Za-z0-9._-]", "-", no_epoch)
    return f"{sanitized}-r{revision}"


def format_runtime_immutable_template(base_version: str, patch_level: str, revision: int) -> str:
    return f"{base_version}-{patch_level}-{{variant}}-r{revision}"


def _validate_recipe_rel_path(v: str) -> str:
    if not RECIPE_REL_PATH_RE.match(v) or ".." in v:
        raise ValueError(f"recipe_path must match recipes/<dir>/<series>.yaml, got: {v!r}")
    return v


def _validate_iso_ts(v: str, field_name: str) -> str:
    try:
        datetime.fromisoformat(v)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be ISO-8601, got: {v!r}") from exc
    return v


class MysqlWatchResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipe_path: str
    series: str
    current_version: str
    latest_version: str
    evaluated_version: str
    update_available: bool
    component: str
    date_published: str
    changelog_url: str
    source_files: list[SourceFileRef] = Field(default_factory=list)
    security_patches: list[str] = Field(default_factory=list)
    post_eol_cves: list[str] = Field(default_factory=list)
    verified_fixed_cves: list[str] = Field(default_factory=list)
    not_affected_cves: list[str] = Field(default_factory=list)
    canonical_cve_cross_check: dict[str, str] = Field(default_factory=dict)

    @field_validator("recipe_path")
    @classmethod
    def check_recipe_path(cls, v: str) -> str:
        return _validate_recipe_rel_path(v)

    @field_validator("series")
    @classmethod
    def check_series(cls, v: str) -> str:
        if not SERIES_RE.match(v):
            raise ValueError(f"Invalid series: {v!r}")
        return v

    @field_validator("current_version", "latest_version", "evaluated_version")
    @classmethod
    def check_pkg_ver(cls, v: str) -> str:
        if not SAFE_PKG_VER_RE.match(v):
            raise ValueError(f"Invalid Ubuntu package version: {v!r}")
        return v

    @field_validator("component")
    @classmethod
    def check_component(cls, v: str) -> str:
        if v != "main":
            raise ValueError(f"Only Ubuntu 'main' component is permitted, got: {v!r}")
        return v

    @field_validator("date_published")
    @classmethod
    def check_date(cls, v: str) -> str:
        return _validate_iso_ts(v, "date_published")

    @field_validator("changelog_url")
    @classmethod
    def check_changelog_url(cls, v: str) -> str:
        parsed = urlparse(v)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_CHANGELOG_HOSTS:
            raise ValueError(f"Invalid changelog_url: {v!r}")
        return v

    @field_validator("security_patches")
    @classmethod
    def check_patches(cls, patches: list[str]) -> list[str]:
        for p in patches:
            if not SAFE_FILENAME_RE.match(p):
                raise ValueError(f"Invalid security patch name: {p!r}")
        return patches

    @field_validator("post_eol_cves", "verified_fixed_cves", "not_affected_cves")
    @classmethod
    def check_cves(cls, ids: list[str]) -> list[str]:
        for cid in ids:
            if not CVE_ID_RE.match(cid):
                raise ValueError(f"Invalid CVE identifier: {cid!r}")
        return ids


class RuntimePhpWatchResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipe_path: str
    series: str
    branch: str
    current_commit: str
    latest_commit: str
    evaluated_commit: str
    commit_date: str
    patch_level: str
    update_available: bool
    ancestor_status: str
    history_rewritten: bool
    backported_from: list[str] = Field(default_factory=list)
    ghsa_ids: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    verified_advisory_ids: list[str] = Field(default_factory=list)
    ghsa_cross_check: dict[str, str] = Field(default_factory=dict)

    @field_validator("recipe_path")
    @classmethod
    def check_recipe_path(cls, v: str) -> str:
        return _validate_recipe_rel_path(v)

    @field_validator("series")
    @classmethod
    def check_series(cls, v: str) -> str:
        if not SERIES_RE.match(v):
            raise ValueError(f"Invalid series: {v!r}")
        return v

    @field_validator("branch")
    @classmethod
    def check_branch(cls, v: str) -> str:
        if not SAFE_IDENTIFIER_RE.match(v):
            raise ValueError(f"Invalid branch: {v!r}")
        return v

    @field_validator("current_commit", "latest_commit", "evaluated_commit")
    @classmethod
    def check_commit(cls, v: str) -> str:
        if not COMMIT_RE.match(v):
            raise ValueError(f"Invalid commit SHA: {v!r}")
        return v

    @field_validator("commit_date")
    @classmethod
    def check_commit_date(cls, v: str) -> str:
        return _validate_iso_ts(v, "commit_date")

    @field_validator("patch_level")
    @classmethod
    def check_patch_level(cls, v: str) -> str:
        if not PATCH_LEVEL_RE.match(v):
            raise ValueError(f"Invalid patch_level: {v!r}")
        return v

    @field_validator("ghsa_ids")
    @classmethod
    def check_ghsas(cls, ids: list[str]) -> list[str]:
        for gid in ids:
            if not GHSA_ID_RE.match(gid):
                raise ValueError(f"Invalid GHSA ID: {gid!r}")
        return ids

    @field_validator("cve_ids")
    @classmethod
    def check_cves(cls, ids: list[str]) -> list[str]:
        for cid in ids:
            if not CVE_ID_RE.match(cid):
                raise ValueError(f"Invalid CVE ID: {cid!r}")
        return ids

    @field_validator("verified_advisory_ids")
    @classmethod
    def check_verified_ids(cls, ids: list[str]) -> list[str]:
        for vid in ids:
            if not (GHSA_ID_RE.match(vid) or CVE_ID_RE.match(vid)):
                raise ValueError(f"Invalid verified advisory ID: {vid!r}")
        return ids


class DebianWatchResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipe_path: str
    series: str
    suite: str
    component: str
    current_version: str
    latest_version: str
    evaluated_version: str
    update_available: bool
    source_files: list[DebianSourceFileRef] = Field(default_factory=list)
    recent_dlas: list[str] = Field(default_factory=list)
    lts_unsupported_warning: bool = False

    @field_validator("recipe_path")
    @classmethod
    def check_recipe_path(cls, v: str) -> str:
        return _validate_recipe_rel_path(v)

    @field_validator("series")
    @classmethod
    def check_series(cls, v: str) -> str:
        if not SERIES_RE.match(v):
            raise ValueError(f"Invalid series: {v!r}")
        return v

    @field_validator("current_version", "latest_version", "evaluated_version")
    @classmethod
    def check_pkg_ver(cls, v: str) -> str:
        if not SAFE_PKG_VER_RE.match(v):
            raise ValueError(f"Invalid Debian package version: {v!r}")
        return v

    @field_validator("component")
    @classmethod
    def check_component(cls, v: str) -> str:
        if v != "main":
            raise ValueError(f"Only Debian 'main' component is permitted, got: {v!r}")
        return v

    @field_validator("recent_dlas")
    @classmethod
    def check_dlas(cls, dlas: list[str]) -> list[str]:
        for dla in dlas:
            if not DLA_ID_RE.match(dla):
                raise ValueError(f"Invalid DLA ID: {dla!r}")
        return dlas


class AlmalinuxWatchResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipe_path: str
    series: str
    el_major: int
    el_minor: str
    module_stream: str | None = None
    current_evr: str
    latest_evr: str
    evaluated_evr: str
    update_available: bool
    locked_rpms: list[AlmalinuxLockedRpmRef] = Field(default_factory=list)
    primary_srpm: AlmalinuxSrpmRef | None = None
    recent_alsas: list[str] = Field(default_factory=list)
    post_eol_cves: list[str] = Field(default_factory=list)
    verified_fixed_cves: list[str] = Field(default_factory=list)
    oval_cross_check: dict[str, str] = Field(default_factory=dict)

    @field_validator("recipe_path")
    @classmethod
    def check_recipe_path(cls, v: str) -> str:
        return _validate_recipe_rel_path(v)

    @field_validator("series")
    @classmethod
    def check_series(cls, v: str) -> str:
        if not (MAJOR_SERIES_RE.match(v) or SERIES_RE.match(v)):
            raise ValueError(f"Invalid series: {v!r}")
        return v

    @field_validator("current_evr", "latest_evr", "evaluated_evr")
    @classmethod
    def check_evr(cls, v: str) -> str:
        split_rpm_evr(v)
        return v

    @field_validator("recent_alsas")
    @classmethod
    def check_alsas(cls, alsas: list[str]) -> list[str]:
        for aid in alsas:
            if not ALSA_ID_STRICT_RE.match(aid):
                raise ValueError(f"Invalid ALSA ID: {aid!r}")
        return alsas

    @field_validator("post_eol_cves", "verified_fixed_cves")
    @classmethod
    def check_cves(cls, cves: list[str]) -> list[str]:
        for cid in cves:
            if not CVE_ID_RE.match(cid):
                raise ValueError(f"Invalid CVE ID: {cid!r}")
        return cves


class WatchReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    checked_at: str
    mysql: list[MysqlWatchResult] = Field(default_factory=list)
    runtime_php: list[RuntimePhpWatchResult] = Field(default_factory=list)
    nginx: list[MysqlWatchResult] = Field(default_factory=list)
    redis: list[DebianWatchResult] = Field(default_factory=list)
    postgres: list[AlmalinuxWatchResult] = Field(default_factory=list)

    @property
    def has_updates(self) -> bool:
        return (
            any(m.update_available for m in self.mysql)
            or any(n.update_available for n in self.nginx)
            or any(r.update_available for r in self.redis)
            or any(pg.update_available for pg in self.postgres)
            or any(p.update_available and not p.history_rewritten for p in self.runtime_php)
        )


class BaseImageUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipe_path: str
    repository: str
    tag: str
    current_digest: str
    latest_digest: str
    current_snapshot: str | None = None
    proposed_snapshot: str | None = None
    update_available: bool

    @field_validator("recipe_path")
    @classmethod
    def check_recipe_path(cls, v: str) -> str:
        return _validate_recipe_rel_path(v)

    @field_validator("repository")
    @classmethod
    def check_repo(cls, v: str) -> str:
        if not BASE_IMAGE_REPO_RE.match(v) or ".." in v:
            raise ValueError(f"Invalid repository: {v!r}")
        return v

    @field_validator("tag")
    @classmethod
    def check_tag(cls, v: str) -> str:
        if not SAFE_TAG_RE.match(v):
            raise ValueError(f"Invalid tag: {v!r}")
        return v

    @field_validator("current_digest", "latest_digest")
    @classmethod
    def check_digest(cls, v: str) -> str:
        if not DIGEST_RE.match(v):
            raise ValueError(f"Invalid digest: {v!r}")
        return v

    @field_validator("current_snapshot", "proposed_snapshot")
    @classmethod
    def check_snapshot(cls, v: str | None) -> str | None:
        if v is not None and not SNAPSHOT_RE.match(v):
            raise ValueError(f"Invalid apt_snapshot: {v!r}")
        return v


class BaseWatchReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    checked_at: str
    updates: list[BaseImageUpdate] = Field(default_factory=list)

    @property
    def has_updates(self) -> bool:
        return any(u.update_available for u in self.updates)


def _public_headers() -> dict[str, str]:
    return {"User-Agent": "openels-watcher/0.2"}


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "openels-watcher/0.2",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _get_with_retry(
    client: httpx.Client,
    url: str,
    *,
    params: dict[str, str] | None = None,
    retries: int = 3,
    allow_404: bool = False,
    allowed_hosts: frozenset[str] | None = None,
    max_redirects: int = MAX_SAFE_REDIRECTS,
) -> httpx.Response:
    """GET with retries and strict per-hop redirect allowlist validation (never blindly follows redirects)."""
    if allowed_hosts is not None:
        validate_strict_https_url(url, allowed_hosts, "upstream URL")
    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            current_url = url
            current_params = params
            resp: httpx.Response | None = None
            for _ in range(max_redirects + 1):
                resp = client.get(current_url, params=current_params, follow_redirects=False)
                current_params = None
                if allowed_hosts is not None:
                    validate_strict_https_url(str(resp.url), allowed_hosts, "upstream response URL")
                if resp.is_redirect:
                    loc = resp.headers.get("location")
                    if not loc:
                        raise RuntimeError(f"Redirect response from {current_url} missing Location header")
                    next_url = urljoin(current_url, loc)
                    if allowed_hosts is not None:
                        validate_strict_https_url(next_url, allowed_hosts, "upstream redirect URL")
                    else:
                        parsed = urlparse(next_url)
                        if parsed.scheme != "https" or parsed.port not in (None, 443) or parsed.username or parsed.password:
                            raise ValueError(f"Disallowed redirect target: {next_url!r}")
                    current_url = next_url
                    continue
                break
            else:
                raise RuntimeError(f"Exceeded max safe redirects ({max_redirects}) for {url}")
            assert resp is not None
            if resp.status_code >= 500 and attempt < retries:
                time.sleep(2 * attempt)
                continue
            if not allow_404:
                resp.raise_for_status()
            return resp
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(2 * attempt)
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _parse_ubuntu_cve_release_status(
    cve_json: dict[str, object],
    source_name: str,
    release_codename: str,
) -> tuple[str, str]:
    """Return (release_status, fixed_version) for a specific Ubuntu source package & release."""
    packages = cve_json.get("packages")
    if not isinstance(packages, list):
        return ("unknown", "")
    for pkg in packages:
        if not isinstance(pkg, dict) or pkg.get("name") != source_name:
            continue
        statuses = pkg.get("statuses")
        if not isinstance(statuses, list):
            continue
        for st in statuses:
            if isinstance(st, dict) and st.get("release_codename") == release_codename:
                return (
                    str(st.get("status") or "unknown"),
                    str(st.get("description") or "").strip(),
                )
    return ("not-listed", "")


def watch_mysql_recipe(
    public_client: httpx.Client,
    recipe_rel_path: str,
    recipe: MysqlRecipe | NginxRecipe,
    cross_check_limit: int = 25,
    *,
    pinned_only: bool = False,
) -> MysqlWatchResult:
    """Query Launchpad / Ubuntu changelogs / Ubuntu CVE API using an UNAUTHENTICATED client.

    When pinned_only=True (used by release.yml for OpenVEX generation), evaluates changelog CVEs
    and Ubuntu CVE fixed-version predicates strictly against recipe.upstream.package_version rather
    than Launchpad's moving latest version, preventing false 'fixed' claims if upstream advances.
    """
    up = recipe.upstream
    if pinned_only:
        latest_version = up.package_version
        evaluated_version = up.package_version
        component = up.component
        date_published = up.date_published
        source_files = list(up.source_files)
        changelog_url = up.changelog_url
        update_available = False
    else:
        lp_params = {
            "ws.op": "getPublishedSources",
            "source_name": up.source_name,
            "distro_series": f"https://api.launchpad.net/1.0/ubuntu/{up.series}",
            "pocket": up.pocket,
            "ws.order_by": "-date_published",
            "ws.size": "5",
        }
        resp = _get_with_retry(
            public_client,
            "https://api.launchpad.net/1.0/ubuntu/+archive/primary",
            params=lp_params,
            allowed_hosts=ALLOWED_LAUNCHPAD_API_HOSTS,
        )
        entries = [
            e
            for e in resp.json().get("entries", [])
            if e.get("status") == "Published"
            and e.get("source_package_version")
            and extract_deb_upstream_version(str(e["source_package_version"])).startswith(
                f"{recipe.series}."
            )
        ]
        if not entries:
            raise RuntimeError(
                f"No published Ubuntu sources matching series {recipe.series} for "
                f"{up.source_name} in {up.series}/{up.pocket}"
            )

        # Sort deterministically by Debian version (highest first), then date_published (strict total order)
        def _cmp_entry(e1: dict[str, object], e2: dict[str, object]) -> int:
            v_cmp = compare_deb_versions(
                str(e1["source_package_version"]), str(e2["source_package_version"])
            )
            if v_cmp != 0:
                return v_cmp
            d1, d2 = str(e1.get("date_published", "")), str(e2.get("date_published", ""))
            if d1 != d2:
                return -1 if d1 < d2 else 1
            return 0

        entries.sort(key=cmp_to_key(_cmp_entry), reverse=True)
        entry = entries[0]

        latest_version = str(entry["source_package_version"])
        if not SAFE_PKG_VER_RE.match(latest_version):
            raise ValueError(f"Unexpected Ubuntu package version format: {latest_version!r}")
        evaluated_version = latest_version

        component = str(entry["component_name"])
        if component != "main":
            raise RuntimeError(
                f"Policy violation (G5): {up.source_name} moved to component {component!r}; only 'main' allowed"
            )

        self_link = str(entry.get("self_link", ""))
        try:
            validate_strict_https_url(self_link, ALLOWED_LAUNCHPAD_API_HOSTS, "Launchpad self_link")
        except ValueError as exc:
            raise ValueError(f"Untrusted Launchpad self_link host rejected: {self_link!r}") from exc

        src_files_resp = _get_with_retry(
            public_client,
            self_link,
            params={"ws.op": "sourceFileUrls"},
            allowed_hosts=ALLOWED_LAUNCHPAD_API_HOSTS,
        )
        source_files = [
            SourceFileRef(filename=u.rsplit("/", 1)[-1], url=u) for u in src_files_resp.json()
        ]
        date_published = str(entry["date_published"])
        prefix = up.source_name[:4] if up.source_name.startswith("lib") else up.source_name[:1]
        changelog_url = (
            f"https://changelogs.ubuntu.com/changelogs/pool/{component}/{prefix}/"
            f"{up.source_name}/{up.source_name}_{latest_version}/changelog"
        )
        # Strictly monotonic: never treat an older upstream version as an update (prevents downgrade)
        update_available = compare_deb_versions(latest_version, up.package_version) > 0

    cl_resp = _get_with_retry(
        public_client, changelog_url, allowed_hosts=ALLOWED_CHANGELOG_HOSTS
    )
    cl_text = cl_resp.text

    baseline = up.eol_baseline_version
    baseline_re = re.compile(
        rf"^{re.escape(up.source_name)}\s+\({re.escape(baseline)}\)\s+",
        re.MULTILINE,
    )
    baseline_matches = list(baseline_re.finditer(cl_text))
    if len(baseline_matches) != 1:
        raise RuntimeError(
            f"Expected exactly 1 EOL baseline header '{up.source_name} ({baseline})' in Ubuntu changelog "
            f"{changelog_url}, found {len(baseline_matches)}; refusing ambiguous changelog slice"
        )
    post_eol_section = cl_text[: baseline_matches[0].start()]
    cves = sorted(set(CVE_RE.findall(post_eol_section)))
    patches = sorted(set(PATCH_RE.findall(post_eol_section)))

    cross_check: dict[str, str] = {}
    verified_fixed: list[str] = []
    not_affected: list[str] = []
    check_slice = cves if cross_check_limit <= 0 else cves[:cross_check_limit]
    for cve in check_slice:
        r = _get_with_retry(
            public_client,
            f"https://ubuntu.com/security/cves/{cve}.json",
            allow_404=True,
            allowed_hosts=ALLOWED_UBUNTU_SECURITY_HOSTS,
        )
        if r.status_code == 200:
            cj = r.json()
            notices = [n.get("id") for n in cj.get("notices", []) if n.get("id")]
            rel_status, fixed_ver = _parse_ubuntu_cve_release_status(cj, up.source_name, up.series)
            is_fixed = (
                rel_status == "released"
                and bool(fixed_ver)
                and bool(SAFE_PKG_VER_RE.match(fixed_ver))
                and compare_deb_versions(evaluated_version, fixed_ver) >= 0
            )
            if is_fixed:
                verified_fixed.append(cve)
            elif rel_status == "not-affected":
                not_affected.append(cve)
            cross_check[cve] = (
                f"release={up.series} evaluated_version={evaluated_version} "
                f"release_status={rel_status} fixed_version={fixed_ver or 'none'} "
                f"verified_fixed={str(is_fixed).lower()} priority={cj.get('priority')} "
                f"notices={','.join(notices[:3])}"
            )
        else:
            cross_check[cve] = f"HTTP {r.status_code}"

    return MysqlWatchResult(
        recipe_path=recipe_rel_path,
        series=recipe.series,
        current_version=up.package_version,
        latest_version=latest_version,
        evaluated_version=evaluated_version,
        update_available=update_available,
        component=component,
        date_published=date_published,
        changelog_url=changelog_url,
        source_files=source_files,
        security_patches=patches,
        post_eol_cves=cves,
        verified_fixed_cves=sorted(set(verified_fixed)),
        not_affected_cves=sorted(set(not_affected)),
        canonical_cve_cross_check=cross_check,
    )


def watch_runtime_php_recipe(
    github_client: httpx.Client,
    public_client: httpx.Client,
    recipe_rel_path: str,
    recipe: RuntimePhpRecipe,
    cross_check_limit: int = 25,
    ghsa_cache: dict[str, tuple[int, dict[str, object] | None]] | None = None,
    *,
    pinned_only: bool = False,
) -> RuntimePhpWatchResult:
    """Query GitHub API (with github_client) and raw NEWS (with unauthenticated public_client).

    When pinned_only=True (used by release.yml for OpenVEX generation), fetches NEWS strictly at
    recipe.upstream.commit rather than the moving upstream branch HEAD.
    """
    up = recipe.upstream
    repo_slug = up.repository.removeprefix("https://github.com/").rstrip("/")

    if pinned_only:
        head_sha = up.commit
        evaluated_commit = up.commit
        commit_date = up.commit_date
        patch_level = up.patch_level
        cmp_status = "identical"
        history_rewritten = False
        update_available = False
    else:
        c_resp = _get_with_retry(
            github_client,
            f"https://api.github.com/repos/{repo_slug}/commits/{up.branch}",
            allowed_hosts=ALLOWED_GITHUB_API_HOSTS,
        )
        c_data = c_resp.json()
        head_sha = str(c_data["sha"])
        if not COMMIT_RE.match(head_sha):
            raise ValueError(f"Invalid GitHub commit SHA: {head_sha!r}")
        evaluated_commit = head_sha

        commit_date = str(c_data["commit"]["committer"]["date"])
        date_digits = re.sub(r"[^0-9]", "", commit_date[:10])
        if len(date_digits) != 8:
            raise ValueError(
                f"Unable to derive YYYYMMDD patch_level from upstream commit_date {commit_date!r}"
            )
        patch_level = f"sec{date_digits}"

        # Anti-force-push ancestry verification against current pinned commit
        cmp_resp = _get_with_retry(
            github_client,
            f"https://api.github.com/repos/{repo_slug}/compare/{up.commit}...{head_sha}",
            allowed_hosts=ALLOWED_GITHUB_API_HOSTS,
        )
        cmp_status = str(cmp_resp.json().get("status", "unknown"))
        history_rewritten = cmp_status not in ("identical", "ahead")
        update_available = head_sha != up.commit

    # Fetch NEWS at exact evaluated_commit SHA via unauthenticated public client (never leak GITHUB_TOKEN)
    news_resp = _get_with_retry(
        public_client,
        f"https://raw.githubusercontent.com/{repo_slug}/{evaluated_commit}/NEWS",
        allowed_hosts=ALLOWED_GITHUB_RAW_HOSTS,
    )
    news_head = news_resp.text[:25000]
    backports = BACKPORT_RE.findall(news_head)
    ghsas = sorted(set(GHSA_RE.findall(news_head)))
    cves = sorted(set(CVE_RE.findall(news_head)))
    cve_set = set(cves)

    ghsa_check: dict[str, str] = {}
    verified_ids: set[str] = set()
    cache = ghsa_cache if ghsa_cache is not None else {}
    check_slice = ghsas if cross_check_limit <= 0 else ghsas[:cross_check_limit]
    for ghsa in check_slice:
        if ghsa in cache:
            status_code, adv = cache[ghsa]
        else:
            adv_resp = _get_with_retry(
                github_client,
                f"https://api.github.com/repos/php/php-src/security-advisories/{ghsa}",
                allow_404=True,
                allowed_hosts=ALLOWED_GITHUB_API_HOSTS,
            )
            status_code = adv_resp.status_code
            adv = adv_resp.json() if status_code == 200 else None
            cache[ghsa] = (status_code, adv)
        if status_code == 200 and isinstance(adv, dict):
            state = str(adv.get("state") or "")
            adv_cve = str(adv.get("cve_id") or "")
            ghsa_check[ghsa] = (
                f"commit={evaluated_commit[:12]} | news_backport_listed=true | "
                f"advisory_state={state} | {adv.get('severity')} | {adv_cve or 'no-cve'} | "
                f"{str(adv.get('summary') or '')[:60]}"
            )
            if state == "published":
                verified_ids.add(ghsa)
                if adv_cve and adv_cve in cve_set:
                    verified_ids.add(adv_cve)
        else:
            ghsa_check[ghsa] = f"HTTP {status_code}"

    return RuntimePhpWatchResult(
        recipe_path=recipe_rel_path,
        series=recipe.series,
        branch=up.branch,
        current_commit=up.commit,
        latest_commit=head_sha,
        evaluated_commit=evaluated_commit,
        commit_date=commit_date,
        patch_level=patch_level,
        update_available=update_available,
        ancestor_status=cmp_status,
        history_rewritten=history_rewritten,
        backported_from=backports[:10],
        ghsa_ids=ghsas,
        cve_ids=cves,
        verified_advisory_ids=sorted(verified_ids),
        ghsa_cross_check=ghsa_check,
    )


def _dla_sort_key(dla: str) -> tuple[int, int]:
    parts = dla.split("-")
    return (int(parts[1]), int(parts[2]))


def parse_debian_sources_stanza(
    sources_text: str,
    source_name: str,
    snapshot_ts: str | None = None,
    series_prefix: str | None = None,
) -> tuple[str, list[DebianSourceFileRef]] | None:
    """Parse Debian Sources index and return highest (version, source_files) matching source_name."""
    candidates: list[tuple[str, list[DebianSourceFileRef]]] = []
    for stanza in sources_text.split("\n\n"):
        pkg = ""
        ver = ""
        directory = ""
        in_sha256 = False
        files: list[tuple[str, str]] = []
        for line in stanza.splitlines():
            if line.startswith("Package: "):
                pkg = line.split(":", 1)[1].strip()
                in_sha256 = False
            elif line.startswith("Version: "):
                ver = line.split(":", 1)[1].strip()
                in_sha256 = False
            elif line.startswith("Directory: "):
                directory = line.split(":", 1)[1].strip().strip("/")
                in_sha256 = False
            elif line.startswith("Checksums-Sha256:"):
                in_sha256 = True
            elif in_sha256:
                if not line.startswith(" "):
                    in_sha256 = False
                    continue
                parts = line.strip().split()
                if len(parts) == 3:
                    files.append((parts[2], parts[0]))
        if pkg != source_name or not ver or not directory or not files:
            continue
        if series_prefix and not extract_deb_upstream_version(ver).startswith(f"{series_prefix}."):
            continue
        base = (
            f"https://snapshot.debian.org/archive/debian-security/{snapshot_ts}"
            if snapshot_ts
            else "https://deb.debian.org/debian-security"
        )
        refs = [
            DebianSourceFileRef(filename=fname, url=f"{base}/{directory}/{fname}", sha256=sha)
            for fname, sha in files
        ]
        candidates.append((ver, refs))
    if not candidates:
        return None
    candidates.sort(key=cmp_to_key(lambda a, b: compare_deb_versions(a[0], b[0])), reverse=True)
    return candidates[0]


def watch_debian_recipe(
    public_client: httpx.Client,
    recipe_rel_path: str,
    recipe: RedisRecipe,
    *,
    pinned_only: bool = False,
) -> DebianWatchResult:
    """Query Debian security Sources.xz and Debian Security Tracker for a Debian LTS package."""
    up = recipe.upstream
    if pinned_only:
        return DebianWatchResult(
            recipe_path=recipe_rel_path,
            series=recipe.series,
            suite=up.suite,
            component=up.component,
            current_version=up.package_version,
            latest_version=up.package_version,
            evaluated_version=up.package_version,
            update_available=False,
            source_files=list(up.source_files),
            recent_dlas=list(up.recent_dlas),
            lts_unsupported_warning=False,
        )

    sources_url = f"https://deb.debian.org/debian-security/dists/{up.suite}/{up.component}/source/Sources.xz"
    resp = _get_with_retry(public_client, sources_url, allowed_hosts=ALLOWED_DEBIAN_SOURCE_HOSTS)
    sources_text = decompress_bounded(resp.content, "Sources.xz").decode("utf-8", errors="replace")
    parsed = parse_debian_sources_stanza(sources_text, up.source_name, series_prefix=recipe.series)
    if parsed is None:
        raise RuntimeError(
            f"Package {up.source_name!r} matching series {recipe.series} not found in {sources_url}"
        )
    latest_version, source_files = parsed

    recent_dlas = list(up.recent_dlas)
    lts_unsupported_warning = False
    codename = up.suite.split("-", 1)[0]
    try:
        tracker_resp = _get_with_retry(
            public_client, up.security_tracker_url, allowed_hosts=ALLOWED_DEBIAN_TRACKER_HOSTS
        )
        html = tracker_resp.text
        found_dlas = sorted(set(DLA_RE.findall(html)), key=_dla_sort_key)
        if found_dlas:
            recent_dlas = found_dlas[-10:]
        if re.search(
            rf"\b{re.escape(codename)}\b[^<\n]{{0,120}}\b(?:end-of-life|unsupported)\b",
            html,
            re.IGNORECASE,
        ):
            lts_unsupported_warning = True
    except httpx.HTTPError:
        pass

    return DebianWatchResult(
        recipe_path=recipe_rel_path,
        series=recipe.series,
        suite=up.suite,
        component=up.component,
        current_version=up.package_version,
        latest_version=latest_version,
        evaluated_version=latest_version,
        update_available=compare_deb_versions(latest_version, up.package_version) > 0,
        source_files=source_files,
        recent_dlas=recent_dlas,
        lts_unsupported_warning=lts_unsupported_warning,
    )


def _alsa_sort_key(alsa_id: str) -> tuple[int, int]:
    parts = alsa_id.removeprefix("ALSA-").split(":")
    return (int(parts[0]), int(parts[1])) if len(parts) == 2 else (0, 0)


_ALMALINUX_WATCH_REPO_DIRS: dict[str, str] = {
    "baseos": "BaseOS",
    "appstream": "AppStream",
}


def _fetch_rpm_primary_for_watch(
    client: httpx.Client,
    repo_base_url: str,
) -> list:
    base = repo_base_url.rstrip("/")
    r_md = _get_with_retry(
        client, f"{base}/repodata/repomd.xml", allowed_hosts=ALLOWED_ALMALINUX_REPO_HOSTS
    )
    entries = parse_repomd_xml(r_md.content)
    pri = entries.get("primary")
    if pri is None:
        raise RuntimeError(f"repomd.xml at {base} missing primary metadata")
    if pri.checksum_type != "sha256":
        raise RuntimeError(f"Unsupported primary checksum_type {pri.checksum_type!r} at {base}")
    r_pri = _get_with_retry(
        client, f"{base}/{pri.href.lstrip('/')}", allowed_hosts=ALLOWED_ALMALINUX_REPO_HOSTS
    )
    actual_sha = hashlib.sha256(r_pri.content).hexdigest()
    if actual_sha != pri.checksum:
        raise RuntimeError(
            f"repomd primary SHA-256 mismatch at {base}: expected {pri.checksum}, got {actual_sha}"
        )
    xml_bytes = decompress_bounded(r_pri.content, pri.href)
    if pri.open_checksum:
        actual_open = hashlib.sha256(xml_bytes).hexdigest()
        if actual_open != pri.open_checksum:
            raise RuntimeError(
                f"repomd primary open-checksum SHA-256 mismatch at {base}: "
                f"expected {pri.open_checksum}, got {actual_open}"
            )
    return parse_primary_xml(xml_bytes)


def watch_almalinux_recipe(
    client: httpx.Client,
    recipe_rel_path: str,
    recipe: PostgresRecipe,
    *,
    pinned_only: bool = False,
) -> AlmalinuxWatchResult:
    """Watch AlmaLinux Errata JSON + OVAL XML + repodata using rpmvercmp and (name, arch, module_stream)."""
    up = recipe.upstream
    required_arches = [OCI_PLATFORM_TO_RPM_ARCH[a] for a in recipe.architectures]
    target_names = sorted({r.name for r in up.locked_rpms})
    target_name_set = set(target_names)

    # 1. Fetch AlmaLinux Errata JSON and OVAL XML for two-source CVE cross-check
    r_errata = _get_with_retry(client, up.errata_feed_url, allowed_hosts=ALLOWED_ALMALINUX_ERRATA_HOSTS)
    errata_raw = r_errata.json()
    errata_items = errata_raw.get("data") if isinstance(errata_raw, dict) else errata_raw
    if not isinstance(errata_items, list) or not errata_items:
        raise RuntimeError(
            f"AlmaLinux errata feed {up.errata_feed_url!r} returned empty or malformed data payload"
        )

    r_oval = _get_with_retry(client, up.oval_url, allowed_hosts=ALLOWED_ALMALINUX_OVAL_HOSTS)
    oval_by_alsa = parse_almalinux_oval_xml(
        r_oval.content, target_packages=target_name_set, module_stream=up.module_stream
    )

    # 2. Discover latest matching EVR across configured repo_ids (unless pinned_only=True)
    latest_evr = up.package_evr
    latest_locked_rpms: list[AlmalinuxLockedRpmRef] = list(up.locked_rpms)
    latest_primary_srpm: AlmalinuxSrpmRef = up.primary_srpm

    if not pinned_only:
        per_arch_candidates: dict[str, dict[str, list[tuple[str, object]]]] = {}
        for arch in required_arches:
            by_evr: dict[str, list[tuple[str, object]]] = {}
            for repo_id in up.repo_ids:
                rdir = _ALMALINUX_WATCH_REPO_DIRS[repo_id]
                repo_base = (
                    f"https://repo.almalinux.org/almalinux/{recipe.base_image.el_major}/{rdir}/{arch}/os"
                )
                pkgs = _fetch_rpm_primary_for_watch(client, repo_base)
                for p in pkgs:
                    if p.name not in target_name_set or p.arch != arch:
                        continue
                    if up.module_stream is None and p.is_modular:
                        continue
                    if up.module_stream is not None and not p.is_modular:
                        continue
                    if not p.version.startswith(f"{recipe.series}."):
                        continue
                    by_evr.setdefault(p.evr, []).append((repo_id, p))
            per_arch_candidates[arch] = by_evr

        # Intersect EVRs that have all required packages across ALL target architectures
        complete_evrs: set[str] | None = None
        for arch in required_arches:
            arch_complete = {
                evr
                for evr, plist in per_arch_candidates[arch].items()
                if {p.name for _, p in plist} >= target_name_set
            }
            complete_evrs = arch_complete if complete_evrs is None else (complete_evrs & arch_complete)

        if complete_evrs:
            sorted_evrs = sorted(complete_evrs, key=cmp_to_key(compare_rpm_evr))
            newest_evr = sorted_evrs[-1]
            if compare_rpm_evr(newest_evr, up.package_evr) > 0:
                latest_evr = newest_evr
                new_locked: list[AlmalinuxLockedRpmRef] = []
                srpm_names: set[str] = set()
                for arch in required_arches:
                    by_name = {p.name: (rid, p) for rid, p in per_arch_candidates[arch][latest_evr]}
                    for name in target_names:
                        rid, p = by_name[name]
                        srpm_names.add(p.sourcerpm)
                        new_locked.append(
                            AlmalinuxLockedRpmRef(
                                name=p.name,
                                evr=p.evr,
                                arch=arch,
                                repo_id=rid,
                                filename=PurePosixPath(p.location_href).name,
                                sha256=p.checksum,
                                srpm=p.sourcerpm,
                            )
                        )
                if len(srpm_names) != 1:
                    raise RuntimeError(
                        f"Expected single SRPM for {recipe_rel_path} @ {latest_evr}, got {srpm_names!r}"
                    )
                srpm_fname = next(iter(srpm_names))
                src_repo_id = up.primary_srpm.repo_id
                src_rdir = _ALMALINUX_WATCH_REPO_DIRS[src_repo_id]
                src_base = f"https://vault.almalinux.org/{recipe.base_image.el_minor}/{src_rdir}/Source"
                src_pkgs = _fetch_rpm_primary_for_watch(client, src_base)
                srpm_match = next(
                    (p for p in src_pkgs if PurePosixPath(p.location_href).name == srpm_fname),
                    None,
                )
                if srpm_match is None:
                    raise RuntimeError(
                        f"SRPM {srpm_fname!r} not found in {src_base} for {recipe_rel_path}"
                    )
                latest_locked_rpms = new_locked
                latest_primary_srpm = AlmalinuxSrpmRef(
                    filename=srpm_fname,
                    repo_id=src_repo_id,
                    url=f"{src_base}/{srpm_match.location_href.lstrip('/')}",
                    sha256=srpm_match.checksum,
                )

    evaluated_evr = up.package_evr if pinned_only else latest_evr

    # 3. Evaluate all post-EOL ALSA advisories strictly via (name, arch, module_stream) + rpmvercmp
    matched_alsas: set[str] = set()
    post_eol_cves: set[str] = set()
    verified_fixed_cves: set[str] = set()
    oval_cross_check: dict[str, str] = {}

    for err in errata_items:
        alsa_id = str(err.get("id", "")).strip()
        if not ALSA_ID_STRICT_RE.match(alsa_id):
            continue
        if err.get("type") != "security":
            continue

        arch_evrs: dict[str, str] = {}
        for pkg in err.get("packages", []):
            pname = str(pkg.get("name", ""))
            parch = str(pkg.get("arch", ""))
            pmod = pkg.get("module")
            if pname not in target_name_set or parch not in required_arches:
                continue
            p_epoch = str(pkg.get("epoch") or "0")
            p_ver = str(pkg.get("version", ""))
            p_rel = str(pkg.get("release", ""))
            if not p_ver or not p_rel:
                continue
            is_mod = bool(pmod) or bool(RPM_MODULE_REL_RE.search(p_rel))
            if up.module_stream is None and is_mod:
                continue
            if up.module_stream is not None:
                if not is_mod:
                    continue
                if pmod and not str(pmod).startswith(f"{up.module_stream}:"):
                    continue
            if not p_ver.startswith(f"{recipe.series}."):
                continue
            evr_str = f"{p_epoch}:{p_ver}-{p_rel}"
            prev = arch_evrs.get(parch)
            if prev is None or compare_rpm_evr(evr_str, prev) > 0:
                arch_evrs[parch] = evr_str

        if not arch_evrs:
            continue

        max_adv_evr = max(arch_evrs.values(), key=cmp_to_key(compare_rpm_evr))
        if compare_rpm_evr(max_adv_evr, up.eol_baseline_evr) <= 0:
            continue
        if compare_rpm_evr(evaluated_evr, max_adv_evr) < 0:
            continue

        matched_alsas.add(alsa_id)
        err_cves = sorted(
            {
                str(ref.get("id", "")).strip()
                for ref in err.get("references", [])
                if ref.get("type") == "cve" and CVE_ID_RE.match(str(ref.get("id", "")).strip())
            }
        )
        post_eol_cves.update(err_cves)

        oval_def = oval_by_alsa.get(alsa_id)
        all_arches_covered = all(a in arch_evrs for a in required_arches)
        oval_confirmed = False
        if oval_def is not None and all_arches_covered:
            for pname, oval_evr, oval_arches in oval_def.package_fixes:
                if pname in target_name_set and compare_rpm_evr(evaluated_evr, oval_evr) >= 0:
                    if not oval_arches or all(a in oval_arches for a in required_arches):
                        oval_confirmed = True
                        break

        for cid in err_cves:
            if oval_confirmed and oval_def is not None and cid in oval_def.cves:
                verified_fixed_cves.add(cid)
                oval_cross_check[cid] = (
                    f"{alsa_id} (Errata + AlmaLinux OVAL verified: {evaluated_evr} >= {max_adv_evr})"
                )
            elif cid not in verified_fixed_cves:
                oval_cross_check.setdefault(
                    cid,
                    f"{alsa_id} (Errata lists fix in {max_adv_evr}, pending OVAL cross-check)",
                )

    # 4. Also discover historical post-EOL ALSA definitions present only in OVAL (conservative under_investigation)
    for alsa_id, oval_def in oval_by_alsa.items():
        if alsa_id in matched_alsas:
            continue
        qualifying_evrs = [
            oval_evr
            for pname, oval_evr, oval_arches in oval_def.package_fixes
            if pname in target_name_set
            and extract_rpm_upstream_version(oval_evr).startswith(f"{recipe.series}.")
            and compare_rpm_evr(oval_evr, up.eol_baseline_evr) > 0
            and compare_rpm_evr(evaluated_evr, oval_evr) >= 0
            and (not oval_arches or all(a in oval_arches for a in required_arches))
        ]
        if not qualifying_evrs:
            continue
        max_oval_evr = max(qualifying_evrs, key=cmp_to_key(compare_rpm_evr))
        matched_alsas.add(alsa_id)
        for cid in oval_def.cves:
            post_eol_cves.add(cid)
            if cid not in verified_fixed_cves:
                oval_cross_check.setdefault(
                    cid,
                    f"{alsa_id} (AlmaLinux OVAL historical record {max_oval_evr}; not in active errata.full.json, kept under_investigation)",
                )

    recent_alsas = sorted(matched_alsas, key=_alsa_sort_key, reverse=True)
    return AlmalinuxWatchResult(
        recipe_path=recipe_rel_path,
        series=recipe.series,
        el_major=recipe.base_image.el_major,
        el_minor=recipe.base_image.el_minor,
        module_stream=up.module_stream,
        current_evr=up.package_evr,
        latest_evr=latest_evr,
        evaluated_evr=evaluated_evr,
        update_available=compare_rpm_evr(latest_evr, up.package_evr) > 0,
        locked_rpms=latest_locked_rpms,
        primary_srpm=latest_primary_srpm,
        recent_alsas=recent_alsas,
        post_eol_cves=sorted(post_eol_cves),
        verified_fixed_cves=sorted(verified_fixed_cves),
        oval_cross_check=oval_cross_check,
    )


def run_watch(
    repo_root: Path,
    target: Literal["all", "mysql", "runtime-php", "nginx", "redis", "postgres"] = "all",
    cross_check_limit: int = 25,
    *,
    pinned_only: bool = False,
) -> WatchReport:
    repo_root = repo_root.resolve()
    mysql_results: list[MysqlWatchResult] = []
    php_results: list[RuntimePhpWatchResult] = []
    nginx_results: list[MysqlWatchResult] = []
    redis_results: list[DebianWatchResult] = []
    postgres_results: list[AlmalinuxWatchResult] = []
    ghsa_cache: dict[str, tuple[int, dict[str, object] | None]] = {}

    # Strictly separate authenticated GitHub API client from unauthenticated public HTTP client
    with (
        httpx.Client(timeout=45.0, follow_redirects=False, headers=_github_headers()) as github_client,
        httpx.Client(timeout=45.0, follow_redirects=False, headers=_public_headers()) as public_client,
    ):
        for recipe_path, recipe in load_all_recipes(repo_root):
            rel = recipe_path.relative_to(repo_root).as_posix()
            if isinstance(recipe, MysqlRecipe) and target in ("all", "mysql"):
                mysql_results.append(
                    watch_mysql_recipe(
                        public_client,
                        rel,
                        recipe,
                        cross_check_limit=cross_check_limit,
                        pinned_only=pinned_only,
                    )
                )
            elif isinstance(recipe, NginxRecipe) and target in ("all", "nginx"):
                nginx_results.append(
                    watch_mysql_recipe(
                        public_client,
                        rel,
                        recipe,
                        cross_check_limit=cross_check_limit,
                        pinned_only=pinned_only,
                    )
                )
            elif isinstance(recipe, RedisRecipe) and target in ("all", "redis"):
                redis_results.append(
                    watch_debian_recipe(
                        public_client,
                        rel,
                        recipe,
                        pinned_only=pinned_only,
                    )
                )
            elif isinstance(recipe, PostgresRecipe) and target in ("all", "postgres"):
                postgres_results.append(
                    watch_almalinux_recipe(
                        public_client,
                        rel,
                        recipe,
                        pinned_only=pinned_only,
                    )
                )
            elif isinstance(recipe, RuntimePhpRecipe) and target in ("all", "runtime-php"):
                php_results.append(
                    watch_runtime_php_recipe(
                        github_client,
                        public_client,
                        rel,
                        recipe,
                        cross_check_limit=cross_check_limit,
                        ghsa_cache=ghsa_cache,
                        pinned_only=pinned_only,
                    )
                )

    return WatchReport(
        checked_at=datetime.now(timezone.utc).isoformat(),
        mysql=mysql_results,
        runtime_php=php_results,
        nginx=nginx_results,
        redis=redis_results,
        postgres=postgres_results,
    )


def _resolve_recipe_path(repo_root: Path, rel_path: str) -> Path:
    _validate_recipe_rel_path(rel_path)
    recipes_dir = (repo_root / "recipes").resolve()
    candidate = repo_root / rel_path
    if candidate.is_symlink():
        raise ValueError(f"Refusing symlink recipe path: {rel_path!r}")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(recipes_dir) or resolved.suffix != ".yaml":
        raise ValueError(f"Recipe path escapes recipes/ directory: {rel_path!r}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Target recipe file does not exist: {rel_path!r}")
    return resolved


_atomic_write_text = atomic_write_text


def apply_watch_report(
    repo_root: Path,
    report: WatchReport,
    apt_snapshot: str | None = None,
) -> list[Path]:
    """Atomically apply validated WatchReport updates to recipe YAML files.

    Enforces:
      - Zero history rewrites across the entire batch before any file write.
      - Strict identity/staleness verification (series, branch, current_version/commit).
      - Monotonic version progression for MySQL (no accidental downgrades).
      - Collision-free immutable tags (increments revision on same-day second upstream PHP commit
        instead of resetting revision to 1).
    """
    if apt_snapshot is not None and apt_snapshot != "auto" and not SNAPSHOT_RE.match(apt_snapshot):
        raise ValueError(f"Invalid --apt-snapshot value: {apt_snapshot!r}")

    # Phase 0: Reject duplicate recipe_path entries across the entire report
    seen_paths: set[str] = set()
    for item in (*report.mysql, *report.runtime_php, *report.nginx, *report.redis, *report.postgres):
        if item.recipe_path in seen_paths:
            raise ValueError(f"Duplicate recipe_path in WatchReport: {item.recipe_path!r}")
        seen_paths.add(item.recipe_path)

    # Phase 1: Refuse entire batch if ANY upstream branch shows rewritten git history
    for p in report.runtime_php:
        if p.history_rewritten:
            raise RuntimeError(
                f"REFUSING update for {p.recipe_path}: upstream history rewritten "
                f"(status={p.ancestor_status}, current={p.current_commit}, head={p.latest_commit})"
            )

    def _resolve_target_snapshot(recipe_obj: Recipe) -> str | None:
        if apt_snapshot is None:
            return None
        if apt_snapshot != "auto":
            return apt_snapshot
        with httpx.Client(timeout=25.0, follow_redirects=False, headers=_public_headers()) as c:
            return _resolve_verified_snapshot(c, recipe_obj)

    # Phase 2: Prepare & validate all target YAML payloads strictly in memory
    staged: list[tuple[Path, str]] = []

    for m in report.mysql:
        if not m.update_available:
            continue
        path = _resolve_recipe_path(repo_root, m.recipe_path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("product_type") != "mysql":
            raise ValueError(f"Expected mysql recipe at {m.recipe_path}")
        current_recipe = RECIPE_ADAPTER.validate_python(raw)
        if not isinstance(current_recipe, MysqlRecipe):
            raise ValueError(f"Expected MysqlRecipe at {m.recipe_path}")
        if current_recipe.series != m.series:
            raise ValueError(
                f"Watch report series mismatch for {m.recipe_path}: "
                f"report={m.series!r} != recipe={current_recipe.series!r}"
            )
        if current_recipe.upstream.package_version != m.current_version:
            raise ValueError(
                f"Stale watch report for {m.recipe_path}: "
                f"report current_version={m.current_version!r} != recipe={current_recipe.upstream.package_version!r}"
            )
        if compare_deb_versions(m.latest_version, current_recipe.upstream.package_version) <= 0:
            raise ValueError(
                f"Refusing non-forward MySQL update for {m.recipe_path}: "
                f"{current_recipe.upstream.package_version!r} -> {m.latest_version!r}"
            )
        new_base_ver = extract_deb_upstream_version(m.latest_version)
        if not new_base_ver.startswith(f"{current_recipe.series}."):
            raise ValueError(
                f"Refusing cross-series MySQL update for {m.recipe_path}: "
                f"{m.latest_version!r} does not match series {current_recipe.series!r}"
            )

        new_rev = 1
        new_imm = format_mysql_immutable_tag(m.latest_version, new_rev)
        if new_imm == current_recipe.tags.immutable:
            new_rev = current_recipe.revision + 1
            new_imm = format_mysql_immutable_tag(m.latest_version, new_rev)
        if new_imm == current_recipe.tags.immutable:
            raise RuntimeError(f"Immutable tag collision for {m.recipe_path}: {new_imm!r}")

        raw["revision"] = new_rev
        resolved_snap = _resolve_target_snapshot(current_recipe)
        if resolved_snap:
            raw["base_image"]["apt_snapshot"] = resolved_snap
        raw["upstream"]["package_version"] = m.latest_version
        raw["upstream"]["upstream_base_version"] = new_base_ver
        raw["upstream"]["date_published"] = m.date_published
        raw["upstream"]["changelog_url"] = m.changelog_url
        raw["upstream"]["source_files"] = [sf.model_dump() for sf in m.source_files]
        raw["upstream"]["security_patches"] = m.security_patches
        raw["upstream"]["post_eol_cve_count"] = len(m.post_eol_cves)
        raw["tags"]["immutable"] = new_imm

        validated = RECIPE_ADAPTER.validate_python(raw)
        if validated.series != path.stem:
            raise ValueError(f"Series mismatch for {m.recipe_path}: {validated.series} != {path.stem}")
        staged.append((path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)))

    for p in report.runtime_php:
        if not p.update_available:
            continue
        path = _resolve_recipe_path(repo_root, p.recipe_path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("product_type") != "runtime-php":
            raise ValueError(f"Expected runtime-php recipe at {p.recipe_path}")
        current_recipe = RECIPE_ADAPTER.validate_python(raw)
        if not isinstance(current_recipe, RuntimePhpRecipe):
            raise ValueError(f"Expected RuntimePhpRecipe at {p.recipe_path}")
        if current_recipe.series != p.series or current_recipe.upstream.branch != p.branch:
            raise ValueError(
                f"Watch report identity mismatch for {p.recipe_path}: "
                f"report=({p.series!r}, {p.branch!r}) != recipe=({current_recipe.series!r}, {current_recipe.upstream.branch!r})"
            )
        if current_recipe.upstream.commit != p.current_commit:
            raise ValueError(
                f"Stale watch report for {p.recipe_path}: "
                f"report current_commit={p.current_commit!r} != recipe={current_recipe.upstream.commit!r}"
            )
        if p.latest_commit == current_recipe.upstream.commit:
            raise ValueError(f"Refusing no-op commit update for {p.recipe_path}: {p.latest_commit!r}")

        # Avoid immutable tag collision when a second upstream commit lands on the same UTC date
        if p.patch_level == current_recipe.upstream.patch_level:
            new_rev = current_recipe.revision + 1
        else:
            new_rev = 1
        base_ver = current_recipe.upstream.upstream_base_version
        new_imm_template = format_runtime_immutable_template(base_ver, p.patch_level, new_rev)
        if new_imm_template == current_recipe.tags.immutable_template:
            raise RuntimeError(
                f"Immutable tag template collision for {p.recipe_path}: {new_imm_template!r}"
            )

        raw["revision"] = new_rev
        resolved_snap = _resolve_target_snapshot(current_recipe)
        if resolved_snap:
            raw["base_image"]["apt_snapshot"] = resolved_snap
        raw["upstream"]["commit"] = p.latest_commit
        raw["upstream"]["commit_date"] = p.commit_date
        raw["upstream"]["patch_level"] = p.patch_level
        raw["upstream"]["backported_ghsa_count"] = len(p.ghsa_ids)
        raw["upstream"]["backported_cve_count"] = len(p.cve_ids)
        raw["tags"]["immutable_template"] = new_imm_template

        validated = RECIPE_ADAPTER.validate_python(raw)
        if validated.series != path.stem:
            raise ValueError(f"Series mismatch for {p.recipe_path}: {validated.series} != {path.stem}")
        staged.append((path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)))

    for n in report.nginx:
        if not n.update_available:
            continue
        path = _resolve_recipe_path(repo_root, n.recipe_path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("product_type") != "nginx":
            raise ValueError(f"Expected nginx recipe at {n.recipe_path}")
        current_recipe = RECIPE_ADAPTER.validate_python(raw)
        if not isinstance(current_recipe, NginxRecipe):
            raise ValueError(f"Expected NginxRecipe at {n.recipe_path}")
        if current_recipe.series != n.series or current_recipe.upstream.package_version != n.current_version:
            raise ValueError(f"Stale or mismatched nginx watch report for {n.recipe_path}")
        if compare_deb_versions(n.latest_version, current_recipe.upstream.package_version) <= 0:
            raise ValueError(f"Refusing non-forward Nginx update for {n.recipe_path}")
        new_base_ver = extract_deb_upstream_version(n.latest_version)
        if not new_base_ver.startswith(f"{current_recipe.series}."):
            raise ValueError(
                f"Refusing cross-series Nginx update for {n.recipe_path}: "
                f"{n.latest_version!r} does not match series {current_recipe.series!r}"
            )
        new_rev = 1
        new_imm = format_mysql_immutable_tag(n.latest_version, new_rev)
        if new_imm == current_recipe.tags.immutable:
            new_rev = current_recipe.revision + 1
            new_imm = format_mysql_immutable_tag(n.latest_version, new_rev)
        raw["revision"] = new_rev
        resolved_snap = _resolve_target_snapshot(current_recipe)
        if resolved_snap:
            raw["base_image"]["apt_snapshot"] = resolved_snap
        raw["upstream"]["package_version"] = n.latest_version
        raw["upstream"]["upstream_base_version"] = new_base_ver
        raw["upstream"]["date_published"] = n.date_published
        raw["upstream"]["changelog_url"] = n.changelog_url
        raw["upstream"]["source_files"] = [sf.model_dump() for sf in n.source_files]
        raw["upstream"]["security_patches"] = n.security_patches
        raw["upstream"]["post_eol_cve_count"] = len(n.post_eol_cves)
        raw["tags"]["immutable"] = new_imm
        validated = RECIPE_ADAPTER.validate_python(raw)
        if validated.series != path.stem:
            raise ValueError(f"Series mismatch for {n.recipe_path}: {validated.series} != {path.stem}")
        staged.append((path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)))

    for r in report.redis:
        if not r.update_available:
            continue
        path = _resolve_recipe_path(repo_root, r.recipe_path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("product_type") != "redis":
            raise ValueError(f"Expected redis recipe at {r.recipe_path}")
        current_recipe = RECIPE_ADAPTER.validate_python(raw)
        if not isinstance(current_recipe, RedisRecipe):
            raise ValueError(f"Expected RedisRecipe at {r.recipe_path}")
        if current_recipe.series != r.series or current_recipe.upstream.package_version != r.current_version:
            raise ValueError(f"Stale or mismatched redis watch report for {r.recipe_path}")
        if compare_deb_versions(r.latest_version, current_recipe.upstream.package_version) <= 0:
            raise ValueError(f"Refusing non-forward Redis update for {r.recipe_path}")
        new_base_ver = extract_deb_upstream_version(r.latest_version)
        if not new_base_ver.startswith(f"{current_recipe.series}."):
            raise ValueError(
                f"Refusing cross-series Redis update for {r.recipe_path}: "
                f"{r.latest_version!r} does not match series {current_recipe.series!r}"
            )
        new_rev = 1
        new_imm = format_debian_immutable_tag(r.latest_version, new_rev)
        if new_imm == current_recipe.tags.immutable:
            new_rev = current_recipe.revision + 1
            new_imm = format_debian_immutable_tag(r.latest_version, new_rev)
        raw["revision"] = new_rev
        resolved_snap = _resolve_target_snapshot(current_recipe)
        if resolved_snap:
            raw["base_image"]["apt_snapshot"] = resolved_snap
        raw["upstream"]["package_version"] = r.latest_version
        raw["upstream"]["upstream_base_version"] = new_base_ver
        raw["upstream"]["source_files"] = [sf.model_dump() for sf in r.source_files]
        raw["upstream"]["recent_dlas"] = r.recent_dlas
        raw["tags"]["immutable"] = new_imm
        validated = RECIPE_ADAPTER.validate_python(raw)
        if validated.series != path.stem:
            raise ValueError(f"Series mismatch for {r.recipe_path}: {validated.series} != {path.stem}")
        staged.append((path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)))

    for pg in report.postgres:
        if not pg.update_available:
            continue
        path = _resolve_recipe_path(repo_root, pg.recipe_path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("product_type") != "postgres":
            raise ValueError(f"Expected postgres recipe at {pg.recipe_path}")
        current_recipe = RECIPE_ADAPTER.validate_python(raw)
        if not isinstance(current_recipe, PostgresRecipe):
            raise ValueError(f"Expected PostgresRecipe at {pg.recipe_path}")
        if (
            current_recipe.series != pg.series
            or current_recipe.upstream.package_evr != pg.current_evr
            or current_recipe.upstream.module_stream != pg.module_stream
        ):
            raise ValueError(f"Stale or mismatched postgres watch report for {pg.recipe_path}")
        if compare_rpm_evr(pg.latest_evr, current_recipe.upstream.package_evr) <= 0:
            raise ValueError(
                f"Refusing non-forward PostgreSQL update for {pg.recipe_path}: "
                f"{current_recipe.upstream.package_evr!r} -> {pg.latest_evr!r}"
            )
        new_base_ver = extract_rpm_upstream_version(pg.latest_evr)
        if not new_base_ver.startswith(f"{current_recipe.series}."):
            raise ValueError(
                f"Refusing cross-series PostgreSQL update for {pg.recipe_path}: "
                f"{pg.latest_evr!r} does not match series {current_recipe.series!r}"
            )
        if not pg.locked_rpms or pg.primary_srpm is None:
            raise ValueError(
                f"Refusing incomplete PostgreSQL watch report for {pg.recipe_path}: "
                "missing locked_rpms or primary_srpm"
            )
        new_rev = 1
        new_imm = format_el_immutable_tag(pg.latest_evr, new_rev)
        if new_imm == current_recipe.tags.immutable:
            new_rev = current_recipe.revision + 1
            new_imm = format_el_immutable_tag(pg.latest_evr, new_rev)
        raw["revision"] = new_rev
        raw["upstream"]["package_evr"] = pg.latest_evr
        raw["upstream"]["upstream_base_version"] = new_base_ver
        raw["upstream"]["locked_rpms"] = [rpm.model_dump() for rpm in pg.locked_rpms]
        raw["upstream"]["primary_srpm"] = pg.primary_srpm.model_dump()
        raw["upstream"]["recent_alsas"] = pg.recent_alsas
        raw["upstream"]["post_eol_cve_count"] = len(pg.post_eol_cves)
        raw["tags"]["immutable"] = new_imm
        validated = RECIPE_ADAPTER.validate_python(raw)
        if validated.series != path.stem:
            raise ValueError(f"Series mismatch for {pg.recipe_path}: {validated.series} != {path.stem}")
        staged.append((path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)))

    # Phase 3: Commit all validated changes atomically
    updated: list[Path] = []
    for path, content in staged:
        _atomic_write_text(path, content)
        updated.append(path)
    return updated


def _fetch_dockerhub_digest(client: httpx.Client, repository: str, tag: str) -> str:
    if not BASE_IMAGE_REPO_RE.match(repository) or ".." in repository:
        raise ValueError(f"Invalid repository: {repository!r}")
    if not SAFE_TAG_RE.match(tag):
        raise ValueError(f"Invalid tag: {tag!r}")
    repo = repository.removeprefix("docker.io/")
    tok_resp = _get_with_retry(
        client,
        "https://auth.docker.io/token",
        params={"service": "registry.docker.io", "scope": f"repository:{repo}:pull"},
        allowed_hosts=ALLOWED_DOCKERHUB_HOSTS,
    )
    token = tok_resp.json()["token"]
    manifest_url = f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}"
    validate_strict_https_url(manifest_url, ALLOWED_DOCKERHUB_HOSTS, "Docker Hub manifest URL")
    head_resp = client.head(
        manifest_url,
        follow_redirects=False,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": (
                "application/vnd.oci.image.index.v1+json, "
                "application/vnd.docker.distribution.manifest.list.v2+json"
            ),
        },
    )
    head_resp.raise_for_status()
    digest = head_resp.headers.get("Docker-Content-Digest", "")
    if not DIGEST_RE.match(digest):
        raise RuntimeError(f"Invalid Docker-Content-Digest returned for {repo}:{tag}: {digest!r}")
    return digest


def _resolve_verified_snapshot(client: httpx.Client, recipe: Recipe) -> str:
    """Propose a fresh UTC snapshot (now - 2h rounded down) verified via InRelease HEAD.

    Intentionally advances apt_snapshot during weekly rebuild-base.yml runs so OS security fixes
    (glibc, openssl, libxml2, etc.) are picked up even if the base container digest has not rotated.
    """
    candidate = (datetime.now(timezone.utc) - timedelta(hours=2)).replace(
        minute=0, second=0, microsecond=0
    )
    ts = candidate.strftime("%Y%m%dT%H%M%SZ")
    if recipe.base_image.repository == "docker.io/library/ubuntu":
        suite = getattr(recipe.upstream, "series", recipe.base_image.tag)
        probe = f"https://snapshot.ubuntu.com/ubuntu/{ts}/dists/{suite}/InRelease"
    elif recipe.base_image.repository == "docker.io/library/debian":
        suite = recipe.base_image.tag.removesuffix("-slim")
        probe = f"https://snapshot.debian.org/archive/debian/{ts}/dists/{suite}/InRelease"
    else:
        raise ValueError(f"Unsupported APT snapshot base image repo: {recipe.base_image.repository!r}")
    current = validate_strict_https_url(probe, ALLOWED_SNAPSHOT_HOSTS, "snapshot probe URL")
    for _ in range(MAX_SAFE_REDIRECTS + 1):
        r = client.head(current, follow_redirects=False)
        if r.is_redirect and r.headers.get("location"):
            current = validate_strict_https_url(
                urljoin(current, r.headers["location"]), ALLOWED_SNAPSHOT_HOSTS, "snapshot redirect URL"
            )
            continue
        if r.status_code == 200:
            return ts
        break
    return recipe.base_image.apt_snapshot


def run_check_base(repo_root: Path) -> BaseWatchReport:
    repo_root = repo_root.resolve()
    updates: list[BaseImageUpdate] = []
    with httpx.Client(timeout=25.0, follow_redirects=False, headers=_public_headers()) as client:
        for recipe_path, recipe in load_all_recipes(repo_root):
            rel = recipe_path.relative_to(repo_root).as_posix()
            latest_digest = _fetch_dockerhub_digest(
                client, recipe.base_image.repository, recipe.base_image.tag
            )
            if isinstance(recipe, PostgresRecipe):
                cur_snap = None
                prop_snap = None
                changed = latest_digest != recipe.base_image.digest
            else:
                cur_snap = recipe.base_image.apt_snapshot
                prop_snap = _resolve_verified_snapshot(client, recipe)
                changed = latest_digest != recipe.base_image.digest or prop_snap != cur_snap
            updates.append(
                BaseImageUpdate(
                    recipe_path=rel,
                    repository=recipe.base_image.repository,
                    tag=recipe.base_image.tag,
                    current_digest=recipe.base_image.digest,
                    latest_digest=latest_digest,
                    current_snapshot=cur_snap,
                    proposed_snapshot=prop_snap,
                    update_available=changed,
                )
            )

    return BaseWatchReport(
        checked_at=datetime.now(timezone.utc).isoformat(),
        updates=updates,
    )


def apply_base_report(repo_root: Path, report: BaseWatchReport) -> list[Path]:
    """Atomically apply validated BaseWatchReport updates after staleness & Pydantic checks."""
    seen_paths: set[str] = set()
    for item in report.updates:
        if item.recipe_path in seen_paths:
            raise ValueError(f"Duplicate recipe_path in BaseWatchReport: {item.recipe_path!r}")
        seen_paths.add(item.recipe_path)
    staged: list[tuple[Path, str]] = []
    for item in report.updates:
        if not item.update_available:
            continue
        path = _resolve_recipe_path(repo_root, item.recipe_path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Recipe file {item.recipe_path} must be a YAML mapping")
        current_recipe = RECIPE_ADAPTER.validate_python(raw)
        cur_snap = None if isinstance(current_recipe, PostgresRecipe) else current_recipe.base_image.apt_snapshot
        if (
            current_recipe.base_image.repository != item.repository
            or current_recipe.base_image.tag != item.tag
            or current_recipe.base_image.digest != item.current_digest
            or cur_snap != item.current_snapshot
        ):
            raise ValueError(
                f"Stale or mismatched BaseWatchReport for {item.recipe_path}: "
                f"report expects ({item.repository}:{item.tag}@{item.current_digest}, snap={item.current_snapshot}) "
                f"but recipe has ({current_recipe.base_image.repository}:{current_recipe.base_image.tag}@"
                f"{current_recipe.base_image.digest}, snap={cur_snap})"
            )
        new_rev = current_recipe.revision + 1
        raw["revision"] = new_rev
        raw["base_image"]["digest"] = item.latest_digest
        if not isinstance(current_recipe, PostgresRecipe):
            if item.proposed_snapshot is None:
                raise ValueError(
                    f"BaseWatchReport for {item.recipe_path} missing proposed_snapshot for APT recipe"
                )
            raw["base_image"]["apt_snapshot"] = item.proposed_snapshot

        if isinstance(current_recipe, (MysqlRecipe, NginxRecipe)):
            raw["tags"]["immutable"] = format_mysql_immutable_tag(
                current_recipe.upstream.package_version, new_rev
            )
        elif isinstance(current_recipe, RedisRecipe):
            raw["tags"]["immutable"] = format_debian_immutable_tag(
                current_recipe.upstream.package_version, new_rev
            )
        elif isinstance(current_recipe, PostgresRecipe):
            raw["tags"]["immutable"] = format_el_immutable_tag(
                current_recipe.upstream.package_evr, new_rev
            )
        elif isinstance(current_recipe, RuntimePhpRecipe):
            raw["tags"]["immutable_template"] = format_runtime_immutable_template(
                current_recipe.upstream.upstream_base_version,
                current_recipe.upstream.patch_level,
                new_rev,
            )
        else:
            raise ValueError(f"Unsupported product_type in {item.recipe_path}")

        validated = RECIPE_ADAPTER.validate_python(raw)
        if validated.series != path.stem:
            raise ValueError(f"Series mismatch for {item.recipe_path}: {validated.series} != {path.stem}")
        staged.append((path, yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)))

    updated: list[Path] = []
    for path, content in staged:
        _atomic_write_text(path, content)
        updated.append(path)
    return updated
