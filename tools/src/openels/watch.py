from __future__ import annotations

import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import httpx
import yaml
from pydantic import BaseModel, Field

from openels.models import (
    COMMIT_RE,
    DIGEST_RE,
    MysqlRecipe,
    RuntimePhpRecipe,
    SourceFileRef,
    load_all_recipes,
    load_recipe,
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
GHSA_RE = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b")
PATCH_RE = re.compile(r"debian/patches/([A-Za-z0-9._-]+\.patch)")
BACKPORT_RE = re.compile(r"^Backported from ([0-9.]+)", re.MULTILINE)
UBUNTU_VER_RE = re.compile(r"^(\d+\.\d+\.\d+)-\d+ubuntu\d+\.(\d+\.\d+)\.(\d+)$")
SAFE_PKG_VER_RE = re.compile(r"^[0-9][0-9A-Za-z.+:~-]{1,80}$")


def format_mysql_immutable_tag(package_version: str, revision: int) -> str:
    m = UBUNTU_VER_RE.match(package_version)
    if m:
        upstream_ver, ubuntu_rel, patch_num = m.groups()
        return f"{upstream_ver}-ubuntu{ubuntu_rel}.{patch_num}-r{revision}"
    sanitized = re.sub(r"[^A-Za-z0-9._-]", "-", package_version)
    return f"{sanitized}-r{revision}"


def format_runtime_immutable_template(base_version: str, patch_level: str, revision: int) -> str:
    return f"{base_version}-{patch_level}-{{variant}}-r{revision}"


class MysqlWatchResult(BaseModel):
    recipe_path: str
    series: str
    current_version: str
    latest_version: str
    update_available: bool
    component: str
    date_published: str
    changelog_url: str
    source_files: list[SourceFileRef] = Field(default_factory=list)
    security_patches: list[str] = Field(default_factory=list)
    post_eol_cves: list[str] = Field(default_factory=list)
    canonical_cve_cross_check: dict[str, str] = Field(default_factory=dict)


class RuntimePhpWatchResult(BaseModel):
    recipe_path: str
    series: str
    branch: str
    current_commit: str
    latest_commit: str
    commit_date: str
    patch_level: str
    update_available: bool
    ancestor_status: str
    history_rewritten: bool
    backported_from: list[str] = Field(default_factory=list)
    ghsa_ids: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    ghsa_cross_check: dict[str, str] = Field(default_factory=dict)


class WatchReport(BaseModel):
    schema_version: Literal[1] = 1
    checked_at: str
    mysql: list[MysqlWatchResult] = Field(default_factory=list)
    runtime_php: list[RuntimePhpWatchResult] = Field(default_factory=list)

    @property
    def has_updates(self) -> bool:
        return any(m.update_available for m in self.mysql) or any(
            p.update_available and not p.history_rewritten for p in self.runtime_php
        )


class BaseImageUpdate(BaseModel):
    recipe_path: str
    repository: str
    tag: str
    current_digest: str
    latest_digest: str
    current_snapshot: str
    proposed_snapshot: str
    update_available: bool


class BaseWatchReport(BaseModel):
    schema_version: Literal[1] = 1
    checked_at: str
    updates: list[BaseImageUpdate] = Field(default_factory=list)

    @property
    def has_updates(self) -> bool:
        return any(u.update_available for u in self.updates)


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "openels-watcher/0.1",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _get_with_retry(
    client: httpx.Client,
    url: str,
    *,
    retries: int = 3,
    allow_404: bool = False,
) -> httpx.Response:
    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            resp = client.get(url)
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


def watch_mysql_recipe(
    client: httpx.Client,
    recipe_rel_path: str,
    recipe: MysqlRecipe,
    cross_check_limit: int = 5,
) -> MysqlWatchResult:
    up = recipe.upstream
    lp_url = (
        "https://api.launchpad.net/1.0/ubuntu/+archive/primary"
        f"?ws.op=getPublishedSources&source_name={up.source_name}"
        f"&distro_series=https://api.launchpad.net/1.0/ubuntu/{up.series}"
        f"&pocket={up.pocket}&ws.size=1"
    )
    resp = _get_with_retry(client, lp_url)
    entries = resp.json().get("entries", [])
    if not entries:
        raise RuntimeError(f"No published Ubuntu sources for {up.source_name} in {up.series}/{up.pocket}")

    entry = entries[0]
    latest_version = str(entry["source_package_version"])
    if not SAFE_PKG_VER_RE.match(latest_version):
        raise ValueError(f"Unexpected Ubuntu package version format: {latest_version!r}")

    component = str(entry["component_name"])
    if component != "main":
        raise RuntimeError(
            f"Policy violation (G5): {up.source_name} moved to component {component!r}; only 'main' allowed"
        )

    src_files_resp = _get_with_retry(client, f"{entry['self_link']}?ws.op=sourceFileUrls")
    source_files = [
        SourceFileRef(filename=u.rsplit("/", 1)[-1], url=u) for u in src_files_resp.json()
    ]

    prefix = up.source_name[0]
    changelog_url = (
        f"https://changelogs.ubuntu.com/changelogs/pool/{component}/{prefix}/"
        f"{up.source_name}/{up.source_name}_{latest_version}/changelog"
    )
    cl_resp = _get_with_retry(client, changelog_url)
    cl_text = cl_resp.text

    # Isolate post-EOL security backport stanzas (after Oracle 8.0.46 final release baseline .2)
    post_eol_section = cl_text.split("8.0.46-0ubuntu0.24.04.2", 1)[0]
    cves = sorted(set(CVE_RE.findall(post_eol_section)))
    patches = sorted(set(PATCH_RE.findall(post_eol_section)))

    cross_check: dict[str, str] = {}
    for cve in cves[:cross_check_limit]:
        r = _get_with_retry(client, f"https://ubuntu.com/security/cves/{cve}.json", allow_404=True)
        if r.status_code == 200:
            cj = r.json()
            notices = [n.get("id") for n in cj.get("notices", []) if n.get("id")]
            cross_check[cve] = (
                f"priority={cj.get('priority')} status={cj.get('status')} "
                f"notices={','.join(notices[:3])}"
            )
        else:
            cross_check[cve] = f"HTTP {r.status_code}"

    return MysqlWatchResult(
        recipe_path=recipe_rel_path,
        series=recipe.series,
        current_version=up.package_version,
        latest_version=latest_version,
        update_available=(latest_version != up.package_version),
        component=component,
        date_published=str(entry["date_published"]),
        changelog_url=changelog_url,
        source_files=source_files,
        security_patches=patches,
        post_eol_cves=cves,
        canonical_cve_cross_check=cross_check,
    )


def watch_runtime_php_recipe(
    client: httpx.Client,
    recipe_rel_path: str,
    recipe: RuntimePhpRecipe,
    cross_check_limit: int = 5,
) -> RuntimePhpWatchResult:
    up = recipe.upstream
    repo_slug = up.repository.removeprefix("https://github.com/").rstrip("/")

    c_resp = _get_with_retry(client, f"https://api.github.com/repos/{repo_slug}/commits/{up.branch}")
    c_data = c_resp.json()
    head_sha = str(c_data["sha"])
    if not COMMIT_RE.match(head_sha):
        raise ValueError(f"Invalid GitHub commit SHA: {head_sha!r}")

    commit_date = str(c_data["commit"]["committer"]["date"])
    date_digits = re.sub(r"[^0-9]", "", commit_date[:10])
    patch_level = f"sec{date_digits}" if len(date_digits) == 8 else up.patch_level

    # Anti-force-push ancestry verification against current pinned commit
    cmp_resp = _get_with_retry(
        client, f"https://api.github.com/repos/{repo_slug}/compare/{up.commit}...{head_sha}"
    )
    cmp_status = str(cmp_resp.json().get("status", "unknown"))
    history_rewritten = cmp_status not in ("identical", "ahead")

    # Fetch NEWS at immutable commit SHA (never mutable branch ref)
    news_resp = _get_with_retry(client, f"https://raw.githubusercontent.com/{repo_slug}/{head_sha}/NEWS")
    news_head = news_resp.text[:25000]
    backports = BACKPORT_RE.findall(news_head)
    ghsas = sorted(set(GHSA_RE.findall(news_head)))
    cves = sorted(set(CVE_RE.findall(news_head)))

    ghsa_check: dict[str, str] = {}
    for ghsa in ghsas[:cross_check_limit]:
        adv_resp = _get_with_retry(
            client,
            f"https://api.github.com/repos/php/php-src/security-advisories/{ghsa}",
            allow_404=True,
        )
        if adv_resp.status_code == 200:
            adv = adv_resp.json()
            ghsa_check[ghsa] = (
                f"{adv.get('severity')} | {adv.get('cve_id') or 'no-cve'} | "
                f"{(adv.get('summary') or '')[:60]}"
            )
        else:
            ghsa_check[ghsa] = f"HTTP {adv_resp.status_code}"

    return RuntimePhpWatchResult(
        recipe_path=recipe_rel_path,
        series=recipe.series,
        branch=up.branch,
        current_commit=up.commit,
        latest_commit=head_sha,
        commit_date=commit_date,
        patch_level=patch_level,
        update_available=(head_sha != up.commit),
        ancestor_status=cmp_status,
        history_rewritten=history_rewritten,
        backported_from=backports[:10],
        ghsa_ids=ghsas,
        cve_ids=cves,
        ghsa_cross_check=ghsa_check,
    )


def run_watch(
    repo_root: Path,
    target: Literal["all", "mysql", "runtime-php"] = "all",
    cross_check_limit: int = 5,
) -> WatchReport:
    mysql_results: list[MysqlWatchResult] = []
    php_results: list[RuntimePhpWatchResult] = []

    with httpx.Client(timeout=45.0, follow_redirects=True, headers=_github_headers()) as client:
        for recipe_path, recipe in load_all_recipes(repo_root):
            rel = recipe_path.relative_to(repo_root).as_posix()
            if isinstance(recipe, MysqlRecipe) and target in ("all", "mysql"):
                mysql_results.append(
                    watch_mysql_recipe(client, rel, recipe, cross_check_limit=cross_check_limit)
                )
            elif isinstance(recipe, RuntimePhpRecipe) and target in ("all", "runtime-php"):
                php_results.append(
                    watch_runtime_php_recipe(client, rel, recipe, cross_check_limit=cross_check_limit)
                )

    return WatchReport(
        checked_at=datetime.now(timezone.utc).isoformat(),
        mysql=mysql_results,
        runtime_php=php_results,
    )


def apply_watch_report(
    repo_root: Path,
    report: WatchReport,
    apt_snapshot: str | None = None,
) -> list[Path]:
    """Safely apply validated WatchReport updates to recipe YAML files."""
    updated: list[Path] = []

    for m in report.mysql:
        if not m.update_available:
            continue
        path = (repo_root / m.recipe_path).resolve()
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        raw["revision"] = 1
        if apt_snapshot:
            raw["base_image"]["apt_snapshot"] = apt_snapshot
        raw["upstream"]["package_version"] = m.latest_version
        raw["upstream"]["date_published"] = m.date_published
        raw["upstream"]["changelog_url"] = m.changelog_url
        raw["upstream"]["source_files"] = [sf.model_dump() for sf in m.source_files]
        raw["upstream"]["security_patches"] = m.security_patches
        raw["upstream"]["post_eol_cve_count"] = len(m.post_eol_cves)
        raw["tags"]["immutable"] = format_mysql_immutable_tag(m.latest_version, 1)

        path.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True), encoding="utf-8")
        # Re-validate through strict Pydantic gate before accepting
        load_recipe(path)
        updated.append(path)

    for p in report.runtime_php:
        if p.history_rewritten:
            raise RuntimeError(
                f"REFUSING update for {p.recipe_path}: upstream history rewritten "
                f"(status={p.ancestor_status}, current={p.current_commit}, head={p.latest_commit})"
            )
        if not p.update_available:
            continue
        path = (repo_root / p.recipe_path).resolve()
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        raw["revision"] = 1
        if apt_snapshot:
            raw["base_image"]["apt_snapshot"] = apt_snapshot
        raw["upstream"]["commit"] = p.latest_commit
        raw["upstream"]["commit_date"] = p.commit_date
        raw["upstream"]["patch_level"] = p.patch_level
        raw["upstream"]["backported_ghsa_count"] = len(p.ghsa_ids)
        raw["upstream"]["backported_cve_count"] = len(p.cve_ids)
        base_ver = str(raw["upstream"]["upstream_base_version"])
        raw["tags"]["immutable_template"] = format_runtime_immutable_template(
            base_ver, p.patch_level, 1
        )

        path.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True), encoding="utf-8")
        load_recipe(path)
        updated.append(path)

    return updated


def _fetch_dockerhub_digest(client: httpx.Client, repository: str, tag: str) -> str:
    repo = repository.removeprefix("docker.io/")
    tok_resp = client.get(
        f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    )
    tok_resp.raise_for_status()
    token = tok_resp.json()["token"]
    head_resp = client.head(
        f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}",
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


def _resolve_verified_snapshot(client: httpx.Client, product_type: str, fallback: str) -> str:
    # Step back 2 hours and round to the hour so both snapshot.ubuntu.com and snapshot.debian.org have synced
    candidate = (datetime.now(timezone.utc) - timedelta(hours=2)).replace(
        minute=0, second=0, microsecond=0
    )
    ts = candidate.strftime("%Y%m%dT%H%M%SZ")
    if product_type == "mysql":
        probe = f"https://snapshot.ubuntu.com/ubuntu/{ts}/dists/noble/InRelease"
    else:
        probe = f"http://snapshot.debian.org/archive/debian/{ts}/dists/bookworm/InRelease"
    r = client.head(probe, follow_redirects=False)
    if r.status_code in (200, 301, 302):
        return ts
    return fallback


def run_check_base(repo_root: Path) -> BaseWatchReport:
    updates: list[BaseImageUpdate] = []
    with httpx.Client(timeout=25.0, follow_redirects=True) as client:
        for recipe_path, recipe in load_all_recipes(repo_root):
            rel = recipe_path.relative_to(repo_root).as_posix()
            latest_digest = _fetch_dockerhub_digest(
                client, recipe.base_image.repository, recipe.base_image.tag
            )
            proposed_snapshot = _resolve_verified_snapshot(
                client, recipe.product_type, recipe.base_image.apt_snapshot
            )
            changed = (
                latest_digest != recipe.base_image.digest
                or proposed_snapshot != recipe.base_image.apt_snapshot
            )
            updates.append(
                BaseImageUpdate(
                    recipe_path=rel,
                    repository=recipe.base_image.repository,
                    tag=recipe.base_image.tag,
                    current_digest=recipe.base_image.digest,
                    latest_digest=latest_digest,
                    current_snapshot=recipe.base_image.apt_snapshot,
                    proposed_snapshot=proposed_snapshot,
                    update_available=changed,
                )
            )

    return BaseWatchReport(
        checked_at=datetime.now(timezone.utc).isoformat(),
        updates=updates,
    )


def apply_base_report(repo_root: Path, report: BaseWatchReport) -> list[Path]:
    updated: list[Path] = []
    for item in report.updates:
        if not item.update_available:
            continue
        path = (repo_root / item.recipe_path).resolve()
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        new_rev = int(raw["revision"]) + 1
        raw["revision"] = new_rev
        raw["base_image"]["digest"] = item.latest_digest
        raw["base_image"]["apt_snapshot"] = item.proposed_snapshot

        if raw["product_type"] == "mysql":
            raw["tags"]["immutable"] = format_mysql_immutable_tag(
                raw["upstream"]["package_version"], new_rev
            )
        elif raw["product_type"] == "runtime-php":
            raw["tags"]["immutable_template"] = format_runtime_immutable_template(
                raw["upstream"]["upstream_base_version"],
                raw["upstream"]["patch_level"],
                new_rev,
            )

        path.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True), encoding="utf-8")
        load_recipe(path)
        updated.append(path)
    return updated
