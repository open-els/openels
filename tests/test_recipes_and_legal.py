from __future__ import annotations

import copy
import hashlib
import os
import re
from pathlib import Path

import httpx
import pytest
import yaml
from pydantic import ValidationError

from openels.models import (
    RECIPE_ADAPTER,
    MysqlRecipe,
    RuntimePhpRecipe,
    SourceFileRef,
    load_all_recipes,
    load_recipe,
    validate_repo_references,
)
from openels.render import render_all
from openels.sbom_vex import (
    _CONTAINER_DPKG_INSPECT_SCRIPT,
    build_gpl_source_manifest,
    generate_openvex,
    merge_custom_spdx,
    parse_dpkg_inspection_tsv,
)
from openels.verify_source import (
    _safe_dest_path,
    parse_dsc_metadata,
    parse_dsc_sha256_checksums,
    parse_inrelease_sha256,
    parse_sources_index_checksums,
)
from openels.watch import (
    MysqlWatchResult,
    RuntimePhpWatchResult,
    WatchReport,
    _parse_ubuntu_cve_release_status,
    _public_headers,
    apply_watch_report,
    compare_deb_versions,
    format_mysql_immutable_tag,
    watch_mysql_recipe,
)

ALLOWED_BASE_REPOS = {
    "docker.io/library/ubuntu",
    "docker.io/library/debian",
}


def test_all_committed_recipes_validate(repo_root: Path) -> None:
    recipes = load_all_recipes(repo_root)
    assert len(recipes) >= 4
    types = {(r.product_type, r.series) for _, r in recipes}
    assert ("mysql", "8.0") in types
    assert ("runtime-php", "7.4") in types
    assert ("runtime-php", "8.0") in types
    assert ("runtime-php", "8.1") in types

    for _, recipe in recipes:
        validate_repo_references(repo_root, recipe)
        assert recipe.base_image.repository in ALLOWED_BASE_REPOS
        if isinstance(recipe, RuntimePhpRecipe):
            assert set(recipe.variants) == {"cli", "fpm", "apache"}


def test_rendered_files_have_zero_drift(repo_root: Path) -> None:
    drifted = render_all(repo_root, check_only=True)
    assert drifted == [], f"Drifted files detected: {drifted}"


def test_rendered_php_dockerfiles_enforce_clause4_and_hardened_patching(repo_root: Path) -> None:
    for df in sorted((repo_root / "images" / "runtime-php").rglob("Dockerfile")):
        content = df.read_text(encoding="utf-8")
        # Must never expose overridable ARG UPSTREAM_COMMIT that could drift from metadata
        assert "ARG UPSTREAM_COMMIT" not in content
        # Title/description must follow "OpenELS for PHP" ('Foo for PHP' allowlist)
        assert 'org.opencontainers.image.title="OpenELS for PHP ' in content
        assert not re.search(r'org\.opencontainers\.image\.title="PHP\b', content)
        # Any patch invocation must be non-interactive and zero-fuzz
        if "patch -p1" in content:
            assert "patch -p1 --batch --forward --fuzz=0" in content


def test_php_license_clause4_rejects_invalid_php_names_without_permission(repo_root: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/runtime-php/8.1.yaml").read_text(encoding="utf-8"))
    # Explicit "*-for-php" pattern (e.g. els-for-php) is permitted by Clause 4's "Foo for PHP" clause
    assert RECIPE_ADAPTER.validate_python(raw).image_repo == "els-for-php"

    for forbidden_repo in ("php", "php-els", "php8", "myphp"):
        bad = copy.deepcopy(raw)
        bad["image_repo"] = forbidden_repo
        bad["licensing"]["php_group_written_permission_ref"] = None
        with pytest.raises(ValidationError, match="PHP License 3.01 Clause 4"):
            RECIPE_ADAPTER.validate_python(bad)

    bad_tag = copy.deepcopy(raw)
    bad_tag["tags"]["floating_template"] = "php-8.1-{variant}"
    with pytest.raises(ValidationError, match="PHP License 3.01 Clause 4"):
        RECIPE_ADAPTER.validate_python(bad_tag)


def test_php_license_clause4_requires_real_archived_permission_file(
    repo_root: Path, tmp_path: Path
) -> None:
    raw = yaml.safe_load((repo_root / "recipes/runtime-php/8.1.yaml").read_text(encoding="utf-8"))

    # Bare string bypass (e.g. "TODO" or fake path) must fail Pydantic schema validation
    bare_string = copy.deepcopy(raw)
    bare_string["image_repo"] = "php-els"
    bare_string["licensing"]["php_group_written_permission_ref"] = "docs/permissions/fake.txt"
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bare_string)

    # Structured evidence pointing to a non-existent file must fail repo reference validation
    missing_file = copy.deepcopy(raw)
    missing_file["image_repo"] = "php-els"
    missing_file["licensing"]["php_group_written_permission_ref"] = {
        "path": "docs/permissions/php-group-approval.txt",
        "sha256": "a" * 64,
        "granted_at": "2026-12-15",
    }
    parsed_missing = RECIPE_ADAPTER.validate_python(missing_file)
    with pytest.raises(FileNotFoundError, match="archived permission file missing"):
        validate_repo_references(tmp_path, parsed_missing)

    # Real archived file with wrong SHA256 must fail
    perm_dir = tmp_path / "docs" / "permissions"
    perm_dir.mkdir(parents=True)
    perm_file = perm_dir / "php-group-approval.txt"
    perm_bytes = b"Written permission from group@php.net granted 2026-12-15.\n"
    perm_file.write_bytes(perm_bytes)
    with pytest.raises(ValueError, match="SHA256 mismatch"):
        validate_repo_references(tmp_path, parsed_missing)

    # Real archived file with matching SHA256 passes
    valid_perm = copy.deepcopy(missing_file)
    valid_perm["licensing"]["php_group_written_permission_ref"]["sha256"] = hashlib.sha256(
        perm_bytes
    ).hexdigest()
    parsed_valid = RECIPE_ADAPTER.validate_python(valid_perm)
    validate_repo_references(tmp_path, parsed_valid)
    assert isinstance(parsed_valid, RuntimePhpRecipe)
    assert parsed_valid.image_repo == "php-els"


def test_series_injection_and_filename_mismatch_rejected(repo_root: Path, tmp_path: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))
    bad_series = copy.deepcopy(raw)
    bad_series["series"] = "../../../.github/workflows/evil"
    with pytest.raises(ValidationError, match="MAJOR.MINOR"):
        RECIPE_ADAPTER.validate_python(bad_series)

    # Series must match filename stem when loaded via validate_filename=True
    recipes_dir = tmp_path / "recipes" / "mysql"
    recipes_dir.mkdir(parents=True)
    wrong_name = recipes_dir / "5.7.yaml"
    wrong_name.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="must match declared series"):
        load_recipe(wrong_name, validate_filename=True)


def test_source_file_path_traversal_and_untrusted_host_blocked(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="path traversal"):
        SourceFileRef(
            filename="../../../etc/passwd",
            url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46/passwd",
        )
    with pytest.raises(ValidationError, match="allowed Ubuntu source hosts"):
        SourceFileRef(
            filename="evil.dsc",
            url="https://evil.example.com/evil.dsc",
        )
    with pytest.raises(ValidationError, match="URL basename"):
        SourceFileRef(
            filename="foo.dsc",
            url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/bar.dsc",
        )
    with pytest.raises(ValueError, match="Unsafe filename"):
        _safe_dest_path(
            tmp_path,
            "../escape.dsc",
            "https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/escape.dsc",
        )


def test_public_headers_never_contain_github_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret_test_token")
    monkeypatch.setenv("GH_TOKEN", "ghp_super_secret_test_token")
    headers = _public_headers()
    assert "Authorization" not in headers
    assert "ghp_super_secret_test_token" not in str(headers)


def test_watch_mysql_rejects_untrusted_launchpad_self_link(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)

    def handler(request: httpx.Request) -> httpx.Response:
        assert "Authorization" not in request.headers
        return httpx.Response(
            200,
            json={
                "entries": [
                    {
                        "status": "Published",
                        "source_package_version": "8.0.46-0ubuntu0.24.04.6",
                        "component_name": "main",
                        "date_published": "2026-12-07T13:24:03.957336+00:00",
                        "self_link": "https://attacker.example.com/steal",
                    }
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError, match="Untrusted Launchpad self_link"):
        watch_mysql_recipe(client, "recipes/mysql/8.0.yaml", recipe)


def test_mysql_rejects_ubuntu_universe_component(repo_root: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))
    bad = copy.deepcopy(raw)
    bad["upstream"]["component"] = "universe"
    with pytest.raises(ValidationError, match="main"):
        RECIPE_ADAPTER.validate_python(bad)


def test_rejects_unpinned_base_digest_and_cross_major_latest(repo_root: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))

    bad_digest = copy.deepcopy(raw)
    bad_digest["base_image"]["digest"] = "latest"
    with pytest.raises(ValidationError, match="sha256"):
        RECIPE_ADAPTER.validate_python(bad_digest)

    bad_latest = copy.deepcopy(raw)
    bad_latest["tags"]["floating"].append("latest")
    with pytest.raises(ValidationError, match="latest"):
        RECIPE_ADAPTER.validate_python(bad_latest)

    bad_offer = copy.deepcopy(raw)
    bad_offer["licensing"]["written_offer_years"] = 2
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bad_offer)


def test_mysql_immutable_tag_formatter() -> None:
    assert (
        format_mysql_immutable_tag("8.0.46-0ubuntu0.24.04.6", 1)
        == "8.0.46-ubuntu24.04.6-r1"
    )
    assert (
        format_mysql_immutable_tag("8.0.46-0ubuntu0.24.04.7", 2)
        == "8.0.46-ubuntu24.04.7-r2"
    )


def test_compare_deb_versions_and_ubuntu_cve_status() -> None:
    assert compare_deb_versions("8.0.46-0ubuntu0.24.04.6", "8.0.46-0ubuntu0.24.04.3") == 1
    assert compare_deb_versions("8.0.46-0ubuntu0.24.04.10", "8.0.46-0ubuntu0.24.04.2") == 1
    assert compare_deb_versions("8.0.46-0ubuntu0.24.04.6", "8.0.46-0ubuntu0.24.04.6") == 0
    assert compare_deb_versions("8.0.46~rc1-1", "8.0.46-1") == -1
    assert compare_deb_versions("1:8.0.1-1", "9.0.0-1") == 1

    sample_cve = {
        "status": "active",
        "packages": [
            {
                "name": "mysql-8.0",
                "statuses": [
                    {"release_codename": "noble", "status": "released", "description": "8.0.46-0ubuntu0.24.04.3"},
                    {"release_codename": "jammy", "status": "needed", "description": ""},
                ],
            }
        ],
    }
    assert _parse_ubuntu_cve_release_status(sample_cve, "mysql-8.0", "noble") == (
        "released",
        "8.0.46-0ubuntu0.24.04.3",
    )
    assert _parse_ubuntu_cve_release_status(sample_cve, "mysql-8.0", "jammy") == ("needed", "")


def test_custom_spdx_merge_and_openvex_generation(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/runtime-php/8.1.yaml")
    assert isinstance(recipe, RuntimePhpRecipe)

    base_spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "documentDescribes": ["SPDXRef-Image"],
        "packages": [{"name": "openssl", "SPDXID": "SPDXRef-openssl"}],
        "relationships": [],
    }
    digest = "sha256:" + "a" * 64
    merged = merge_custom_spdx(
        syft_spdx=base_spdx,
        recipe=recipe,
        image_ref="ghcr.io/open-els/els-for-php:8.1-fpm",
        image_digest=digest,
        variant="fpm",
    )
    # Idempotency check
    merged_twice = merge_custom_spdx(
        syft_spdx=merged,
        recipe=recipe,
        image_ref="ghcr.io/open-els/els-for-php:8.1-fpm",
        image_digest=digest,
        variant="fpm",
    )
    assert len(merged_twice["packages"]) == 2
    expected_id = "SPDXRef-OpenELS-els-for-php-8-1-fpm"
    assert expected_id in merged_twice["documentDescribes"]
    custom = [p for p in merged_twice["packages"] if p["SPDXID"] == expected_id]
    assert len(custom) == 1
    purl = custom[0]["externalRefs"][0]["referenceLocator"]
    # Verify purl qualifiers are sorted alphabetically: commit, patch_level, series
    assert f"pkg:generic/els-for-php@{recipe.upstream.upstream_base_version}?commit={recipe.upstream.commit}&patch_level={recipe.upstream.patch_level}&series=8.1" == purl
    assert custom[0]["downloadLocation"].startswith("git+https://github.com/")

    vex = generate_openvex(
        recipe=recipe,
        image_ref="ghcr.io/open-els/els-for-php:8.1-fpm",
        image_digest=digest,
        vuln_ids=["GHSA-1111-2222-3333", "GHSA-4444-5555-6666", "CVE-2026-99999"],
        verified_fixed_ids={"GHSA-1111-2222-3333"},
        not_affected_ids={"CVE-2026-99999"},
        variant="fpm",
    )
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert vex["@id"].endswith("/" + "a" * 12)
    assert len(vex["statements"]) == 3
    by_id = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert by_id["GHSA-1111-2222-3333"]["status"] == "fixed"
    assert by_id["GHSA-4444-5555-6666"]["status"] == "under_investigation"
    assert by_id["CVE-2026-99999"]["status"] == "not_affected"
    assert by_id["CVE-2026-99999"]["justification"] == "vulnerable_code_not_present"
    # Verify percent-encoding of repository_url qualifier in product @id
    assert "repository_url=ghcr.io%2Fopen-els" in by_id["GHSA-1111-2222-3333"]["products"][0]["@id"]


def test_gpl_source_manifest_multiarch_and_strict_tsv(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)

    # Verify container inspection script uses ${Package} (not arch-qualified ${binary:Package}) for copyright lookup
    assert "${Package}" in _CONTAINER_DPKG_INSPECT_SCRIPT
    assert 'cfile="/usr/share/doc/${pkg}/copyright"' in _CONTAINER_DPKG_INSPECT_SCRIPT

    tsv = "\n".join(
        [
            "mysql-server-8.0\tmysql-8.0\t8.0.46-0ubuntu0.24.04.6\t8.0.46-0ubuntu0.24.04.6\t1",
            "libc6:amd64\tglibc\t2.39-0ubuntu8.13\t2.39-0ubuntu8.13\t1",
            "bash\tbash\t5.2.21-2ubuntu4\t5.2.21-2ubuntu4\t1",
            "ca-certificates\tca-certificates\t20240203\t20240203\t0",
        ]
    )
    pkgs = parse_dpkg_inspection_tsv(tsv)
    manifest = build_gpl_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/mysql/8.0.yaml",
        image_ref="ghcr.io/open-els/mysql-compat:8.0",
        image_digest="sha256:" + "b" * 64,
        packages=pkgs,
        primary_source_sha256s={"mysql-8.0_8.0.46.orig.tar.gz": "c" * 64},
    )
    assert manifest["total_dpkg_packages_inspected"] == 4
    assert manifest["gpl_lgpl_source_package_count"] == 3
    src_names = {s["source_package"] for s in manifest["gpl_lgpl_source_packages"]}
    assert src_names == {"mysql-8.0", "glibc", "bash"}
    orig_entry = [p for p in manifest["primary_source_archives"] if p["filename"].endswith(".orig.tar.gz")][0]
    assert orig_entry["sha256"] == "c" * 64

    # Malformed TSV rows must raise ValueError instead of silent drop
    with pytest.raises(ValueError, match="Malformed dpkg inspection TSV"):
        parse_dpkg_inspection_tsv("only_two\tcolumns\n")


def test_dsc_and_ubuntu_inrelease_parsers() -> None:
    sample_dsc = (
        "-----BEGIN PGP SIGNED MESSAGE-----\n"
        "Hash: SHA512\n\n"
        "Format: 3.0 (quilt)\n"
        "Source: mysql-8.0\n"
        "Version: 8.0.46-0ubuntu0.24.04.6\n"
        "Checksums-Sha256:\n"
        f" {'1' * 64} 492495969 mysql-8.0_8.0.46.orig.tar.gz\n"
        f" {'2' * 64} 346632 mysql-8.0_8.0.46-0ubuntu0.24.04.6.debian.tar.xz\n"
        "Files:\n"
    )
    meta = parse_dsc_metadata(sample_dsc)
    assert meta["Source"] == "mysql-8.0"
    assert meta["Version"] == "8.0.46-0ubuntu0.24.04.6"
    parsed = parse_dsc_sha256_checksums(sample_dsc)
    assert parsed["mysql-8.0_8.0.46.orig.tar.gz"] == ("1" * 64, 492495969)

    sample_inrelease = (
        "SHA256:\n"
        f" {'3' * 64} 352688 main/source/Sources.xz\n"
        "Acquire-By-Hash: yes\n"
    )
    assert parse_inrelease_sha256(sample_inrelease, "main/source/Sources.xz") == ("3" * 64, 352688)

    sample_sources = (
        "Package: other\nVersion: 1.0\n\n"
        "Package: mysql-8.0\n"
        "Version: 8.0.46-0ubuntu0.24.04.6\n"
        "Checksums-Sha256:\n"
        f" {'4' * 64} 3613 mysql-8.0_8.0.46-0ubuntu0.24.04.6.dsc\n"
    )
    src_sums = parse_sources_index_checksums(sample_sources, "mysql-8.0", "8.0.46-0ubuntu0.24.04.6")
    assert src_sums["mysql-8.0_8.0.46-0ubuntu0.24.04.6.dsc"] == ("4" * 64, 3613)


def test_watch_apply_refuses_traversal_and_is_atomic_on_force_push(
    repo_root: Path, tmp_path: Path
) -> None:
    # 1. Path traversal in WatchReport rejected at model boundary
    with pytest.raises(ValidationError, match="recipe_path"):
        RuntimePhpWatchResult(
            recipe_path="../../.github/workflows/release.yml",
            series="8.1",
            branch="PHP-8.1-security-backports",
            current_commit="8acdc6cbe21d989693173fd31f214a46e8d053c5",
            latest_commit="f" * 40,
            commit_date="2026-12-16T00:00:00Z",
            patch_level="sec20261216",
            update_available=True,
            ancestor_status="ahead",
            history_rewritten=False,
        )

    # 2. If PHP branch was force-pushed, MySQL recipe in the same batch must NOT be written
    mysql_dir = tmp_path / "recipes" / "mysql"
    mysql_dir.mkdir(parents=True)
    orig_mysql_text = (repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8")
    (mysql_dir / "8.0.yaml").write_text(orig_mysql_text, encoding="utf-8")

    report = WatchReport(
        checked_at="2026-12-15T00:00:00Z",
        mysql=[
            MysqlWatchResult(
                recipe_path="recipes/mysql/8.0.yaml",
                series="8.0",
                current_version="8.0.46-0ubuntu0.24.04.6",
                latest_version="8.0.46-0ubuntu0.24.04.7",
                update_available=True,
                component="main",
                date_published="2026-12-16T00:00:00+00:00",
                changelog_url="https://changelogs.ubuntu.com/changelogs/pool/main/m/mysql-8.0/mysql-8.0_8.0.46-0ubuntu0.24.04.7/changelog",
                source_files=[
                    SourceFileRef(
                        filename="mysql-8.0_8.0.46-0ubuntu0.24.04.7.dsc",
                        url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46-0ubuntu0.24.04.7/mysql-8.0_8.0.46-0ubuntu0.24.04.7.dsc",
                    ),
                    SourceFileRef(
                        filename="mysql-8.0_8.0.46.orig.tar.gz",
                        url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46-0ubuntu0.24.04.7/mysql-8.0_8.0.46.orig.tar.gz",
                    ),
                    SourceFileRef(
                        filename="mysql-8.0_8.0.46-0ubuntu0.24.04.7.debian.tar.xz",
                        url="https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/mysql-8.0/8.0.46-0ubuntu0.24.04.7/mysql-8.0_8.0.46-0ubuntu0.24.04.7.debian.tar.xz",
                    ),
                ],
            )
        ],
        runtime_php=[
            RuntimePhpWatchResult(
                recipe_path="recipes/runtime-php/8.1.yaml",
                series="8.1",
                branch="PHP-8.1-security-backports",
                current_commit="8acdc6cbe21d989693173fd31f214a46e8d053c5",
                latest_commit="f" * 40,
                commit_date="2026-12-16T00:00:00Z",
                patch_level="sec20261216",
                update_available=True,
                ancestor_status="diverged",
                history_rewritten=True,
            )
        ],
    )
    with pytest.raises(RuntimeError, match="history rewritten"):
        apply_watch_report(tmp_path, report)
    # Atomic guarantee: mysql/8.0.yaml remains byte-identical on disk
    assert (mysql_dir / "8.0.yaml").read_text(encoding="utf-8") == orig_mysql_text
