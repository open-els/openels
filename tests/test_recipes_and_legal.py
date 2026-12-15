from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from openels.models import (
    RECIPE_ADAPTER,
    MysqlRecipe,
    RuntimePhpRecipe,
    load_all_recipes,
    load_recipe,
)
from openels.render import render_all
from openels.sbom_vex import (
    build_gpl_source_manifest,
    generate_openvex,
    merge_custom_spdx,
    parse_dpkg_inspection_tsv,
)
from openels.verify_source import parse_dsc_sha256_checksums
from openels.watch import (
    RuntimePhpWatchResult,
    WatchReport,
    apply_watch_report,
    format_mysql_immutable_tag,
)


def test_all_committed_recipes_validate(repo_root: Path) -> None:
    recipes = load_all_recipes(repo_root)
    assert len(recipes) >= 4
    types = {(r.product_type, r.series) for _, r in recipes}
    assert ("mysql", "8.0") in types
    assert ("runtime-php", "7.4") in types
    assert ("runtime-php", "8.0") in types
    assert ("runtime-php", "8.1") in types
    # Verify all extra_patches exist and match declared SHA256
    from openels.verify_source import sha256_file

    patches_root = repo_root / "images" / "runtime-php" / "common" / "patches"
    for _, recipe in recipes:
        if isinstance(recipe, RuntimePhpRecipe):
            assert set(recipe.variants) == {"cli", "fpm", "apache"}
            for p in recipe.upstream.extra_patches:
                pf = patches_root / p.file
                assert pf.is_file(), f"Missing patch file: {pf}"
                assert sha256_file(pf) == p.sha256


def test_rendered_files_have_zero_drift(repo_root: Path) -> None:
    drifted = render_all(repo_root, check_only=True)
    assert drifted == [], f"Drifted files detected: {drifted}"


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


def test_php_license_clause4_allows_php_when_written_permission_archived(repo_root: Path) -> None:
    raw = yaml.safe_load((repo_root / "recipes/runtime-php/8.1.yaml").read_text(encoding="utf-8"))
    ok = copy.deepcopy(raw)
    ok["image_repo"] = "php-els"
    ok["licensing"]["php_group_written_permission_ref"] = "docs/permissions/php-group-approval.txt"
    parsed = RECIPE_ADAPTER.validate_python(ok)
    assert isinstance(parsed, RuntimePhpRecipe)
    assert parsed.image_repo == "php-els"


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
    custom = [p for p in merged_twice["packages"] if p["SPDXID"] == "SPDXRef-OpenELS-for-PHP-8-1-fpm"]
    assert len(custom) == 1
    assert recipe.upstream.commit in custom[0]["externalRefs"][0]["referenceLocator"]

    vex = generate_openvex(
        recipe=recipe,
        image_ref="ghcr.io/open-els/els-for-php:8.1-fpm",
        image_digest=digest,
        vuln_ids=["GHSA-1111-2222-3333", "GHSA-4444-5555-6666"],
        verified_cross_checked_ids={"GHSA-1111-2222-3333"},
        variant="fpm",
    )
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(vex["statements"]) == 2
    by_id = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert "verified_upstream_advisory_cross_checked" in by_id["GHSA-1111-2222-3333"]["status_notes"]
    assert "upstream_changelog_or_news_claimed_backport" in by_id["GHSA-4444-5555-6666"]["status_notes"]


def test_gpl_source_manifest_builder(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)

    tsv = "\n".join(
        [
            "mysql-server-8.0\tmysql-8.0\t8.0.46-0ubuntu0.24.04.6\t8.0.46-0ubuntu0.24.04.6\t1",
            "mysql-client-8.0\tmysql-8.0\t8.0.46-0ubuntu0.24.04.6\t8.0.46-0ubuntu0.24.04.6\t1",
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
    )
    assert manifest["total_dpkg_packages_inspected"] == 4
    assert manifest["gpl_lgpl_source_package_count"] == 2
    assert manifest["written_offer"]["valid_years"] >= 3
    src_names = {s["source_package"] for s in manifest["gpl_lgpl_source_packages"]}
    assert src_names == {"mysql-8.0", "bash"}


def test_dsc_sha256_parser() -> None:
    sample_dsc = (
        "Format: 3.0 (quilt)\n"
        "Source: mysql-8.0\n"
        "Checksums-Sha256:\n"
        f" {'1' * 64} 492495969 mysql-8.0_8.0.46.orig.tar.gz\n"
        f" {'2' * 64} 346632 mysql-8.0_8.0.46-0ubuntu0.24.04.6.debian.tar.xz\n"
        "Files:\n"
    )
    parsed = parse_dsc_sha256_checksums(sample_dsc)
    assert parsed["mysql-8.0_8.0.46.orig.tar.gz"] == ("1" * 64, 492495969)
    assert parsed["mysql-8.0_8.0.46-0ubuntu0.24.04.6.debian.tar.xz"] == ("2" * 64, 346632)


def test_watch_refuses_force_pushed_history(repo_root: Path, tmp_path: Path) -> None:
    report = WatchReport(
        checked_at="2026-12-15T00:00:00Z",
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
