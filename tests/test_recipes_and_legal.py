from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
from pathlib import Path

import httpx
import pytest
import yaml
from pydantic import ValidationError

from openels.cli import build_parser
from openels.models import (
    RECIPE_ADAPTER,
    AlmalinuxLockedRpmRef,
    AlmalinuxSrpmRef,
    DebianSourceFileRef,
    MysqlRecipe,
    NginxRecipe,
    PostgresRecipe,
    RedisRecipe,
    RuntimePhpRecipe,
    SourceFileRef,
    load_all_recipes,
    load_recipe,
    validate_repo_references,
)
from openels.render import render_all
from openels.rpm_utils import (
    RpmRepoPackage,
    compare_rpm_evr,
    decompress_bounded,
    evaluate_rpm_license,
    format_el_immutable_tag,
    parse_almalinux_oval_xml,
    rpmvercmp,
)
from openels.sbom_vex import (
    _CONTAINER_DPKG_INSPECT_SCRIPT,
    build_gpl_source_manifest,
    build_rpm_copyleft_source_manifest,
    generate_openvex,
    merge_custom_spdx,
    parse_dpkg_inspection_tsv,
    parse_rpm_inspection_tsv,
)
from openels.verify_source import (
    _assert_allowed_response_url,
    _parse_single_primary_gpg_fingerprint,
    _request_with_safe_redirects,
    _safe_dest_path,
    archive_almalinux_copyleft_srpms,
    parse_dsc_metadata,
    parse_dsc_sha256_checksums,
    parse_inrelease_sha256,
    parse_sources_index_checksums,
)
from openels.watch import (
    ALLOWED_UBUNTU_SECURITY_HOSTS,
    AlmalinuxWatchResult,
    BaseImageUpdate,
    BaseWatchReport,
    DebianWatchResult,
    MysqlWatchResult,
    RuntimePhpWatchResult,
    WatchReport,
    _dla_sort_key,
    _get_with_retry,
    _parse_ubuntu_cve_release_status,
    _public_headers,
    apply_base_report,
    apply_watch_report,
    compare_deb_versions,
    format_debian_immutable_tag,
    format_mysql_immutable_tag,
    parse_debian_sources_stanza,
    watch_almalinux_recipe,
    watch_mysql_recipe,
)

ALLOWED_BASE_REPOS = {
    "docker.io/library/ubuntu",
    "docker.io/library/debian",
    "docker.io/library/almalinux",
}


def test_all_committed_recipes_validate(repo_root: Path) -> None:
    recipes = load_all_recipes(repo_root)
    assert len(recipes) >= 8
    types = {(r.product_type, r.series) for _, r in recipes}
    assert ("mysql", "8.0") in types
    assert ("runtime-php", "7.4") in types
    assert ("runtime-php", "8.0") in types
    assert ("runtime-php", "8.1") in types
    assert ("runtime-php", "8.2") in types
    assert ("nginx", "1.24") in types
    assert ("redis", "7.0") in types
    assert ("postgres", "13") in types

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
        # Must never expose overridable build ARGs that could drift from baked-in OCI labels
        for forbidden_arg in ("ARG UPSTREAM_COMMIT", "ARG DEBIAN_SNAPSHOT"):
            assert forbidden_arg not in content
        # Title/description must follow "OpenELS for PHP" ('Foo for PHP' allowlist)
        assert 'org.opencontainers.image.title="OpenELS for PHP ' in content
        assert not re.search(r'org\.opencontainers\.image\.title="PHP\b', content)
        assert "COPY --chmod=0755" in content
        assert "COPY --chmod=0644" in content
        # Any patch invocation must be non-interactive, zero-fuzz, and series-scoped
        if "patch -p1" in content:
            assert "patch -p1 --batch --forward --fuzz=0" in content
            assert "COPY --chmod=0644 common/patches/ " not in content
        # PEAR installer must be pinned by commit SHA + unconditional SHA-256 check OUTSIDE `if [ ! -f ... ]` (P1-1)
        assert re.search(
            r"https://raw\.githubusercontent\.com/pear/pearweb_phars/[0-9a-f]{40}/install-pear-nozlib\.phar",
            content,
        )
        assert re.search(
            r"fi;\s*\\\n\s*echo \"[0-9a-f]{64}  pear/install-pear-nozlib\.phar\" \| sha256sum -c -;",
            content,
        )
        assert '"pear_phar_sha256":"a71349da29f1a6e3f0792695b167e582375a93c70c0e9d35e7c4675697c5f039"' in content
        # Apache docroot must be 0755 (never world-writable 1777)
        if df.parent.name == "apache":
            assert "chmod 0755 /var/www/html" in content
            assert 'for dir in "$APACHE_LOCK_DIR" "$APACHE_RUN_DIR" "$APACHE_LOG_DIR" /var/www/html' not in content

    mysql_df = (repo_root / "images" / "mysql" / "8.0" / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APT_SNAPSHOT" not in mysql_df
    assert "ARG MYSQL_PKG_VERSION" not in mysql_df
    assert "COPY --chmod=0755 docker-entrypoint.sh" in mysql_df
    assert "COPY --chmod=0644 conf.d/99-openels-container.cnf" in mysql_df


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
    with pytest.raises(ValidationError, match="allowed hosts"):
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
    assert "justification" not in by_id["CVE-2026-99999"]
    assert "not-affected" in by_id["CVE-2026-99999"]["impact_statement"]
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
            evaluated_commit="f" * 40,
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
                evaluated_version="8.0.46-0ubuntu0.24.04.7",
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
                evaluated_commit="f" * 40,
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


def test_openvex_cli_rejects_mismatched_evaluated_version_commit_missing_series_and_bad_variant(
    repo_root: Path, tmp_path: Path
) -> None:
    parser = build_parser()
    syft_path = tmp_path / "syft.spdx.json"
    syft_path.write_text(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "SPDXID": "SPDXRef-DOCUMENT",
                "documentDescribes": ["SPDXRef-Image"],
                "packages": [],
                "relationships": [],
            }
        ),
        encoding="utf-8",
    )
    digest = "sha256:" + "a" * 64
    out_spdx = tmp_path / "out.spdx.json"
    out_vex = tmp_path / "out.openvex.json"

    # 1. MySQL watch report evaluated against newer .7 must be rejected for .6 recipe (P0-1)
    stale_mysql_report = tmp_path / "watch-mysql-ahead.json"
    stale_mysql_report.write_text(
        json.dumps(
            WatchReport(
                checked_at="2026-12-15T00:00:00Z",
                mysql=[
                    MysqlWatchResult(
                        recipe_path="recipes/mysql/8.0.yaml",
                        series="8.0",
                        current_version="8.0.46-0ubuntu0.24.04.6",
                        latest_version="8.0.46-0ubuntu0.24.04.7",
                        evaluated_version="8.0.46-0ubuntu0.24.04.7",
                        update_available=True,
                        component="main",
                        date_published="2026-12-16T00:00:00+00:00",
                        changelog_url="https://changelogs.ubuntu.com/changelogs/pool/main/m/mysql-8.0/mysql-8.0_8.0.46-0ubuntu0.24.04.7/changelog",
                        post_eol_cves=["CVE-2026-99999"],
                        verified_fixed_cves=["CVE-2026-99999"],
                    )
                ],
            ).model_dump()
        ),
        encoding="utf-8",
    )
    args = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/mysql/8.0.yaml"),
            "--image-ref",
            "ghcr.io/open-els/mysql-compat:8.0",
            "--image-digest",
            digest,
            "--syft-spdx",
            str(syft_path),
            "--watch-report",
            str(stale_mysql_report),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="does not match recipe package_version"):
        args.func(args)
    assert not out_spdx.exists() and not out_vex.exists()

    # 2. PHP watch report evaluated against newer HEAD commit must be rejected for pinned recipe (P0-1)
    php_recipe = load_recipe(repo_root / "recipes/runtime-php/8.1.yaml")
    assert isinstance(php_recipe, RuntimePhpRecipe)
    stale_php_report = tmp_path / "watch-php-ahead.json"
    stale_php_report.write_text(
        json.dumps(
            WatchReport(
                checked_at="2026-12-15T00:00:00Z",
                runtime_php=[
                    RuntimePhpWatchResult(
                        recipe_path="recipes/runtime-php/8.1.yaml",
                        series="8.1",
                        branch=php_recipe.upstream.branch,
                        current_commit=php_recipe.upstream.commit,
                        latest_commit="b" * 40,
                        evaluated_commit="b" * 40,
                        commit_date="2026-12-16T00:00:00Z",
                        patch_level="sec20261216",
                        update_available=True,
                        ancestor_status="ahead",
                        history_rewritten=False,
                        ghsa_ids=["GHSA-1111-2222-3333"],
                        verified_advisory_ids=["GHSA-1111-2222-3333"],
                    )
                ],
            ).model_dump()
        ),
        encoding="utf-8",
    )
    args_php = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            "ghcr.io/open-els/els-for-php:8.1-fpm",
            "--image-digest",
            digest,
            "--variant",
            "fpm",
            "--syft-spdx",
            str(syft_path),
            "--watch-report",
            str(stale_php_report),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="does not match recipe commit"):
        args_php.func(args_php)

    # 3. Watch report missing target series must fail closed (P2-5)
    empty_report = tmp_path / "watch-empty.json"
    empty_report.write_text(
        json.dumps(WatchReport(checked_at="2026-12-15T00:00:00Z").model_dump()),
        encoding="utf-8",
    )
    args_missing = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            "ghcr.io/open-els/els-for-php:8.1-fpm",
            "--image-digest",
            digest,
            "--variant",
            "fpm",
            "--syft-spdx",
            str(syft_path),
            "--watch-report",
            str(empty_report),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="contains no matching entry"):
        args_missing.func(args_missing)

    # 4. Invalid --variant rejected (P2-5)
    args_bad_var = parser.parse_args(
        [
            "sbom-vex",
            "--recipe",
            str(repo_root / "recipes/runtime-php/8.1.yaml"),
            "--image-ref",
            "ghcr.io/open-els/els-for-php:8.1-evil",
            "--image-digest",
            digest,
            "--variant",
            "evil",
            "--syft-spdx",
            str(syft_path),
            "--out-spdx",
            str(out_spdx),
            "--out-vex",
            str(out_vex),
        ]
    )
    with pytest.raises(ValueError, match="Invalid --variant"):
        args_bad_var.func(args_bad_var)


def test_same_day_php_commit_bumps_revision_and_preserves_file_mode(
    repo_root: Path, tmp_path: Path
) -> None:
    php_dir = tmp_path / "recipes" / "runtime-php"
    php_dir.mkdir(parents=True)
    src_recipe = repo_root / "recipes/runtime-php/8.1.yaml"
    target = php_dir / "8.1.yaml"
    target.write_text(src_recipe.read_text(encoding="utf-8"), encoding="utf-8")
    current = load_recipe(target)
    assert isinstance(current, RuntimePhpRecipe)

    # Same UTC day second upstream commit -> patch_level identical, revision MUST increment instead of resetting to 1
    same_day_report = WatchReport(
        checked_at="2026-12-15T00:00:00Z",
        runtime_php=[
            RuntimePhpWatchResult(
                recipe_path="recipes/runtime-php/8.1.yaml",
                series="8.1",
                branch=current.upstream.branch,
                current_commit=current.upstream.commit,
                latest_commit="e" * 40,
                evaluated_commit="e" * 40,
                commit_date=current.upstream.commit_date,
                patch_level=current.upstream.patch_level,
                update_available=True,
                ancestor_status="ahead",
                history_rewritten=False,
            )
        ],
    )
    updated = apply_watch_report(tmp_path, same_day_report)
    assert updated == [target]
    after = load_recipe(target)
    assert isinstance(after, RuntimePhpRecipe)
    assert after.revision == current.revision + 1
    assert after.tags.immutable_template.endswith(f"-r{current.revision + 1}")
    assert after.tags.immutable_template != current.tags.immutable_template
    # Atomic write preserves 0644 mode (not 0600 from mkstemp)
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    # Re-applying the same stale report must fail closed (P2-3)
    with pytest.raises(ValueError, match="Stale watch report"):
        apply_watch_report(tmp_path, same_day_report)


def test_mysql_eol_baseline_exact_header_avoids_version_prefix_collision(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/mysql/8.0.yaml")
    assert isinstance(recipe, MysqlRecipe)

    # Changelog has .20 at top (prefix-matching .2!) and exact .2 baseline below
    fake_changelog = (
        "mysql-8.0 (8.0.46-0ubuntu0.24.04.20) noble-security; urgency=medium\n\n"
        "  * SECURITY UPDATE: fix CVE-2026-88888 via debian/patches/CVE-2026-88888.patch\n\n"
        " -- Ubuntu Security Team <security@ubuntu.com>  Mon, 15 Dec 2026 12:00:00 +0000\n\n"
        "mysql-8.0 (8.0.46-0ubuntu0.24.04.2) noble-security; urgency=medium\n\n"
        "  * Pre-EOL baseline CVE-2025-00001\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "changelogs.ubuntu.com":
            return httpx.Response(200, text=fake_changelog)
        if request.url.host == "ubuntu.com":
            return httpx.Response(
                200,
                json={
                    "priority": "high",
                    "notices": [{"id": "USN-9999-1"}],
                    "packages": [
                        {
                            "name": "mysql-8.0",
                            "statuses": [
                                {
                                    "release_codename": "noble",
                                    "status": "released",
                                    "description": "8.0.46-0ubuntu0.24.04.6",
                                }
                            ],
                        }
                    ],
                },
            )
        raise AssertionError(f"Unexpected URL: {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = watch_mysql_recipe(
        client, "recipes/mysql/8.0.yaml", recipe, cross_check_limit=10, pinned_only=True
    )
    assert res.evaluated_version == recipe.upstream.package_version
    assert res.post_eol_cves == ["CVE-2026-88888"]
    assert res.verified_fixed_cves == ["CVE-2026-88888"]
    assert res.security_patches == ["CVE-2026-88888.patch"]


def test_models_hardening_base_repo_allowlist_label_injection_org_clause4_and_redirect_check(
    repo_root: Path, tmp_path: Path
) -> None:
    raw_mysql = yaml.safe_load((repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"))
    raw_php = yaml.safe_load((repo_root / "recipes/runtime-php/8.1.yaml").read_text(encoding="utf-8"))

    # 1. Untrusted base image repo rejected directly in Pydantic schema (enforced by openels validate)
    bad_base = copy.deepcopy(raw_mysql)
    bad_base["base_image"]["repository"] = "docker.io/evil/ubuntu"
    with pytest.raises(ValidationError, match="allowed official base image repos"):
        RECIPE_ADAPTER.validate_python(bad_base)

    # 2. Dockerfile LABEL injection via provider/maintenance_note rejected (P2-2)
    bad_provider = copy.deepcopy(raw_mysql)
    bad_provider["upstream"]["provider"] = 'Ubuntu"\nRUN curl evil.example'
    with pytest.raises(ValidationError, match="single-line text"):
        RECIPE_ADAPTER.validate_python(bad_provider)

    # 3. Missing eol_baseline_version rejected (no implicit 8.0 default, P2-8)
    missing_baseline = copy.deepcopy(raw_mysql)
    del missing_baseline["upstream"]["eol_baseline_version"]
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(missing_baseline)

    # 4. PHP Clause 4 checks org as well as image_repo (P2-8)
    bad_org = copy.deepcopy(raw_php)
    bad_org["org"] = "php-community"
    with pytest.raises(ValidationError, match="PHP License 3.01 Clause 4"):
        RECIPE_ADAPTER.validate_python(bad_org)

    # 5. Stale BaseWatchReport rejected by apply_base_report (P2-3)
    mysql_dir = tmp_path / "recipes" / "mysql"
    mysql_dir.mkdir(parents=True)
    (mysql_dir / "8.0.yaml").write_text(
        (repo_root / "recipes/mysql/8.0.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    stale_base = BaseWatchReport(
        checked_at="2026-12-15T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/mysql/8.0.yaml",
                repository="docker.io/library/ubuntu",
                tag="24.04",
                current_digest="sha256:" + "0" * 64,
                latest_digest="sha256:" + "1" * 64,
                current_snapshot="20261214T120000Z",
                proposed_snapshot="20261215T120000Z",
                update_available=True,
            )
        ],
    )
    with pytest.raises(ValueError, match="Stale or mismatched BaseWatchReport"):
        apply_base_report(tmp_path, stale_base)

    # 6. Redirect host/scheme re-verification rejects untrusted final URL (P2-1)
    bad_resp = httpx.Response(200, request=httpx.Request("GET", "http://archive.ubuntu.com/file"))
    with pytest.raises(ValueError, match="Disallowed redirect target"):
        _assert_allowed_response_url(bad_resp)
    bad_host = httpx.Response(200, request=httpx.Request("GET", "https://evil.example/file"))
    with pytest.raises(ValueError, match="Disallowed redirect target"):
        _assert_allowed_response_url(bad_host)

    # 7. Debian GPL manifest includes both debian and debian-security snapshot pool URLs (P2-6)
    php_recipe = load_recipe(repo_root / "recipes/runtime-php/8.1.yaml")
    manifest = build_gpl_source_manifest(
        recipe=php_recipe,
        recipe_rel_path="recipes/runtime-php/8.1.yaml",
        image_ref="ghcr.io/open-els/els-for-php:8.1-cli",
        image_digest="sha256:" + "a" * 64,
        packages=parse_dpkg_inspection_tsv("libc6:amd64\tglibc\t2.36-9+deb12u9\t2.36-9+deb12u9\t1\n"),
    )
    urls = manifest["gpl_lgpl_source_packages"][0]["snapshot_pool_urls"]
    assert any("archive/debian/" in u for u in urls)
    assert any("archive/debian-security/" in u for u in urls)

    # 8. Launchpad librarian redirect host is explicitly permitted (Stage 2A fix)
    lp_lib_resp = httpx.Response(
        200, request=httpx.Request("GET", "https://launchpadlibrarian.net/123456/nginx_1.24.0.orig.tar.gz")
    )
    _assert_allowed_response_url(lp_lib_resp)


def test_stage2a_nginx_and_redis_rendered_dockerfiles_and_legal_gates(
    repo_root: Path, tmp_path: Path
) -> None:
    nginx_df = (repo_root / "images" / "nginx" / "1.24" / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APT_SNAPSHOT" not in nginx_df
    assert "ARG NGINX_PKG_VERSION" not in nginx_df
    assert "COPY --chmod=0644 common/openels-guard.sh /usr/local/lib/openels/openels-guard.sh" in nginx_df
    assert "COPY --chmod=0755 nginx/1.24/docker-entrypoint.sh /docker-entrypoint.sh" in nginx_df
    assert "org.openels.security.pqc-note=" in nginx_df
    assert "gosu" not in nginx_df

    redis_df = (repo_root / "images" / "redis" / "7.0" / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APT_SNAPSHOT" not in redis_df
    assert "ARG REDIS_PKG_VERSION" not in redis_df
    assert "COPY --chmod=0644 common/openels-guard.sh /usr/local/lib/openels/openels-guard.sh" in redis_df
    assert "COPY --chmod=0755 redis/7.0/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh" in redis_df
    assert "/usr/share/doc/redis-server/copyright" in redis_df
    assert "/usr/share/doc/openels/LICENSE.REDIS-BSD3" in redis_df
    assert 'org.openels.upstream.lts-tier="best_effort"' in redis_df
    assert "BSD-3-Clause" in redis_df
    assert "setpriv --reuid=999 --regid=999" in redis_df
    redis_code_lines = [ln for ln in redis_df.splitlines() if not ln.lstrip().startswith("#")]
    assert not any("gosu" in ln for ln in redis_code_lines)

    # Nginx schema guardrails
    raw_nginx = yaml.safe_load((repo_root / "recipes/nginx/1.24.yaml").read_text(encoding="utf-8"))
    bad_ng_comp = copy.deepcopy(raw_nginx)
    bad_ng_comp["upstream"]["component"] = "universe"
    with pytest.raises(ValidationError, match="main"):
        RECIPE_ADAPTER.validate_python(bad_ng_comp)

    bad_ng_base = copy.deepcopy(raw_nginx)
    bad_ng_base["base_image"]["repository"] = "docker.io/library/debian"
    with pytest.raises(ValidationError, match="ubuntu"):
        RECIPE_ADAPTER.validate_python(bad_ng_base)

    # Redis schema guardrails (strict BSD-3-Clause, best_effort tier, pinned SHA-256)
    raw_redis = yaml.safe_load((repo_root / "recipes/redis/7.0.yaml").read_text(encoding="utf-8"))
    for forbidden_lic in ("RSALv2", "SSPLv1", "AGPL-3.0-only"):
        bad_lic = copy.deepcopy(raw_redis)
        bad_lic["licensing"]["primary_license"] = forbidden_lic
        with pytest.raises(ValidationError):
            RECIPE_ADAPTER.validate_python(bad_lic)

    bad_tier = copy.deepcopy(raw_redis)
    bad_tier["upstream"]["lts_support_tier"] = "commercial"
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bad_tier)

    bad_sha = copy.deepcopy(raw_redis)
    bad_sha["upstream"]["source_files"][0]["sha256"] = "not-a-sha"
    with pytest.raises(ValidationError):
        RECIPE_ADAPTER.validate_python(bad_sha)

    bad_red_base = copy.deepcopy(raw_redis)
    bad_red_base["base_image"]["repository"] = "docker.io/library/ubuntu"
    with pytest.raises(ValidationError, match="(?i)debian"):
        RECIPE_ADAPTER.validate_python(bad_red_base)

    with pytest.raises(ValidationError, match="allowed hosts"):
        DebianSourceFileRef(
            filename="redis_7.0.15.orig.tar.gz",
            url="https://evil.example.com/redis_7.0.15.orig.tar.gz",
            sha256="a" * 64,
        )

    # Guard library must exist for nginx & redis recipes
    nginx_recipe = load_recipe(repo_root / "recipes/nginx/1.24.yaml")
    redis_recipe = load_recipe(repo_root / "recipes/redis/7.0.yaml")
    assert isinstance(nginx_recipe, NginxRecipe)
    assert isinstance(redis_recipe, RedisRecipe)
    with pytest.raises(FileNotFoundError, match="openels-guard.sh"):
        validate_repo_references(tmp_path, nginx_recipe)
    with pytest.raises(FileNotFoundError, match="openels-guard.sh"):
        validate_repo_references(tmp_path, redis_recipe)


def test_stage2a_formatters_debian_parser_sbom_and_base_apply(
    repo_root: Path, tmp_path: Path
) -> None:
    assert format_mysql_immutable_tag("1.24.0-2ubuntu7.23", 1) == "1.24.0-2ubuntu7.23-r1"
    assert format_debian_immutable_tag("5:7.0.15-1~deb12u10", 1) == "7.0.15-deb12u10-r1"
    assert format_debian_immutable_tag("5:7.0.15-1~deb12u10", 2) == "7.0.15-deb12u10-r2"

    sample_deb_sources = (
        "Package: redis\n"
        "Version: 5:7.0.15-1~deb12u9\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'1' * 64} 1234 redis_7.0.15-1~deb12u9.dsc\n\n"
        "Package: redis\n"
        "Version: 5:7.0.15-1~deb12u10\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'2' * 64} 2345 redis_7.0.15-1~deb12u10.dsc\n"
        f" {'3' * 64} 99999 redis_7.0.15.orig.tar.gz\n"
    )
    parsed = parse_debian_sources_stanza(sample_deb_sources, "redis", snapshot_ts="20261215T120000Z")
    assert parsed is not None
    ver, refs = parsed
    assert ver == "5:7.0.15-1~deb12u10"
    assert len(refs) == 2
    assert refs[0].url.startswith("https://snapshot.debian.org/archive/debian-security/20261215T120000Z/")

    # SPDX / OpenVEX / GPL manifest for Nginx & Redis
    digest = "sha256:" + "d" * 64
    base_spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "documentDescribes": ["SPDXRef-Image"],
        "packages": [],
        "relationships": [],
    }
    nginx_recipe = load_recipe(repo_root / "recipes/nginx/1.24.yaml")
    redis_recipe = load_recipe(repo_root / "recipes/redis/7.0.yaml")
    assert isinstance(nginx_recipe, NginxRecipe)
    assert isinstance(redis_recipe, RedisRecipe)

    ng_spdx = merge_custom_spdx(
        syft_spdx=base_spdx,
        recipe=nginx_recipe,
        image_ref="ghcr.io/open-els/nginx-compat:1.24",
        image_digest=digest,
    )
    assert len(ng_spdx["annotations"]) == 1
    assert "nginx=1.24.0-2ubuntu7.23" in ng_spdx["annotations"][0]["comment"]
    ng_vex = generate_openvex(
        recipe=nginx_recipe,
        image_ref="ghcr.io/open-els/nginx-compat:1.24",
        image_digest=digest,
        vuln_ids=["CVE-2026-00001"],
        verified_fixed_ids={"CVE-2026-00001"},
    )
    assert ng_vex["statements"][0]["products"][0]["subcomponents"][0]["@id"].startswith("pkg:deb/ubuntu/nginx@")

    rd_spdx = merge_custom_spdx(
        syft_spdx=base_spdx,
        recipe=redis_recipe,
        image_ref="ghcr.io/open-els/redis-compat:7.0",
        image_digest=digest,
    )
    assert len(rd_spdx["annotations"]) == 1
    assert "redis=5:7.0.15-1~deb12u10" in rd_spdx["annotations"][0]["comment"]
    rd_vex = generate_openvex(
        recipe=redis_recipe,
        image_ref="ghcr.io/open-els/redis-compat:7.0",
        image_digest=digest,
        vuln_ids=["CVE-2026-00002"],
        verified_fixed_ids={"CVE-2026-00002"},
    )
    assert "debian-bookworm-security" in rd_vex["statements"][0]["products"][0]["subcomponents"][0]["@id"]

    rd_manifest = build_gpl_source_manifest(
        recipe=redis_recipe,
        recipe_rel_path="recipes/redis/7.0.yaml",
        image_ref="ghcr.io/open-els/redis-compat:7.0",
        image_digest=digest,
        packages=parse_dpkg_inspection_tsv("libc6:amd64\tglibc\t2.36-9+deb12u9\t2.36-9+deb12u9\t1\n"),
    )
    assert any("debian-security" in u for u in rd_manifest["gpl_lgpl_source_packages"][0]["snapshot_pool_urls"])

    # apply_base_report & apply_watch_report on Nginx and Redis
    for subdir, fname in (("nginx", "1.24.yaml"), ("redis", "7.0.yaml")):
        d = tmp_path / "recipes" / subdir
        d.mkdir(parents=True)
        (d / fname).write_text((repo_root / "recipes" / subdir / fname).read_text(encoding="utf-8"), encoding="utf-8")

    base_report = BaseWatchReport(
        checked_at="2026-12-16T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/nginx/1.24.yaml",
                repository=nginx_recipe.base_image.repository,
                tag=nginx_recipe.base_image.tag,
                current_digest=nginx_recipe.base_image.digest,
                latest_digest="sha256:" + "e" * 64,
                current_snapshot=nginx_recipe.base_image.apt_snapshot,
                proposed_snapshot="20261216T000000Z",
                update_available=True,
            ),
            BaseImageUpdate(
                recipe_path="recipes/redis/7.0.yaml",
                repository=redis_recipe.base_image.repository,
                tag=redis_recipe.base_image.tag,
                current_digest=redis_recipe.base_image.digest,
                latest_digest="sha256:" + "f" * 64,
                current_snapshot=redis_recipe.base_image.apt_snapshot,
                proposed_snapshot="20261216T000000Z",
                update_available=True,
            ),
        ],
    )
    updated_base = apply_base_report(tmp_path, base_report)
    assert len(updated_base) == 2
    ng_after = load_recipe(tmp_path / "recipes/nginx/1.24.yaml")
    rd_after = load_recipe(tmp_path / "recipes/redis/7.0.yaml")
    assert isinstance(ng_after, NginxRecipe)
    assert ng_after.revision == nginx_recipe.revision + 1
    assert ng_after.tags.immutable == format_mysql_immutable_tag(
        nginx_recipe.upstream.package_version, nginx_recipe.revision + 1
    )
    assert isinstance(rd_after, RedisRecipe)
    assert rd_after.revision == redis_recipe.revision + 1
    assert rd_after.tags.immutable == format_debian_immutable_tag(
        redis_recipe.upstream.package_version, redis_recipe.revision + 1
    )
    assert stat.S_IMODE((tmp_path / "recipes/redis/7.0.yaml").stat().st_mode) == 0o644

    # Forward watch update for Redis (relative to current version)
    next_redis_ver = f"{redis_recipe.upstream.package_version}9"
    next_dsc = f"redis_{next_redis_ver.split(':', 1)[-1]}.dsc"
    next_deb = f"redis_{next_redis_ver.split(':', 1)[-1]}.debian.tar.xz"
    rd_watch = WatchReport(
        checked_at="2026-12-16T01:00:00Z",
        redis=[
            DebianWatchResult(
                recipe_path="recipes/redis/7.0.yaml",
                series=redis_recipe.series,
                suite=redis_recipe.upstream.suite,
                component="main",
                current_version=redis_recipe.upstream.package_version,
                latest_version=next_redis_ver,
                evaluated_version=next_redis_ver,
                update_available=True,
                source_files=[
                    DebianSourceFileRef(
                        filename=next_dsc,
                        url=f"https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/r/redis/{next_dsc}",
                        sha256="a" * 64,
                    ),
                    DebianSourceFileRef(
                        filename="redis_7.0.15.orig.tar.gz",
                        url="https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/r/redis/redis_7.0.15.orig.tar.gz",
                        sha256="b" * 64,
                    ),
                    DebianSourceFileRef(
                        filename=next_deb,
                        url=f"https://snapshot.debian.org/archive/debian-security/20261216T000000Z/pool/updates/main/r/redis/{next_deb}",
                        sha256="c" * 64,
                    ),
                ],
                recent_dlas=["DLA-4794-1", "DLA-4899-1"],
            )
        ],
    )
    updated_rd = apply_watch_report(tmp_path, rd_watch, apt_snapshot="20261216T000000Z")
    assert len(updated_rd) == 1
    rd_w_after = load_recipe(tmp_path / "recipes/redis/7.0.yaml")
    assert isinstance(rd_w_after, RedisRecipe)
    assert rd_w_after.revision == 1
    assert rd_w_after.tags.immutable == format_debian_immutable_tag(next_redis_ver, 1)


def test_pi_review_hardening_urls_hop_redirects_cross_series_dla_and_legal_docs(
    repo_root: Path, tmp_path: Path
) -> None:
    # 1. Port smuggling & userinfo blocked in URL models and response URL checks
    with pytest.raises(ValidationError, match="port 443"):
        SourceFileRef(
            filename="nginx_1.24.0.orig.tar.gz",
            url="https://launchpad.net:8443/ubuntu/nginx_1.24.0.orig.tar.gz",
        )
    with pytest.raises(ValidationError, match="userinfo"):
        DebianSourceFileRef(
            filename="redis_7.0.15.orig.tar.gz",
            url="https://user:pass@snapshot.debian.org/redis_7.0.15.orig.tar.gz",
            sha256="a" * 64,
        )

    # 2. Hop-by-hop redirect validation rejects intermediate untrusted host even if final host is allowed
    def hop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "launchpad.net":
            return httpx.Response(302, headers={"location": "https://evil.example/bounce"})
        raise AssertionError(f"Should never have requested intermediate untrusted host: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(hop_handler)) as c:
        with pytest.raises(ValueError, match="not in allowed hosts"):
            _request_with_safe_redirects(
                c,
                "HEAD",
                "https://launchpad.net/ubuntu/file.dsc",
                frozenset({"launchpad.net", "launchpadlibrarian.net"}),
            )

    # 3. _get_with_retry rejects cross-host redirect outside per-call allowlist
    def watch_redir_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "ubuntu.com":
            return httpx.Response(302, headers={"location": "https://169.254.169.254/latest/meta-data"})
        raise AssertionError(f"SSRF hop must never be requested: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(watch_redir_handler)) as c:
        with pytest.raises(ValueError, match="not in allowed hosts"):
            _get_with_retry(
                c,
                "https://ubuntu.com/security/cves/CVE-2026-00001.json",
                allowed_hosts=ALLOWED_UBUNTU_SECURITY_HOSTS,
            )

    # 4. Cross-series & codename/suite mismatch blocked by Pydantic validators
    raw_nginx = yaml.safe_load((repo_root / "recipes/nginx/1.24.yaml").read_text(encoding="utf-8"))
    bad_ng_series = copy.deepcopy(raw_nginx)
    bad_ng_series["upstream"]["package_version"] = "1.26.0-1ubuntu1"
    with pytest.raises(ValidationError, match="must belong to series"):
        RECIPE_ADAPTER.validate_python(bad_ng_series)

    bad_ng_tag = copy.deepcopy(raw_nginx)
    bad_ng_tag["base_image"]["tag"] = "22.04"
    with pytest.raises(ValidationError, match="conflicts with upstream.series"):
        RECIPE_ADAPTER.validate_python(bad_ng_tag)

    raw_redis = yaml.safe_load((repo_root / "recipes/redis/7.0.yaml").read_text(encoding="utf-8"))
    bad_rd_series = copy.deepcopy(raw_redis)
    bad_rd_series["upstream"]["package_version"] = "5:7.2.0-1~deb12u1"
    with pytest.raises(ValidationError, match="must belong to series"):
        RECIPE_ADAPTER.validate_python(bad_rd_series)

    bad_rd_suite = copy.deepcopy(raw_redis)
    bad_rd_suite["base_image"]["tag"] = "trixie-slim"
    with pytest.raises(ValidationError, match="conflicts with upstream.suite"):
        RECIPE_ADAPTER.validate_python(bad_rd_suite)

    # 5. parse_debian_sources_stanza with series_prefix ignores cross-series stanzas
    mixed_sources = (
        "Package: redis\n"
        "Version: 5:7.2.1-1~deb12u1\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'9' * 64} 1234 redis_7.2.1-1~deb12u1.dsc\n\n"
        "Package: redis\n"
        "Version: 5:7.0.15-1~deb12u10\n"
        "Directory: pool/updates/main/r/redis\n"
        "Checksums-Sha256:\n"
        f" {'2' * 64} 2345 redis_7.0.15-1~deb12u10.dsc\n"
    )
    filtered = parse_debian_sources_stanza(mixed_sources, "redis", series_prefix="7.0")
    assert filtered is not None and filtered[0] == "5:7.0.15-1~deb12u10"

    # 6. Numeric DLA sorting puts DLA-999-1 before DLA-4682-1
    dlas = ["DLA-4682-1", "DLA-999-1", "DLA-4682-2", "DLA-1000-1"]
    assert sorted(dlas, key=_dla_sort_key) == ["DLA-999-1", "DLA-1000-1", "DLA-4682-1", "DLA-4682-2"]

    # 7. Duplicate recipe_path in WatchReport rejected before any file write
    dup_item = DebianWatchResult(
        recipe_path="recipes/redis/7.0.yaml",
        series="7.0",
        suite="bookworm-security",
        component="main",
        current_version="5:7.0.15-1~deb12u10",
        latest_version="5:7.0.15-1~deb12u10",
        evaluated_version="5:7.0.15-1~deb12u10",
        update_available=False,
    )
    with pytest.raises(ValueError, match="Duplicate recipe_path"):
        apply_watch_report(tmp_path, WatchReport(checked_at="2026-12-16T00:00:00Z", redis=[dup_item, dup_item]))

    # 8. validate_repo_references enforces Nginx/Redis legal documents presence
    (tmp_path / "images" / "common").mkdir(parents=True)
    (tmp_path / "images" / "common" / "openels-guard.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    nginx_recipe = load_recipe(repo_root / "recipes/nginx/1.24.yaml")
    redis_recipe = load_recipe(repo_root / "recipes/redis/7.0.yaml")
    with pytest.raises(FileNotFoundError, match="Nginx legal document"):
        validate_repo_references(tmp_path, nginx_recipe)
    with pytest.raises(FileNotFoundError, match="Redis legal document"):
        validate_repo_references(tmp_path, redis_recipe)


def test_bilingual_website_integrity_and_ssot_doc_consistency(repo_root: Path) -> None:
    pub = repo_root / "website" / "public"
    en_html = (pub / "index.html").read_text(encoding="utf-8")
    zh_html = (pub / "zh" / "index.html").read_text(encoding="utf-8")
    data_js = (pub / "assets" / "openels-data.js").read_text(encoding="utf-8")

    # 1. Rendered openels-data.js stays synchronized with catalog.json & recipes
    assert data_js.startswith("// AUTO-GENERATED BY `openels render`")
    prefix = "window.OPENELS_DATA = "
    idx = data_js.index(prefix)
    payload_str = data_js[idx + len(prefix) :].strip().rstrip(";")
    site_data = json.loads(payload_str)
    catalog = json.loads((pub / "api" / "v1" / "catalog.json").read_text(encoding="utf-8"))
    assert site_data["totalSeries"] == len(catalog["stacks"]) == 8
    # All 9 static API endpoints (catalog + 8 stacks, including PHP 8.0 and 8.2) exposed in apiEndpoints (P2-8)
    ep_paths = {ep["path"] for ep in site_data["apiEndpoints"]}
    assert "/api/v1/runtime/8.0.json" in ep_paths
    assert "/api/v1/runtime/8.2.json" in ep_paths
    assert len(ep_paths) == 9
    assert {s["repository"] for s in site_data["stacks"]} == {
        s["repository"] for s in catalog["stacks"]
    }

    # 2. Zero prototype leftovers, valid reciprocal hreflang, JSON-LD, and existing local assets
    forbidden_prototype_tokens = (
        "01-oil-story",
        "All 6 Versions",
        "全部 6 款",
        "Design Gallery",
        "设计总览",
    )
    for page_label, html, base_dir, expected_canonical in [
        ("EN", en_html, pub, "https://openels.org/"),
        ("ZH", zh_html, pub / "zh", "https://openels.org/zh/"),
    ]:
        for tok in forbidden_prototype_tokens:
            assert tok not in html, f"{page_label} page still contains prototype token: {tok!r}"
        assert f'<link rel="canonical" href="{expected_canonical}" />' in html
        assert 'hreflang="en" href="https://openels.org/"' in html
        assert 'hreflang="zh-CN" href="https://openels.org/zh/"' in html
        assert 'hreflang="x-default" href="https://openels.org/"' in html

        # Parse embedded Schema.org JSON-LD
        ld_matches = re.findall(
            r'<script type="application/ld\+json">(.*?)</script>', html, flags=re.DOTALL
        )
        assert len(ld_matches) == 1, f"{page_label} page must embed exactly one JSON-LD block"
        ld_obj = json.loads(ld_matches[0])
        assert ld_obj["@context"] == "https://schema.org"

        # Every local assets/* reference must resolve to a real file
        for ref in re.findall(r'(?:src|href)="(\.{1,2}/assets/[^"]+)"', html):
            resolved = (base_dir / ref).resolve()
            assert resolved.is_file(), f"{page_label} missing local asset: {ref} -> {resolved}"

    # 3. Static hosting essentials
    robots = (pub / "robots.txt").read_text(encoding="utf-8")
    assert "Sitemap: https://openels.org/sitemap.xml" in robots
    sitemap = (pub / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://openels.org/" in sitemap and "https://openels.org/zh/" in sitemap
    headers = (pub / "_headers").read_text(encoding="utf-8")
    assert "X-Content-Type-Options: nosniff" in headers
    assert "Access-Control-Allow-Origin: *" in headers
    assert (pub / "404.html").is_file()

    # 4. SSoT documentation consistency across legal, phase2-4 roadmap, and optional local baseline
    legal_md = (repo_root / "docs" / "LEGAL_AND_COMPLIANCE.md").read_text(encoding="utf-8")
    phase2_md = (repo_root / "docs" / "PHASE2_4_MULTI_ELS_PLAN.md").read_text(encoding="utf-8")
    assert "ghcr.io/open-els/els-for-php" in legal_md
    assert "OpenELS for PHP" in legal_md
    assert "images/mysql/8.0/SOURCE-OFFER.txt" in legal_md
    assert "images/runtime-php/common/SOURCE-OFFER.txt" in legal_md
    assert "PHASE2_4_MULTI_ELS_PLAN.md" in legal_md
    assert "LEGAL_AND_COMPLIANCE.md" in phase2_md
    # Never leak local workstation paths into public docs
    assert "/home/" not in phase2_md and "/home/" not in legal_md

    phase01_path = repo_root / "OPENELS_ARCHITECTURE_AND_PHASE0_1_PLAN.md"
    if phase01_path.is_file():
        phase01_md = phase01_path.read_text(encoding="utf-8")
        assert "Superseded" in phase01_md
        assert "docs/LEGAL_AND_COMPLIANCE.md" in phase01_md
        assert "docs/PHASE2_4_MULTI_ELS_PLAN.md" in phase01_md


def test_rpmvercmp_and_evr_semantics() -> None:
    # Standard numeric vs lexical ordering (11.el9_9 > 2.el9_9!)
    assert compare_rpm_evr("0:13.23-11.el9_9", "0:13.23-2.el9_9") == 1
    assert compare_rpm_evr("0:13.23-11.el9_9", "0:13.23-11.el9_9") == 0
    assert compare_rpm_evr("0:13.23-6.el9_8", "0:13.23-11.el9_9") == -1
    # Epoch precedence
    assert compare_rpm_evr("1:1.0-1.el9", "0:99.0-99.el9") == 1
    assert compare_rpm_evr("13.23-11.el9_9", "0:13.23-11.el9_9") == 0
    # Tilde (~) sorts strictly before EOS; caret (^) sorts after EOS and before any char
    assert rpmvercmp("13.23~rc1", "13.23") == -1
    assert rpmvercmp("13.23", "13.23^git20261201") == -1
    assert rpmvercmp("13.23^git20261201", "13.23.1") == -1
    # Leading zeros & numeric > alpha
    assert rpmvercmp("001", "1") == 0
    assert rpmvercmp("1", "a") == 1
    # Immutable tag formatting
    assert format_el_immutable_tag("0:13.23-11.el9_9", 1) == "13.23-11.el9_9-r1"
    assert format_el_immutable_tag("2:6.2.24-2.el9_9", 2) == "2.6.2.24-2.el9_9-r2"


def test_spdx_fedora_license_expression_ast_parser() -> None:
    # Critical regression: SPDX '-or-later' must NEVER be tokenized as boolean OR!
    r_glibc = evaluate_rpm_license(
        "LGPL-2.1-or-later AND BSD-3-Clause AND LGPL-2.1-or-later WITH GCC-exception-2.0 AND MIT"
    )
    assert r_glibc.requires_copyleft is True
    assert r_glibc.parse_error is None

    r_ca = evaluate_rpm_license("MIT AND GPL-2.0-or-later")
    assert r_ca.requires_copyleft is True

    # Genuine dual-licensed OR with permissive alternative (e.g. Perl, libcap)
    r_perl = evaluate_rpm_license("GPL+ or Artistic")
    assert r_perl.requires_copyleft is False
    assert r_perl.contains_any_copyleft is True

    r_libcap = evaluate_rpm_license("BSD or GPLv2")
    assert r_libcap.requires_copyleft is False
    assert r_libcap.contains_any_copyleft is True

    # OR where BOTH branches are Copyleft still requires Copyleft
    r_unistring = evaluate_rpm_license("GPLv2+ or LGPLv3+")
    assert r_unistring.requires_copyleft is True

    # AND binds tighter than OR, plus parenthesized dual-license AND mandatory MPLv2.0
    r_ssl_pm = evaluate_rpm_license("(GPL+ or Artistic) and MPLv2.0")
    assert r_ssl_pm.requires_copyleft is True

    # SPDX 2.x '+' suffixes, GFDL '-no-invariants-or-later', and case-insensitive 'with' exceptions
    for copyleft_expr in (
        "GPL-2.0+",
        "LGPL-2.1+",
        "GFDL-1.3-no-invariants-or-later",
        "LGPL-2.1-or-later with GCC-exception-2.0",
    ):
        res = evaluate_rpm_license(copyleft_expr)
        assert res.requires_copyleft is True, f"Expected copyleft for {copyleft_expr!r}, got {res}"
        assert res.parse_error is None

    # Real AlmaLinux dbus expression: '(GPLv2+ or AFL) and GPLv2+' -> copyleft with zero warnings
    r_dbus = evaluate_rpm_license("(GPLv2+ or AFL) and GPLv2+")
    assert r_dbus.requires_copyleft is True
    assert r_dbus.parse_error is None

    # Purely permissive licenses (including legacy Fedora 'BSD with advertising' and AFL)
    for perm in (
        "PostgreSQL",
        "Apache-2.0",
        "AFL-2.1",
        "MIT",
        "BSD",
        "BSD with advertising",
        "Public Domain",
        "Python",
        "zlib and Boost",
    ):
        res = evaluate_rpm_license(perm)
        assert res.requires_copyleft is False, f"Expected permissive for {perm!r}, got {res}"
        assert res.parse_error is None

    # Unrecognized / unknown atoms MUST fail closed as copyleft (P1-1)
    for unknown in ("CustomUnknown-1.0", "MIT AND MysteryLicense-2.0"):
        res = evaluate_rpm_license(unknown)
        assert res.requires_copyleft is True, f"Unrecognized atom must fail closed: {unknown!r}"
        assert res.parse_error is not None and "unrecognized license atom" in res.parse_error.lower()

    # Malformed or empty expressions must fail closed (requires_copyleft=True)
    for bad in ("", "   ", "(GPLv2 and", "MIT AND"):
        res = evaluate_rpm_license(bad)
        assert res.requires_copyleft is True
        assert res.parse_error is not None


def test_almalinux_oval_and_errata_cross_stream_isolation_and_openvex(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/postgres/13.yaml")
    assert isinstance(recipe, PostgresRecipe)

    # Errata feed contains:
    #  1) Non-modular PG 13 ALSA-2026:106276 (CVE-2026-6460 verified in OVAL, CVE-2026-99991 errata-only!)
    #  2) Modular PG 15 ALSA-2026:105231 (MUST NOT bleed into PG 13!)
    #  3) Pre-EOL baseline ALSA-2026:0491 (0:13.23-1.el9_7 == eol_baseline_evr, MUST be excluded!)
    fake_errata = {
        "schema_version": 1,
        "data": [
            {
                "id": "ALSA-2026:0491",
                "type": "security",
                "references": [{"type": "cve", "id": "CVE-2025-12817"}],
                "packages": [
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "1.el9_7", "arch": "x86_64", "module": None},
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "1.el9_7", "arch": "aarch64", "module": None},
                ],
            },
            {
                "id": "ALSA-2026:105231",
                "type": "security",
                "references": [{"type": "cve", "id": "CVE-2026-55555"}],
                "packages": [
                    {"name": "postgresql-server", "epoch": "0", "version": "15.20", "release": "1.module_el9.9.0+379+ba2165e5", "arch": "x86_64", "module": "postgresql:15:90500"},
                    {"name": "postgresql-server", "epoch": "0", "version": "15.20", "release": "1.module_el9.9.0+379+ba2165e5", "arch": "aarch64", "module": "postgresql:15:90500"},
                ],
            },
            {
                "id": "ALSA-2026:106276",
                "type": "security",
                "references": [
                    {"type": "cve", "id": "CVE-2026-6460"},
                    {"type": "cve", "id": "CVE-2026-99991"},
                ],
                "packages": [
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "11.el9_9", "arch": "x86_64", "module": None},
                    {"name": "postgresql-server", "epoch": "0", "version": "13.23", "release": "11.el9_9", "arch": "aarch64", "module": None},
                ],
            },
        ],
    }

    fake_oval = b"""<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
  <definitions>
    <definition id="oval:org.almalinux.alsa:def:2026106276" version="1" class="patch">
      <metadata>
        <title>ALSA-2026:106276: postgresql security update (Important)</title>
        <reference ref_id="CVE-2026-6460" source="CVE"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:1"/>
        <criterion test_ref="oval:t:neg" negate="true"/>
      </criteria>
    </definition>
    <definition id="oval:org.almalinux.alsa:def:202610627602" version="1" class="patch">
      <metadata>
        <title>ALSA-2026:106276: postgresql duplicate definition merge check</title>
        <reference ref_id="CVE-2026-6461" source="CVE"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:1"/>
      </criteria>
    </definition>
    <definition id="oval:org.almalinux.alsa:def:2026105231" version="1" class="patch">
      <metadata>
        <title>ALSA-2026:105231: postgresql:15 security update (Important)</title>
        <reference ref_id="CVE-2026-55555" source="CVE"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:t:2"/>
      </criteria>
    </definition>
  </definitions>
  <tests>
    <linux:rpminfo_test id="oval:t:1"><linux:object object_ref="oval:o:1"/><linux:state state_ref="oval:s:1"/></linux:rpminfo_test>
    <linux:rpminfo_test id="oval:t:neg"><linux:object object_ref="oval:o:1"/><linux:state state_ref="oval:s:neg"/></linux:rpminfo_test>
    <linux:rpminfo_test id="oval:t:2"><linux:object object_ref="oval:o:1"/><linux:state state_ref="oval:s:2"/></linux:rpminfo_test>
  </tests>
  <objects>
    <linux:rpminfo_object id="oval:o:1"><linux:name>postgresql-server</linux:name></linux:rpminfo_object>
  </objects>
  <states>
    <linux:rpminfo_state id="oval:s:1"><linux:evr operation="less than">0:13.23-11.el9_9</linux:evr><linux:arch>x86_64|aarch64</linux:arch></linux:rpminfo_state>
    <linux:rpminfo_state id="oval:s:neg"><linux:evr operation="less than">0:13.23-99.el9_9</linux:evr><linux:arch>x86_64|aarch64</linux:arch></linux:rpminfo_state>
    <linux:rpminfo_state id="oval:s:2"><linux:evr operation="less than">0:15.20-1.module_el9.9.0+379+ba2165e5</linux:evr><linux:arch>x86_64|aarch64</linux:arch></linux:rpminfo_state>
  </states>
</oval_definitions>"""

    parsed_oval = parse_almalinux_oval_xml(fake_oval, {"postgresql-server"}, module_stream=None)
    assert list(parsed_oval.keys()) == ["ALSA-2026:106276"]
    # Duplicate ALSA definitions must merge CVEs and negated criterion (0:13.23-99.el9_9) must be skipped
    assert parsed_oval["ALSA-2026:106276"].cves == ("CVE-2026-6460", "CVE-2026-6461")
    assert parsed_oval["ALSA-2026:106276"].package_fixes == (
        ("postgresql-server", "0:13.23-11.el9_9", ("x86_64", "aarch64")),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "errata.almalinux.org":
            return httpx.Response(200, json=fake_errata)
        if request.url.host == "security.almalinux.org":
            return httpx.Response(200, content=fake_oval)
        raise AssertionError(f"Unexpected URL: {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = watch_almalinux_recipe(client, "recipes/postgres/13.yaml", recipe, pinned_only=True)
    assert res.recent_alsas == ["ALSA-2026:106276"]
    assert res.post_eol_cves == ["CVE-2026-6460", "CVE-2026-99991"]
    # Only OVAL + Errata dual-confirmed CVE enters verified_fixed_cves
    assert res.verified_fixed_cves == ["CVE-2026-6460"]

    vex = generate_openvex(
        recipe=recipe,
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "e" * 64,
        vuln_ids=res.post_eol_cves,
        verified_fixed_ids=set(res.verified_fixed_cves),
        advisory_details=res.oval_cross_check,
    )
    by_id = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert by_id["CVE-2026-6460"]["status"] == "fixed"
    assert by_id["CVE-2026-99991"]["status"] == "under_investigation"
    assert "pkg:rpm/almalinux/postgresql@" in by_id["CVE-2026-6460"]["products"][0]["subcomponents"][0]["@id"]


def test_rpm_copyleft_manifest_enforces_100pct_archive_coverage(repo_root: Path) -> None:
    recipe = load_recipe(repo_root / "recipes/postgres/13.yaml")
    assert isinstance(recipe, PostgresRecipe)

    tsv = "\n".join(
        [
            "gpg-pubkey\t0:d36cb86c-61e69359\t(none)\t(none)\tpubkey",
            "postgresql-server\t0:13.23-11.el9_9\tx86_64\tpostgresql-13.23-11.el9_9.src.rpm\tPostgreSQL",
            "glibc\t0:2.34-290.el9_9.3\tx86_64\tglibc-2.34-290.el9_9.3.src.rpm\tLGPL-2.1-or-later AND BSD-3-Clause",
            "bash\t0:5.1.8-9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\tGPLv3+",
            "perl-Carp\t0:1.50-460.el9\tnoarch\tperl-Carp-1.50-460.el9.src.rpm\tGPL+ or Artistic",
        ]
    )
    pkgs = parse_rpm_inspection_tsv(tsv)
    assert len(pkgs) == 4  # gpg-pubkey skipped

    # Missing bash SRPM must fail Gate G5 when require_complete_archive=True
    incomplete_index = {
        "schema_version": 1,
        "base_image_digest": recipe.base_image.digest,
        "base_release_tag": recipe.base_srpm_release_tag(),
        "base_bundle_sha256": "a" * 64,
        "incremental_bundle_sha256": "b" * 64,
        "base_bundle_reused": False,
        "srpms": [
            {
                "filename": "glibc-2.34-290.el9_9.3.src.rpm",
                "sha256": "1" * 64,
                "size_bytes": 1234,
                "repo_id": "baseos",
                "layer": "incremental",
                "downloaded_and_bundled": True,
                "archive_release_tag": "postgres-13.23-11.el9_9-r1",
                "archive_asset_name": "postgres-13.23-11.el9_9-r1-incremental-copyleft-srpms.tar",
                "upstream_url": "https://vault.almalinux.org/9.9/BaseOS/Source/Packages/glibc-2.34-290.el9_9.3.src.rpm",
            }
        ],
    }
    with pytest.raises(RuntimeError, match="Gate G5 failure"):
        build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
            srpm_archive_index=incomplete_index,
            require_complete_archive=True,
        )

    # Complete archive passes Gate G5 and reports dual-licensed perl-Carp separately
    complete_index = copy.deepcopy(incomplete_index)
    complete_index["srpms"].append(
        {
            "filename": "bash-5.1.8-9.el9.src.rpm",
            "sha256": "2" * 64,
            "size_bytes": 5678,
            "repo_id": "baseos",
            "layer": "base",
            "downloaded_and_bundled": True,
            "archive_release_tag": recipe.base_srpm_release_tag(),
            "archive_asset_name": f"{recipe.base_srpm_release_tag()}-copyleft-srpms.tar",
            "upstream_url": "https://vault.almalinux.org/9.9/BaseOS/Source/Packages/bash-5.1.8-9.el9.src.rpm",
        }
    )
    manifest = build_rpm_copyleft_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/postgres/13.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "f" * 64,
        packages=pkgs,
        srpm_archive_index=complete_index,
        require_complete_archive=True,
    )
    assert manifest["gpl_lgpl_source_package_count"] == 2
    assert manifest["copyleft_srpms_archived_count"] == 2
    assert manifest["copyleft_srpms_missing_archive_count"] == 0
    assert manifest["gate_g5_complete_archive_enforced"] is True
    assert [e["sourcerpm"] for e in manifest["dual_licensed_permissive_elected_packages"]] == [
        "perl-Carp-1.50-460.el9.src.rpm"
    ]

    # Metadata-only index (downloaded_and_bundled=False) MUST fail Gate G5 (P1-3)
    metadata_only_index = copy.deepcopy(complete_index)
    metadata_only_index["srpms"][0]["downloaded_and_bundled"] = False
    with pytest.raises(RuntimeError, match="Gate G5 failure"):
        build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
            srpm_archive_index=metadata_only_index,
            require_complete_archive=True,
        )

    # Missing base_bundle_sha256 MUST fail Gate G5 even when all SRPM filenames exist (P1-3)
    missing_bundle_sha = copy.deepcopy(complete_index)
    missing_bundle_sha["base_bundle_sha256"] = None
    with pytest.raises(RuntimeError, match="Gate G5 failure"):
        build_rpm_copyleft_source_manifest(
            recipe=recipe,
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
            image_digest="sha256:" + "f" * 64,
            packages=pkgs,
            srpm_archive_index=missing_bundle_sha,
            require_complete_archive=True,
        )


def test_postgres_watch_apply_and_base_refresh_atomic(repo_root: Path, tmp_path: Path) -> None:
    pg_dir = tmp_path / "recipes" / "postgres"
    pg_dir.mkdir(parents=True)
    target = pg_dir / "13.yaml"
    target.write_text((repo_root / "recipes/postgres/13.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    current = load_recipe(target)
    assert isinstance(current, PostgresRecipe)

    new_evr = "0:13.23-12.el9_9"
    new_srpm_name = "postgresql-13.23-12.el9_9.src.rpm"
    new_locked = [
        AlmalinuxLockedRpmRef(
            name=r.name,
            evr=new_evr,
            arch=r.arch,
            repo_id=r.repo_id,
            filename=r.filename.replace("11.el9_9", "12.el9_9"),
            sha256="9" * 64,
            srpm=new_srpm_name,
        )
        for r in current.upstream.locked_rpms
    ]
    new_srpm = AlmalinuxSrpmRef(
        filename=new_srpm_name,
        repo_id="appstream",
        url=f"https://vault.almalinux.org/9.9/AppStream/Source/Packages/{new_srpm_name}",
        sha256="8" * 64,
    )
    report = WatchReport(
        checked_at="2026-12-16T00:00:00Z",
        postgres=[
            AlmalinuxWatchResult(
                recipe_path="recipes/postgres/13.yaml",
                series="13",
                el_major=9,
                el_minor="9.9",
                module_stream=None,
                current_evr=current.upstream.package_evr,
                latest_evr=new_evr,
                evaluated_evr=new_evr,
                update_available=True,
                locked_rpms=new_locked,
                primary_srpm=new_srpm,
                recent_alsas=["ALSA-2026:109999"],
                post_eol_cves=["CVE-2026-6460"],
                verified_fixed_cves=["CVE-2026-6460"],
            )
        ],
    )
    updated = apply_watch_report(tmp_path, report)
    assert updated == [target]
    after = load_recipe(target)
    assert isinstance(after, PostgresRecipe)
    assert after.upstream.package_evr == new_evr
    assert after.tags.immutable == "13.23-12.el9_9-r1"

    # Base image digest refresh works cleanly with current_snapshot=None for AlmaLinux recipes
    base_report = BaseWatchReport(
        checked_at="2026-12-16T00:00:00Z",
        updates=[
            BaseImageUpdate(
                recipe_path="recipes/postgres/13.yaml",
                repository=after.base_image.repository,
                tag=after.base_image.tag,
                current_digest=after.base_image.digest,
                latest_digest="sha256:" + "7" * 64,
                current_snapshot=None,
                proposed_snapshot=None,
                update_available=True,
            )
        ],
    )
    updated_base = apply_base_report(tmp_path, base_report)
    assert updated_base == [target]
    after_base = load_recipe(target)
    assert isinstance(after_base, PostgresRecipe)
    assert after_base.revision == 2
    assert after_base.tags.immutable == "13.23-12.el9_9-r2"
    assert after_base.base_image.digest == "sha256:" + "7" * 64


def test_stage2b1_pi_review_hardening_gpg_decompress_dockerfile_and_srpm_archiver(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gzip
    import lzma
    import openels.verify_source as vs

    # 1. Single primary GPG key parser extracts ONLY primary fingerprint and rejects multi-key / subkey-only
    single_with_sub = (
        "pub:-:4096:1:D36CB86CB86B3716:1642502489:::-:::scESC::::::23::0:\n"
        "fpr:::::::::BF18AC2876178908D6E71267D36CB86CB86B3716:\n"
        "uid:-::::1642502489::HASH::AlmaLinux OS 9 <packager@almalinux.org>::::::::::0:\n"
        "sub:-:4096:1:1111222233334444:1642502489::::::e::::::23:\n"
        "fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:\n"
    )
    assert (
        _parse_single_primary_gpg_fingerprint(single_with_sub)
        == "BF18AC2876178908D6E71267D36CB86CB86B3716"
    )

    multi_key_bundle = single_with_sub + (
        "pub:-:4096:1:9999888877776666:1642502489:::-:::scESC::::::23::0:\n"
        "fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:\n"
    )
    with pytest.raises(RuntimeError, match="multiple public keys"):
        _parse_single_primary_gpg_fingerprint(multi_key_bundle)

    subkey_only = (
        "sub:-:4096:1:1111222233334444:1642502489::::::e::::::23:\n"
        "fpr:::::::::BF18AC2876178908D6E71267D36CB86CB86B3716:\n"
    )
    with pytest.raises(RuntimeError, match="pub_count=0"):
        _parse_single_primary_gpg_fingerprint(subkey_only)

    # 2. Bounded decompression rejects gzip/xz bombs and oversized XML
    big_gz = gzip.compress(b"A" * 2048)
    assert decompress_bounded(big_gz, "primary.xml.gz", max_bytes=2048) == b"A" * 2048
    with pytest.raises(ValueError, match="exceeds limit"):
        decompress_bounded(big_gz, "primary.xml.gz", max_bytes=1024)

    big_xz = lzma.compress(b"B" * 2048)
    assert decompress_bounded(big_xz, "primary.xml.xz", max_bytes=2048) == b"B" * 2048
    with pytest.raises(ValueError, match="exceeds limit"):
        decompress_bounded(big_xz, "primary.xml.xz", max_bytes=1024)

    # Full-buffer DOCTYPE rejection even past 64 KiB
    late_doctype = b"<?xml version='1.0'?>\n<!-- " + (b"x" * 70_000) + b" -->\n<!DOCTYPE foo><root/>"
    with pytest.raises(ValueError, match="DOCTYPE or ENTITY"):
        parse_almalinux_oval_xml(late_doctype, {"postgresql-server"})

    # 3. Rendered Postgres 13 Dockerfile enforces bash pipefail, rpm --test preflight, 0750 home dir, GPG sig presence, and full legal notices
    pg_df = (repo_root / "images" / "postgres" / "13" / "Dockerfile").read_text(encoding="utf-8")
    assert 'SHELL ["/bin/bash", "-o", "pipefail", "-c"]' in pg_df
    assert "chmod 0750 /var/lib/postgresql" in pg_df
    assert "chmod 1777 /var/lib/postgresql" not in pg_df
    assert "SIGPGP:pgpsig" in pg_df
    assert "rpm -Uvh --test /tmp/openels-rpms/*.rpm" in pg_df
    assert "COPY --chmod=0644 common/LICENSE-APACHE-2.0 /usr/share/doc/openels/LICENSE-APACHE-2.0" in pg_df
    assert "COPY --chmod=0644 postgres/13/DOCKER-POSTGRES-AUTHORS /usr/share/doc/openels/DOCKER-POSTGRES-AUTHORS" in pg_df

    # 3b. Truncated gzip stream rejected, non-numeric Debian epoch rejected, and non-pubkey RPM missing SOURCERPM fails closed in Gate G5
    with pytest.raises(ValueError, match="Truncated or incomplete gzip stream"):
        decompress_bounded(big_gz[:-8], "primary.xml.gz", max_bytes=4096)
    with pytest.raises(ValueError, match="Invalid non-numeric Debian epoch"):
        compare_deb_versions("abc:1.0-1", "1.0-1")
    orphan_pkgs = parse_rpm_inspection_tsv(
        "gpg-pubkey\t0:d36cb86c-61e69359\t(none)\t(none)\tpubkey\n"
        "custom-gpl-bin\t0:1.0-1.el9\tx86_64\t(none)\tGPLv3+\n"
    )
    assert len(orphan_pkgs) == 1 and orphan_pkgs[0].sourcerpm.startswith("<MISSING-SOURCERPM:")
    with pytest.raises(RuntimeError, match="no SOURCERPM recorded in rpmdb"):
        build_rpm_copyleft_source_manifest(
            recipe=load_recipe(repo_root / "recipes/postgres/13.yaml"),
            recipe_rel_path="recipes/postgres/13.yaml",
            image_ref="ghcr.io/open-els/postgres-compat:13.23-11.el9_9-r1",
            image_digest="sha256:" + "d" * 64,
            packages=orphan_pkgs,
            srpm_archive_index={
                "base_image_digest": load_recipe(repo_root / "recipes/postgres/13.yaml").base_image.digest,
                "srpms": [],
            },
            require_complete_archive=True,
        )

    # 4. Offline archive_almalinux_copyleft_srpms test: path traversal rejection, deterministic tar,
    #    reused base index GPG cross-check, and tampered base index rejection
    recipe = load_recipe(repo_root / "recipes/postgres/13.yaml")
    assert isinstance(recipe, PostgresRecipe)

    with pytest.raises(ValueError, match="Invalid app_release_tag"):
        archive_almalinux_copyleft_srpms(
            recipe=recipe,
            image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            out_dir=tmp_path / "bad",
            app_release_tag="../escape",
        )

    bash_bytes = b"FAKE-BASH-SRPM-PAYLOAD-v1"
    glibc_bytes = b"FAKE-GLIBC-SRPM-PAYLOAD-v2"
    bash_sha = hashlib.sha256(bash_bytes).hexdigest()
    glibc_sha = hashlib.sha256(glibc_bytes).hexdigest()

    fake_source_pkgs = [
        RpmRepoPackage(
            name="bash",
            arch="src",
            epoch=0,
            version="5.1.8",
            release="9.el9",
            evr="0:5.1.8-9.el9",
            checksum=bash_sha,
            checksum_type="sha256",
            location_href="Packages/bash-5.1.8-9.el9.src.rpm",
            sourcerpm="",
            size=len(bash_bytes),
            license_expr="GPLv3+",
            is_modular=False,
        ),
        RpmRepoPackage(
            name="glibc",
            arch="src",
            epoch=0,
            version="2.34",
            release="290.el9_9.3",
            evr="0:2.34-290.el9_9.3",
            checksum=glibc_sha,
            checksum_type="sha256",
            location_href="Packages/glibc-2.34-290.el9_9.3.src.rpm",
            sourcerpm="",
            size=len(glibc_bytes),
            license_expr="LGPL-2.1-or-later",
            is_modular=False,
        ),
    ]
    fetched_urls: list[str] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        fetched_urls.append(str(request.url))
        if request.url.path.endswith("/bash-5.1.8-9.el9.src.rpm"):
            return httpx.Response(200, content=bash_bytes)
        if request.url.path.endswith("/glibc-2.34-290.el9_9.3.src.rpm"):
            return httpx.Response(200, content=glibc_bytes)
        return httpx.Response(404)

    real_httpx_client = httpx.Client
    monkeypatch.setattr(vs, "_prepare_almalinux_keyring", lambda client, rec, td: td / "mock.gpg")
    monkeypatch.setattr(
        vs,
        "_fetch_verified_rpm_primary_packages",
        lambda client, base, kr, require_gpg=True: fake_source_pkgs if "BaseOS" in base else [],
    )
    monkeypatch.setattr(
        vs.httpx,
        "Client",
        lambda **kwargs: real_httpx_client(transport=httpx.MockTransport(mock_handler)),
    )

    out1 = tmp_path / "run1"
    idx1 = archive_almalinux_copyleft_srpms(
        recipe=recipe,
        image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm", "glibc-2.34-290.el9_9.3.src.rpm"},
        base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
        out_dir=out1,
        app_release_tag="postgres-13.23-11.el9_9-r1",
    )
    assert idx1["base_bundle_reused"] is False
    assert idx1["base_srpm_count"] == 1
    assert idx1["incremental_srpm_count"] == 1
    assert len(idx1["base_bundle_sha256"]) == 64
    assert len(idx1["incremental_bundle_sha256"]) == 64
    base_index_file = out1 / f"{recipe.base_srpm_release_tag()}-index.json"
    assert base_index_file.is_file()

    # Second identical fresh run produces bit-for-bit identical deterministic tar SHA-256
    out2 = tmp_path / "run2"
    idx2 = archive_almalinux_copyleft_srpms(
        recipe=recipe,
        image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm", "glibc-2.34-290.el9_9.3.src.rpm"},
        base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
        out_dir=out2,
        app_release_tag="postgres-13.23-11.el9_9-r1",
    )
    assert idx2["base_bundle_sha256"] == idx1["base_bundle_sha256"]
    assert idx2["incremental_bundle_sha256"] == idx1["incremental_bundle_sha256"]

    # Reuse run with verified base_only_index skips downloading bash SRPM and passes Gate G5
    fetched_urls.clear()
    base_only_index = json.loads(base_index_file.read_text(encoding="utf-8"))
    out3 = tmp_path / "run3"
    idx3 = archive_almalinux_copyleft_srpms(
        recipe=recipe,
        image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm", "glibc-2.34-290.el9_9.3.src.rpm"},
        base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
        out_dir=out3,
        app_release_tag="postgres-13.23-11.el9_9-r1",
        existing_base_index=base_only_index,
    )
    assert idx3["base_bundle_reused"] is True
    assert idx3["base_bundle_sha256"] == idx1["base_bundle_sha256"]
    assert not any("bash-5.1.8-9.el9.src.rpm" in u for u in fetched_urls)
    assert any("glibc-2.34-290.el9_9.3.src.rpm" in u for u in fetched_urls)

    # Gate G5 accepts the reused index cleanly
    pkgs = parse_rpm_inspection_tsv(
        "bash\t0:5.1.8-9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\tGPLv3+\n"
        "glibc\t0:2.34-290.el9_9.3\tx86_64\tglibc-2.34-290.el9_9.3.src.rpm\tLGPL-2.1-or-later\n"
    )
    g5 = build_rpm_copyleft_source_manifest(
        recipe=recipe,
        recipe_rel_path="recipes/postgres/13.yaml",
        image_ref=f"{recipe.full_image_repo()}:{recipe.tags.immutable}",
        image_digest="sha256:" + "c" * 64,
        packages=pkgs,
        srpm_archive_index=idx3,
        require_complete_archive=True,
    )
    assert g5["copyleft_srpms_archived_count"] == 2
    assert g5["copyleft_srpms_missing_archive_count"] == 0

    # Tampered existing_base_index SHA-256 must fail closed against GPG-signed catalog (P1-4)
    tampered_sha = copy.deepcopy(base_only_index)
    tampered_sha["srpms"][0]["sha256"] = "0" * 64
    with pytest.raises(RuntimeError, match="SHA-256 mismatch against GPG-signed vault"):
        archive_almalinux_copyleft_srpms(
            recipe=recipe,
            image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            out_dir=tmp_path / "tampered1",
            app_release_tag="postgres-13.23-11.el9_9-r1",
            existing_base_index=tampered_sha,
        )

    # Tampered existing_base_index with downloaded_and_bundled=False must fail closed (P1-4)
    tampered_bundled = copy.deepcopy(base_only_index)
    tampered_bundled["srpms"][0]["downloaded_and_bundled"] = False
    with pytest.raises(RuntimeError, match="downloaded_and_bundled=True"):
        archive_almalinux_copyleft_srpms(
            recipe=recipe,
            image_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            base_copyleft_srpms={"bash-5.1.8-9.el9.src.rpm"},
            out_dir=tmp_path / "tampered2",
            app_release_tag="postgres-13.23-11.el9_9-r1",
            existing_base_index=tampered_bundled,
        )
