from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from openels.models import MysqlRecipe, RuntimePhpRecipe, load_all_recipes, load_recipe
from openels.render import render_all
from openels.sbom_vex import (
    build_gpl_source_manifest,
    generate_openvex,
    inspect_image_dpkg_packages,
    merge_custom_spdx,
    parse_dpkg_inspection_tsv,
)
from openels.verify_source import sha256_file, verify_mysql_sources
from openels.watch import (
    BaseWatchReport,
    WatchReport,
    apply_base_report,
    apply_watch_report,
    run_check_base,
    run_watch,
)


def _cmd_validate(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    recipes = load_all_recipes(repo_root)
    if not recipes:
        print(f"ERROR: No recipe YAML files found under {repo_root / 'recipes'}", file=sys.stderr)
        return 1
    for path, recipe in recipes:
        rel = path.relative_to(repo_root).as_posix()
        if isinstance(recipe, RuntimePhpRecipe):
            patches_root = repo_root / "images" / "runtime-php" / "common" / "patches"
            for patch_ref in recipe.upstream.extra_patches:
                patch_file = patches_root / patch_ref.file
                if not patch_file.is_file():
                    raise FileNotFoundError(
                        f"Missing patch referenced by {rel}: {patch_file.relative_to(repo_root).as_posix()}"
                    )
                actual_sha = sha256_file(patch_file)
                if actual_sha != patch_ref.sha256:
                    raise ValueError(
                        f"Patch SHA256 mismatch for {patch_ref.file} in {rel}: "
                        f"expected {patch_ref.sha256}, got {actual_sha}"
                    )
        print(f"OK  {rel}  [{recipe.product_type} {recipe.series} -> {recipe.full_image_repo()}]")
    print(f"Validated {len(recipes)} recipe(s) successfully (all schema, patch SHA256 & G5 compliance gates passed).")
    return 0


def _cmd_render(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    changed = render_all(repo_root, check_only=args.check)
    if args.check:
        if changed:
            print("ERROR: Rendered artifacts are out of sync with recipes/templates:", file=sys.stderr)
            for p in changed:
                print(f"  DRIFT: {p.relative_to(repo_root).as_posix()}", file=sys.stderr)
            print("Run `openels render` and commit the updated files.", file=sys.stderr)
            return 1
        print("OK: All rendered Dockerfiles and static API files match recipes/templates.")
        return 0
    for p in changed:
        print(f"WROTE {p.relative_to(repo_root).as_posix()}")
    if not changed:
        print("No changes needed; all rendered files are already up to date.")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    report = run_watch(repo_root, target=args.target, cross_check_limit=args.cross_check_limit)
    payload = json.dumps(report.model_dump(), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"Wrote watch report to {out_path} (has_updates={report.has_updates})")
    else:
        print(payload, end="")
    return 0


def _cmd_apply_watch(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    raw = json.loads(Path(args.report).read_text(encoding="utf-8"))
    report = WatchReport.model_validate(raw)
    updated = apply_watch_report(repo_root, report, apt_snapshot=args.apt_snapshot)
    if updated:
        render_all(repo_root, check_only=False)
        for p in updated:
            print(f"UPDATED {p.relative_to(repo_root).as_posix()}")
    else:
        print("No recipe updates to apply.")
    return 0


def _cmd_check_base(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    report = run_check_base(repo_root)
    payload = json.dumps(report.model_dump(), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"Wrote base image report to {out_path} (has_updates={report.has_updates})")
    else:
        print(payload, end="")
    return 0


def _cmd_apply_base(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    raw = json.loads(Path(args.report).read_text(encoding="utf-8"))
    report = BaseWatchReport.model_validate(raw)
    updated = apply_base_report(repo_root, report)
    if updated:
        render_all(repo_root, check_only=False)
        for p in updated:
            print(f"UPDATED {p.relative_to(repo_root).as_posix()}")
    else:
        print("No base image updates to apply.")
    return 0


def _cmd_sbom_vex(args: argparse.Namespace) -> int:
    recipe = load_recipe(Path(args.recipe))
    syft_spdx = json.loads(Path(args.syft_spdx).read_text(encoding="utf-8"))

    merged = merge_custom_spdx(
        syft_spdx=syft_spdx,
        recipe=recipe,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        variant=args.variant,
    )
    out_spdx = Path(args.out_spdx)
    out_spdx.parent.mkdir(parents=True, exist_ok=True)
    out_spdx.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    vuln_ids: list[str] = []
    verified_ids: set[str] = set()
    if args.watch_report:
        wdata = WatchReport.model_validate(json.loads(Path(args.watch_report).read_text(encoding="utf-8")))
        if isinstance(recipe, MysqlRecipe):
            for m in wdata.mysql:
                if m.series == recipe.series:
                    vuln_ids.extend(m.post_eol_cves)
                    verified_ids.update(
                        k for k, v in m.canonical_cve_cross_check.items() if not v.startswith("HTTP")
                    )
        elif isinstance(recipe, RuntimePhpRecipe):
            for p in wdata.runtime_php:
                if p.series == recipe.series:
                    vuln_ids.extend(p.ghsa_ids)
                    vuln_ids.extend(p.cve_ids)
                    verified_ids.update(
                        k for k, v in p.ghsa_cross_check.items() if not v.startswith("HTTP")
                    )

    vex = generate_openvex(
        recipe=recipe,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        vuln_ids=vuln_ids,
        verified_cross_checked_ids=verified_ids,
        variant=args.variant,
    )
    out_vex = Path(args.out_vex)
    out_vex.parent.mkdir(parents=True, exist_ok=True)
    out_vex.write_text(json.dumps(vex, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Wrote merged SPDX ({len(merged.get('packages', []))} packages) -> {out_spdx} "
        f"and OpenVEX ({len(vex['statements'])} statements) -> {out_vex}"
    )
    return 0


def _cmd_gpl_manifest(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    recipe_path = Path(args.recipe).resolve()
    recipe = load_recipe(recipe_path)
    try:
        rel_recipe = recipe_path.relative_to(repo_root).as_posix()
    except ValueError:
        rel_recipe = recipe_path.name

    if args.dpkg_tsv:
        packages = parse_dpkg_inspection_tsv(Path(args.dpkg_tsv).read_text(encoding="utf-8"))
    elif args.image_local_tag:
        packages = inspect_image_dpkg_packages(args.image_local_tag)
    else:
        print("ERROR: Must supply either --image-local-tag or --dpkg-tsv", file=sys.stderr)
        return 1

    manifest = build_gpl_source_manifest(
        recipe=recipe,
        recipe_rel_path=rel_recipe,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        packages=packages,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Wrote GPL/LGPL source manifest ({manifest['gpl_lgpl_source_package_count']} GPL/LGPL source pkgs "
        f"out of {manifest['total_dpkg_packages_inspected']} binary pkgs) -> {out_path}"
    )
    return 0


def _cmd_verify_source(args: argparse.Namespace) -> int:
    recipe = load_recipe(Path(args.recipe))
    if not isinstance(recipe, MysqlRecipe):
        print(f"Skipping Debian/Ubuntu .dsc archive check for {recipe.product_type} (git-pinned upstream).")
        return 0
    results = verify_mysql_sources(
        recipe=recipe,
        out_dir=Path(args.out_dir) if args.out_dir else None,
        download=args.download,
    )
    for fname, info in sorted(results.items()):
        print(f"VERIFIED  {fname}  {info}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openels",
        description="OpenELS declarative recipe, renderer, watcher, and compliance CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate all recipe YAML files and G5 legal gates.")
    p_val.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_val.set_defaults(func=_cmd_validate)

    p_ren = sub.add_parser("render", help="Render Dockerfiles and static API JSON from recipes.")
    p_ren.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_ren.add_argument("--check", action="store_true", help="Fail if rendered files drift from disk.")
    p_ren.set_defaults(func=_cmd_render)

    p_watch = sub.add_parser("watch", help="Query upstream security feeds (read-only).")
    p_watch.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_watch.add_argument("--target", choices=["all", "mysql", "runtime-php"], default="all")
    p_watch.add_argument("--cross-check-limit", type=int, default=5)
    p_watch.add_argument("--output", help="Optional path to save WatchReport JSON.")
    p_watch.set_defaults(func=_cmd_watch)

    p_apply_w = sub.add_parser("apply-watch", help="Apply a validated WatchReport JSON to recipes.")
    p_apply_w.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_apply_w.add_argument("--report", required=True, help="Path to WatchReport JSON.")
    p_apply_w.add_argument("--apt-snapshot", help="Optional new UTC apt snapshot timestamp.")
    p_apply_w.set_defaults(func=_cmd_apply_watch)

    p_cb = sub.add_parser("check-base", help="Check latest base image digests and APT snapshots.")
    p_cb.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_cb.add_argument("--output", help="Optional path to save BaseWatchReport JSON.")
    p_cb.set_defaults(func=_cmd_check_base)

    p_ab = sub.add_parser("apply-base", help="Apply a validated BaseWatchReport JSON to recipes.")
    p_ab.add_argument("--repo-root", default=".", help="Path to OpenELS repository root.")
    p_ab.add_argument("--report", required=True, help="Path to BaseWatchReport JSON.")
    p_ab.set_defaults(func=_cmd_apply_base)

    p_sv = sub.add_parser("sbom-vex", help="Merge custom SPDX component and generate OpenVEX v0.2.0.")
    p_sv.add_argument("--recipe", required=True)
    p_sv.add_argument("--image-ref", required=True)
    p_sv.add_argument("--image-digest", required=True)
    p_sv.add_argument("--variant", default=None)
    p_sv.add_argument("--syft-spdx", required=True)
    p_sv.add_argument("--out-spdx", required=True)
    p_sv.add_argument("--out-vex", required=True)
    p_sv.add_argument("--watch-report", default=None)
    p_sv.set_defaults(func=_cmd_sbom_vex)

    p_gpl = sub.add_parser("gpl-manifest", help="Generate full-image GPL/LGPL source manifest.")
    p_gpl.add_argument("--repo-root", default=".")
    p_gpl.add_argument("--recipe", required=True)
    p_gpl.add_argument("--image-ref", required=True)
    p_gpl.add_argument("--image-digest", required=True)
    p_gpl.add_argument("--image-local-tag", default=None)
    p_gpl.add_argument("--dpkg-tsv", default=None)
    p_gpl.add_argument("--out", required=True)
    p_gpl.set_defaults(func=_cmd_gpl_manifest)

    p_vs = sub.add_parser("verify-source", help="Verify/download GPLv2 upstream source archives.")
    p_vs.add_argument("--recipe", required=True)
    p_vs.add_argument("--out-dir", default=None)
    p_vs.add_argument("--download", action="store_true")
    p_vs.set_defaults(func=_cmd_verify_source)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        rc = args.func(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    sys.exit(rc)


if __name__ == "__main__":
    main()
