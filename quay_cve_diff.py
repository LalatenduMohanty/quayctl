#!/usr/bin/env python3
"""Compare CVE reports between two builds of a Quay.io container image."""

from __future__ import annotations

import argparse
import sys

from quayctllib.constants import DEFAULT_ARCH
from quayctllib.cve_diff import (
    ImageContext,
    fetch_and_diff,
    resolve_previous_image,
    save_reports,
)
from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError
from quayctllib.image import parse_image_ref
from quayctllib.registry import RegistryURLs, resolve_image_auth


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Compare CVE reports between two builds of a Quay.io container image. "
            "Identifies which CVEs were fixed and which are new."
        ),
        epilog="See README.md for detailed documentation and examples.",
    )
    parser.add_argument(
        "image",
        help="Image reference, e.g. quay.io/org/repo/name:tag",
    )
    parser.add_argument(
        "previous_image",
        nargs="?",
        default=None,
        help="Previous image reference (e.g. quay.io/org/repo:old-tag). "
        "Mutually exclusive with --previous.",
    )
    parser.add_argument(
        "--previous",
        help="Explicit previous tag (same repo) to compare against "
        "(overrides auto-detection)",
    )
    parser.add_argument(
        "--arch",
        default=DEFAULT_ARCH,
        help=f"Target architecture for multi-arch images (default: {DEFAULT_ARCH})",
    )
    parser.add_argument(
        "--token",
        help="OAuth bearer token; skips podman/docker credential lookup",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default="csvs",
        help="Base output directory (default: csvs)",
    )
    parser.add_argument(
        "--csv", action="store_true", help="Save the diff report as a CSV file"
    )
    parser.add_argument(
        "--json", action="store_true", help="Also save the raw JSON reports"
    )
    return parser


def print_diff_summary(
    image_name: str,
    old_tag: str,
    new_tag: str,
    old_count: int,
    new_count: int,
    fixed: list[dict[str, str]],
    new_cves: list[dict[str, str]],
) -> None:
    """Print a human-readable diff summary to stdout."""
    if image_name:
        print(f"\nCVE Diff: {image_name} {old_tag} -> {new_tag}")
    else:
        print(f"\nCVE Diff: {old_tag} -> {new_tag}")
    print()
    print(f"  Previous build: {old_count} vulnerabilities")
    print(f"  Current build:  {new_count} vulnerabilities")
    print()
    print(f"  Fixed ({len(fixed)}):")
    if fixed:
        for row in fixed:
            fix_info = f"  (fixed by {row['Fixed_By']})" if row["Fixed_By"] else ""
            link_info = f"  {row['Link']}" if row["Link"] else ""
            print(
                f"    {row['CVE']}  {row['Severity']}  "
                f"{row['Package']} {row['Installed_Version']}{fix_info}{link_info}"
            )
    else:
        print("    (none)")
    print()
    print(f"  New ({len(new_cves)}):")
    if new_cves:
        for row in new_cves:
            link_info = f"  {row['Link']}" if row["Link"] else ""
            print(
                f"    {row['CVE']}  {row['Severity']}  "
                f"{row['Package']} {row['Installed_Version']}{link_info}"
            )
    else:
        print("    (none)")
    print()


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.previous_image and args.previous:
        parser.error(
            "cannot use both a second positional image reference and --previous"
        )

    try:
        cur_server, cur_repo, current_tag = parse_image_ref(args.image)
        cur_short_name = cur_repo.rsplit("/", 1)[-1]
        cur_urls = RegistryURLs(cur_server, cur_repo)

        cur_creds, cur_v2_token = resolve_image_auth(cur_urls, args.token)
        cur_ctx = ImageContext(cur_urls, cur_creds, cur_v2_token)

        if not args.previous_image and not args.previous:
            print(f"Listing tags for {cur_ctx.urls.repo}...")

        prev_ctx, previous_tag = resolve_previous_image(
            cur_ctx,
            current_tag,
            previous_image=args.previous_image,
            previous_tag=args.previous,
        )

        print(f"Comparing: {previous_tag} -> {current_tag}")
        print("Fetching and comparing security reports...")

        diff = fetch_and_diff(
            cur_ctx,
            prev_ctx,
            current_tag,
            previous_tag,
            args.arch,
            args.token,
        )

        for warning in diff.warnings:
            print(f"Warning: {warning}", file=sys.stderr)

        if cur_ctx.urls == prev_ctx.urls:
            summary_name = cur_short_name
            summary_old = previous_tag
            summary_new = current_tag
        else:
            summary_name = ""
            summary_old = f"{prev_ctx.urls.server}/{prev_ctx.urls.repo}:{previous_tag}"
            summary_new = f"{cur_ctx.urls.server}/{cur_ctx.urls.repo}:{current_tag}"

        print_diff_summary(
            summary_name,
            summary_old,
            summary_new,
            len(diff.previous_rows),
            len(diff.current_rows),
            diff.fixed,
            diff.new_cves,
        )

        written = save_reports(
            args.output_dir,
            cur_short_name,
            current_tag,
            previous_tag,
            diff,
            write_csv=args.csv,
            write_json=args.json,
        )
        for path in written:
            print(f"  {path}")

    except (RegistryHTTPError, RegistryConnectionError, ValueError) as exc:
        msg = str(exc)
        if "no credentials found" in msg or "Authentication required" in msg:
            msg += " Log in via 'podman login' / 'docker login' or pass --token."
        print(f"Error: {msg}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
