#!/usr/bin/env python3
"""Download Quay.io security scanner (Clair) vulnerability reports as CSV."""

from __future__ import annotations

import argparse
import json
import os
import sys

from quayctllib.auth import find_credentials
from quayctllib.constants import SCAN_STATUS_SCANNED
from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError
from quayctllib.registry import RegistryURLs
from quayctllib.security import fetch_security_report
from quayctllib.vuln_report import (
    extract_package_summary,
    parse_quay_url,
    write_all_vulnerabilities,
    write_high_critical,
    write_package_summary,
)


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser."""
    parser = argparse.ArgumentParser(
        description="Download Quay.io security scanner reports and export as CSV.",
        epilog="See README.md for detailed documentation and examples.",
    )
    parser.add_argument(
        "url",
        nargs="?",
        help="Full Quay UI vulnerability page URL (alternative to --repo/--digest)",
    )
    parser.add_argument("--repo", help="Repository path, e.g. myorg/myrepo/myimage")
    parser.add_argument("--digest", help="Manifest digest, e.g. sha256:abc123...")
    parser.add_argument(
        "--server", default="quay.io", help="Quay server hostname (default: quay.io)"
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
        "--json", action="store_true", help="Also save the raw JSON report"
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    server: str
    repo: str
    digest: str

    if args.url:
        parsed_server, parsed_repo, parsed_digest = parse_quay_url(args.url)
        if not parsed_server or not parsed_repo or not parsed_digest:
            print(f"Error: could not parse Quay URL: {args.url}", file=sys.stderr)
            print(
                "Expected format: https://<server>/repository/<repo>/manifest/<sha256:digest>",
                file=sys.stderr,
            )
            sys.exit(1)
        server, repo, digest = parsed_server, parsed_repo, parsed_digest
    elif args.repo and args.digest:
        server = args.server
        repo = args.repo
        digest = args.digest
    else:
        parser.error("provide either a Quay URL or both --repo and --digest")

    try:
        basic_credentials = None
        if not args.token:
            basic_credentials = find_credentials(server)
            if not basic_credentials:
                print(
                    f"Warning: no credentials found for {server};"
                    " trying unauthenticated.",
                    file=sys.stderr,
                )

        urls = RegistryURLs(server, repo)
        print(f"Fetching security report for {repo} @ {digest[:20]}...")
        data = fetch_security_report(
            urls, digest, token=args.token, basic_credentials=basic_credentials
        )

        status = data.get("status", "unknown")
        if status != SCAN_STATUS_SCANNED:
            print(
                f"Warning: scan status is '{status}'; report may be incomplete.",
                file=sys.stderr,
            )

        features = data.get("data", {}).get("Layer", {}).get("Features", [])
        total_vulns = sum(len(f.get("Vulnerabilities", [])) for f in features)
        print(f"Found {total_vulns} vulnerabilities across {len(features)} packages.")

        if total_vulns == 0:
            print("No vulnerabilities found. Skipping CSV generation.")
            return

        short_name = repo.rsplit("/", 1)[-1]
        short_sha = digest.split(":", 1)[1][:12]
        report_dir = os.path.join(args.output_dir, short_name, short_sha)
        os.makedirs(report_dir, exist_ok=True)

        all_csv = os.path.join(report_dir, "all-vulnerabilities.csv")
        all_rows = write_all_vulnerabilities(features, all_csv)
        print(f"  {all_csv} ({len(all_rows)} rows)")

        hc_csv = os.path.join(report_dir, "high-critical-vulnerabilities.csv")
        hc_rows = write_high_critical(all_rows, hc_csv)
        print(f"  {hc_csv} ({len(hc_rows)} rows)")

        pkg_csv = os.path.join(report_dir, "vulnerability-summary-by-package.csv")
        pkg_data = extract_package_summary(features)
        write_package_summary(pkg_data, pkg_csv)
        print(f"  {pkg_csv} ({len(pkg_data)} rows)")

        if args.json:
            json_path = os.path.join(report_dir, "vulnerabilities.json")
            with open(json_path, "w") as fh:
                json.dump(data, fh, indent=2)
            print(f"  {json_path}")

        print("Done.")

    except (RegistryHTTPError, RegistryConnectionError) as exc:
        msg = str(exc)
        if "no credentials found" in msg or "Authentication required" in msg:
            msg += " Log in via 'podman login' / 'docker login' or pass --token."
        print(f"Error: {msg}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
