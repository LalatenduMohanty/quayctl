"""Compare CVE reports between two builds of a Quay.io container image.

Provides reusable functions for resolving image digests, fetching
vulnerability reports, computing diffs, and writing output files.
"""

from __future__ import annotations

import csv
import dataclasses
import json
import os
from typing import Any

from quayctllib.constants import SCAN_STATUS_SCANNED, SEVERITY_ORDER
from quayctllib.image import find_previous_build_tag, parse_image_ref
from quayctllib.registry import (
    RegistryURLs,
    get_v2_bearer_token,
    list_all_tags,
    resolve_image_auth,
    resolve_to_platform_digest,
)
from quayctllib.security import extract_vuln_rows, fetch_security_report

DIFF_CSV_HEADER = (
    "Status",
    "CVE",
    "Severity",
    "Package",
    "Installed_Version",
    "Fixed_By",
    "Description",
    "Link",
)


@dataclasses.dataclass
class ImageContext:
    """Bundles the resolved registry state for a single image."""

    urls: RegistryURLs
    creds: str | None
    v2_token: str


@dataclasses.dataclass
class DiffResult:
    """Result of comparing vulnerability reports between two image builds."""

    current_rows: list[dict[str, str]]
    previous_rows: list[dict[str, str]]
    fixed: list[dict[str, str]]
    new_cves: list[dict[str, str]]
    current_data: dict[str, Any]
    previous_data: dict[str, Any]
    warnings: list[str] = dataclasses.field(default_factory=list)


def compute_cve_diff(
    old_rows: list[dict[str, str]], new_rows: list[dict[str, str]]
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Compare two vulnerability lists and return (fixed, new_cves).

    CVEs are keyed by (CVE, Package) to handle the same CVE affecting
    multiple packages independently.
    """
    old_keys = {(r["CVE"], r["Package"]): r for r in old_rows}
    new_keys = {(r["CVE"], r["Package"]): r for r in new_rows}

    fixed_keys = set(old_keys.keys()) - set(new_keys.keys())
    new_cve_keys = set(new_keys.keys()) - set(old_keys.keys())

    fixed = [old_keys[k] for k in fixed_keys]
    fixed.sort(key=lambda r: (SEVERITY_ORDER.get(r["Severity"], 99), r["CVE"]))

    new_cves = [new_keys[k] for k in new_cve_keys]
    new_cves.sort(key=lambda r: (SEVERITY_ORDER.get(r["Severity"], 99), r["CVE"]))

    return fixed, new_cves


def write_diff_csv(
    fixed: list[dict[str, str]],
    new_cves: list[dict[str, str]],
    path: str,
) -> None:
    """Write the CVE diff report to a CSV file."""
    with open(path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=DIFF_CSV_HEADER)
        writer.writeheader()
        for row in fixed:
            writer.writerow({"Status": "Fixed", **row})
        for row in new_cves:
            writer.writerow({"Status": "New", **row})


def resolve_previous_image(
    cur_ctx: ImageContext,
    current_tag: str,
    *,
    previous_image: str | None = None,
    previous_tag: str | None = None,
) -> tuple[ImageContext, str]:
    """Determine the previous image context and tag.

    Returns (prev_ctx, previous_tag).
    """
    if previous_image:
        prev_server, prev_repo, resolved_tag = parse_image_ref(previous_image)
    elif previous_tag:
        prev_server, prev_repo = cur_ctx.urls.server, cur_ctx.urls.repo
        resolved_tag = previous_tag
    else:
        prev_server, prev_repo = cur_ctx.urls.server, cur_ctx.urls.repo
        resolved_tag = ""

    prev_urls = RegistryURLs(prev_server, prev_repo)
    same_origin = cur_ctx.urls == prev_urls

    if same_origin:
        prev_creds, prev_v2_token = cur_ctx.creds, cur_ctx.v2_token
    elif cur_ctx.urls.server == prev_server and cur_ctx.creds:
        prev_creds = cur_ctx.creds
        prev_v2_token = get_v2_bearer_token(prev_urls, prev_creds)
    else:
        prev_creds, prev_v2_token = resolve_image_auth(prev_urls, None)

    if not previous_image and not previous_tag:
        all_tags = list_all_tags(cur_ctx.urls, cur_ctx.v2_token)
        if current_tag not in all_tags:
            raise ValueError(f"tag '{current_tag}' not found in {cur_ctx.urls.repo}.")
        found_tag = find_previous_build_tag(all_tags, current_tag)
        if not found_tag:
            raise ValueError(
                f"could not find a previous build tag for '{current_tag}'."
            )
        resolved_tag = found_tag

    return ImageContext(prev_urls, prev_creds, prev_v2_token), resolved_tag


def fetch_and_diff(
    cur_ctx: ImageContext,
    prev_ctx: ImageContext,
    current_tag: str,
    previous_tag: str,
    arch: str,
    token: str | None,
) -> DiffResult:
    """Resolve digests, fetch reports, extract rows, and compute the diff."""
    same_origin = cur_ctx.urls == prev_ctx.urls

    current_digest = resolve_to_platform_digest(
        cur_ctx.urls, current_tag, arch, cur_ctx.v2_token
    )
    previous_digest = resolve_to_platform_digest(
        prev_ctx.urls, previous_tag, arch, prev_ctx.v2_token
    )

    current_data = fetch_security_report(
        cur_ctx.urls,
        current_digest,
        token=token,
        basic_credentials=cur_ctx.creds,
    )
    previous_data = fetch_security_report(
        prev_ctx.urls,
        previous_digest,
        token=token if same_origin else None,
        basic_credentials=prev_ctx.creds,
    )

    warnings: list[str] = []
    for tag, data in [(current_tag, current_data), (previous_tag, previous_data)]:
        status = data.get("status", "unknown")
        if status != SCAN_STATUS_SCANNED:
            warnings.append(
                f"scan status for {tag} is '{status}'; report may be incomplete."
            )

    current_features = current_data.get("data", {}).get("Layer", {}).get("Features", [])
    previous_features = (
        previous_data.get("data", {}).get("Layer", {}).get("Features", [])
    )

    current_rows = extract_vuln_rows(current_features)
    previous_rows = extract_vuln_rows(previous_features)
    fixed, new_cves = compute_cve_diff(previous_rows, current_rows)

    return DiffResult(
        current_rows=current_rows,
        previous_rows=previous_rows,
        fixed=fixed,
        new_cves=new_cves,
        current_data=current_data,
        previous_data=previous_data,
        warnings=warnings,
    )


def save_reports(
    output_dir: str,
    cur_short_name: str,
    current_tag: str,
    previous_tag: str,
    diff: DiffResult,
    *,
    write_csv: bool = False,
    write_json: bool = False,
) -> list[str]:
    """Write CSV and/or JSON output files. Returns list of paths written."""
    if not write_csv and not write_json:
        return []

    written: list[str] = []
    report_dir = os.path.join(output_dir, cur_short_name)
    os.makedirs(report_dir, exist_ok=True)

    if write_csv:
        diff_csv = os.path.join(
            report_dir, f"cve-diff-{previous_tag}-vs-{current_tag}.csv"
        )
        write_diff_csv(diff.fixed, diff.new_cves, diff_csv)
        written.append(diff_csv)

    if write_json:
        for tag, data in [
            (current_tag, diff.current_data),
            (previous_tag, diff.previous_data),
        ]:
            json_path = os.path.join(report_dir, f"vulnerabilities-{tag}.json")
            with open(json_path, "w") as fh:
                json.dump(data, fh, indent=2)
            written.append(json_path)

    return written
