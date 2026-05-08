"""Vulnerability report helpers for Quay.io security scanner (Clair) data.

Provides reusable functions for parsing Quay URLs, extracting vulnerability
data, and writing CSV reports.
"""

from __future__ import annotations

import csv
import re
from typing import Any

from quayctllib.security import extract_vuln_rows

SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Negligible")

VULN_CSV_HEADER = (
    "CVE",
    "Severity",
    "Package",
    "Installed_Version",
    "Fixed_By",
    "Description",
    "Link",
)
SUMMARY_CSV_HEADER = (
    "Package",
    "Version",
    "Total_Vulns",
    "Critical",
    "High",
    "Medium",
    "Low",
    "Negligible",
)


def parse_quay_url(url: str) -> tuple[str | None, str | None, str | None]:
    """Extract (server, repository, digest) from a Quay UI URL.

    Returns (None, None, None) if the URL doesn't match the expected pattern.
    """
    match = re.match(
        r"https?://([^/]+)/repository/(.+)/manifest/(sha256:[a-f0-9]+)",
        url,
    )
    if not match:
        return None, None, None
    return match.group(1), match.group(2), match.group(3)


def write_vuln_csv(rows: list[dict[str, str]], path: str) -> None:
    """Write vulnerability rows (list of dicts) to a CSV file."""
    with open(path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=VULN_CSV_HEADER)
        writer.writeheader()
        writer.writerows(rows)


def write_all_vulnerabilities(
    features: list[dict[str, Any]], path: str
) -> list[dict[str, str]]:
    """Write all vulnerabilities to *path* as CSV. Returns the row list."""
    rows = extract_vuln_rows(features)
    write_vuln_csv(rows, path)
    return rows


def write_high_critical(rows: list[dict[str, str]], path: str) -> list[dict[str, str]]:
    """Filter *rows* to Critical/High and write to *path*. Returns the filtered list."""
    filtered = [r for r in rows if r["Severity"] in ("Critical", "High")]
    write_vuln_csv(filtered, path)
    return filtered


def extract_package_summary(
    features: list[dict[str, Any]],
) -> dict[tuple[str, str], dict[str, int]]:
    """Build a per-package vulnerability count summary from Clair features."""
    summary: dict[tuple[str, str], dict[str, int]] = {}
    for feat in features:
        vulns = feat.get("Vulnerabilities", [])
        if not vulns:
            continue
        name = feat.get("Name", "")
        version = feat.get("Version", "")
        counts = {level: 0 for level in SEVERITY_LEVELS}
        for vuln in vulns:
            severity = vuln.get("Severity", "Unknown")
            if severity in counts:
                counts[severity] += 1
        summary[(name, version)] = counts
    return summary


def write_package_summary(
    summary: dict[tuple[str, str], dict[str, int]], path: str
) -> None:
    """Write a per-package vulnerability count summary to *path*."""
    with open(path, "w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(SUMMARY_CSV_HEADER)
        for (name, version), counts in sorted(
            summary.items(),
            key=lambda item: sum(item[1].values()),
            reverse=True,
        ):
            total = sum(counts.values())
            writer.writerow(
                [name, version, total] + [counts.get(lvl, 0) for lvl in SEVERITY_LEVELS]
            )
