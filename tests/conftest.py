"""Shared test helpers for quay-sec-tools."""

from __future__ import annotations

from typing import Any


def make_feature(
    name: str,
    version: str,
    vulns: list[dict[str, str]],
) -> dict[str, Any]:
    return {
        "Name": name,
        "Version": version,
        "Vulnerabilities": [
            {
                "Name": v.get("name", ""),
                "Severity": v.get("severity", "Unknown"),
                "FixedBy": v.get("fixed_by", ""),
                "Description": v.get("description", ""),
                "Link": v.get("link", ""),
            }
            for v in vulns
        ],
    }


def make_row(
    cve: str, severity: str, package: str, version: str = "1.0", fixed_by: str = ""
) -> dict[str, str]:
    return {
        "CVE": cve,
        "Severity": severity,
        "Package": package,
        "Installed_Version": version,
        "Fixed_By": fixed_by,
        "Description": "desc",
        "Link": "https://example.com",
    }
