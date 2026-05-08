"""Security report fetching and vulnerability extraction."""

from __future__ import annotations

import json
from typing import Any

from quayctllib.auth import auth_header
from quayctllib.constants import MAX_DESCRIPTION_LENGTH, SEVERITY_ORDER
from quayctllib.exceptions import RegistryHTTPError
from quayctllib.http import registry_request
from quayctllib.registry import RegistryURLs


def fetch_security_report(
    urls: RegistryURLs,
    digest: str,
    token: str | None = None,
    basic_credentials: str | None = None,
) -> dict[str, Any]:
    """Fetch the vulnerability report JSON from the Quay API."""
    url = urls.security_report(digest)
    headers = auth_header(token=token, basic_credentials=basic_credentials)
    try:
        body = registry_request(url, headers=headers)
    except RegistryHTTPError as exc:
        if exc.status_code == 401:
            raise RegistryHTTPError(
                f"{exc}. Authentication required for {urls.server}.",
                status_code=401,
            ) from exc
        if exc.status_code == 404:
            raise RegistryHTTPError(
                f"{exc}. Repository or manifest not found. "
                "Check the repo path and digest.",
                status_code=404,
            ) from exc
        raise
    result: dict[str, Any] = json.loads(body)
    return result


def extract_vuln_rows(features: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Return a list of vulnerability rows extracted from the Clair features list."""
    rows = []
    for feat in features:
        for vuln in feat.get("Vulnerabilities", []):
            rows.append(
                {
                    "CVE": vuln.get("Name", ""),
                    "Severity": vuln.get("Severity", "Unknown"),
                    "Package": feat.get("Name", ""),
                    "Installed_Version": feat.get("Version", ""),
                    "Fixed_By": vuln.get("FixedBy", ""),
                    "Description": vuln.get("Description", "").replace("\n", " ")[
                        :MAX_DESCRIPTION_LENGTH
                    ],
                    "Link": vuln.get("Link", "").split(" ")[0],
                }
            )
    rows.sort(key=lambda r: (SEVERITY_ORDER.get(r["Severity"], 99), r["CVE"]))
    return rows
