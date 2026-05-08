"""Tests for quayctllib.security."""

from __future__ import annotations

import json

import pytest

import quayctllib.security as security_mod
from quayctllib.exceptions import RegistryHTTPError
from quayctllib.registry import RegistryURLs
from quayctllib.security import extract_vuln_rows, fetch_security_report
from tests.conftest import make_feature


class TestExtractVulnRows:
    def test_basic_extraction(self) -> None:
        features = [
            make_feature(
                "openssl",
                "1.1.1",
                [
                    {
                        "name": "CVE-2026-0001",
                        "severity": "High",
                        "fixed_by": "1.1.2",
                        "description": "A flaw.",
                        "link": "https://example.com/CVE-2026-0001",
                    }
                ],
            )
        ]
        rows = extract_vuln_rows(features)
        assert len(rows) == 1
        assert rows[0]["CVE"] == "CVE-2026-0001"
        assert rows[0]["Severity"] == "High"
        assert rows[0]["Package"] == "openssl"
        assert rows[0]["Installed_Version"] == "1.1.1"
        assert rows[0]["Fixed_By"] == "1.1.2"
        assert rows[0]["Link"] == "https://example.com/CVE-2026-0001"

    def test_sorts_by_severity_then_cve(self) -> None:
        features = [
            make_feature(
                "pkg",
                "1.0",
                [
                    {"name": "CVE-2026-9999", "severity": "Low"},
                    {"name": "CVE-2026-0001", "severity": "Critical"},
                    {"name": "CVE-2026-5000", "severity": "High"},
                    {"name": "CVE-2026-0002", "severity": "Critical"},
                ],
            )
        ]
        rows = extract_vuln_rows(features)
        severities = [r["Severity"] for r in rows]
        assert severities == ["Critical", "Critical", "High", "Low"]
        assert rows[0]["CVE"] == "CVE-2026-0001"
        assert rows[1]["CVE"] == "CVE-2026-0002"

    def test_truncates_long_description(self) -> None:
        features = [
            make_feature("pkg", "1.0", [{"name": "CVE-1", "description": "x" * 500}])
        ]
        rows = extract_vuln_rows(features)
        assert len(rows[0]["Description"]) == 300

    def test_multi_url_link_takes_first(self) -> None:
        features = [
            make_feature(
                "pkg",
                "1.0",
                [{"name": "CVE-1", "link": "https://first.com https://second.com"}],
            )
        ]
        rows = extract_vuln_rows(features)
        assert rows[0]["Link"] == "https://first.com"

    def test_newlines_in_description_replaced(self) -> None:
        features = [
            make_feature(
                "pkg", "1.0", [{"name": "CVE-1", "description": "line1\nline2\nline3"}]
            )
        ]
        rows = extract_vuln_rows(features)
        assert "\n" not in rows[0]["Description"]
        assert rows[0]["Description"] == "line1 line2 line3"

    def test_no_vulnerabilities_returns_empty(self) -> None:
        features = [{"Name": "pkg", "Version": "1.0"}]
        assert extract_vuln_rows(features) == []

    def test_empty_features_returns_empty(self) -> None:
        assert extract_vuln_rows([]) == []


class TestFetchSecurityReport:
    def test_returns_parsed_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        report = {"status": "scanned", "data": {"Layer": {"Features": []}}}
        monkeypatch.setattr(
            security_mod,
            "registry_request",
            lambda _url, **_kw: json.dumps(report).encode(),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        result = fetch_security_report(urls, "sha256:abc", token="tok")
        assert result == report

    def test_raises_on_401_with_auth_message(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fail(_url: str, **_kw: object) -> bytes:
            raise RegistryHTTPError("HTTP 401", status_code=401)

        monkeypatch.setattr(security_mod, "registry_request", _fail)
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="Authentication required"):
            fetch_security_report(urls, "sha256:abc")

    def test_raises_on_404_with_not_found_message(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fail(_url: str, **_kw: object) -> bytes:
            raise RegistryHTTPError("HTTP 404", status_code=404)

        monkeypatch.setattr(security_mod, "registry_request", _fail)
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="not found"):
            fetch_security_report(urls, "sha256:abc")

    def test_reraises_other_http_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _fail(_url: str, **_kw: object) -> bytes:
            raise RegistryHTTPError("HTTP 500", status_code=500)

        monkeypatch.setattr(security_mod, "registry_request", _fail)
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="HTTP 500"):
            fetch_security_report(urls, "sha256:abc")
