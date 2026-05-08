"""Tests for quayctllib.vuln_report and quay_vuln_report CLI."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

import quay_vuln_report as vuln_report_script
from quay_vuln_report import build_parser, main
from quayctllib.vuln_report import (
    SUMMARY_CSV_HEADER,
    VULN_CSV_HEADER,
    extract_package_summary,
    parse_quay_url,
    write_all_vulnerabilities,
    write_high_critical,
    write_package_summary,
    write_vuln_csv,
)
from tests.conftest import make_feature, make_row


class TestParseQuayUrl:
    def test_standard_url(self) -> None:
        server, repo, digest = parse_quay_url(
            "https://quay.io/repository/myorg/myimage/manifest/sha256:abc123def456"
        )
        assert server == "quay.io"
        assert repo == "myorg/myimage"
        assert digest == "sha256:abc123def456"

    def test_url_with_query_params(self) -> None:
        server, repo, digest = parse_quay_url(
            "https://quay.io/repository/org/repo"
            "/manifest/sha256:aabbcc?tab=vulnerabilities"
        )
        assert server == "quay.io"
        assert repo == "org/repo"
        assert digest == "sha256:aabbcc"

    def test_nested_repo_path(self) -> None:
        server, repo, digest = parse_quay_url(
            "https://quay.io/repository/myorg/sub/myimage/manifest/sha256:e47f7c2cb1"
        )
        assert server == "quay.io"
        assert repo == "myorg/sub/myimage"
        assert digest == "sha256:e47f7c2cb1"

    def test_http_url(self) -> None:
        server, repo, digest = parse_quay_url(
            "http://quay.example.com/repository/org/repo/manifest/sha256:112233"
        )
        assert server == "quay.example.com"
        assert repo == "org/repo"
        assert digest == "sha256:112233"

    def test_invalid_url_returns_none(self) -> None:
        assert parse_quay_url("https://example.com/not-a-quay-url") == (
            None,
            None,
            None,
        )

    def test_missing_digest_returns_none(self) -> None:
        assert parse_quay_url("https://quay.io/repository/org/repo/manifest/") == (
            None,
            None,
            None,
        )

    def test_empty_string_returns_none(self) -> None:
        assert parse_quay_url("") == (None, None, None)


class TestWriteVulnCsv:
    def test_writes_header_and_rows(self, tmp_path: Path) -> None:
        rows = [
            make_row("CVE-1", "High", "openssl", "1.1.1", "1.1.2"),
            make_row("CVE-2", "Medium", "curl"),
        ]
        path = str(tmp_path / "vulns.csv")
        write_vuln_csv(rows, path)

        with open(path) as fh:
            reader = csv.DictReader(fh)
            written = list(reader)

        assert list(reader.fieldnames or []) == list(VULN_CSV_HEADER)
        assert len(written) == 2
        assert written[0]["CVE"] == "CVE-1"
        assert written[1]["CVE"] == "CVE-2"

    def test_empty_rows_writes_header_only(self, tmp_path: Path) -> None:
        path = str(tmp_path / "vulns.csv")
        write_vuln_csv([], path)

        with open(path) as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)

        assert rows == []
        assert list(reader.fieldnames or []) == list(VULN_CSV_HEADER)


class TestWriteAllVulnerabilities:
    def test_extracts_and_writes(self, tmp_path: Path) -> None:
        features = [
            make_feature(
                "openssl",
                "1.1.1",
                [{"name": "CVE-1", "severity": "High", "fixed_by": "1.1.2"}],
            ),
        ]
        path = str(tmp_path / "all.csv")
        rows = write_all_vulnerabilities(features, path)

        assert len(rows) == 1
        assert rows[0]["CVE"] == "CVE-1"
        assert Path(path).exists()

    def test_returns_row_list(self, tmp_path: Path) -> None:
        features = [
            make_feature(
                "pkg",
                "1.0",
                [
                    {"name": "CVE-A", "severity": "Low"},
                    {"name": "CVE-B", "severity": "Critical"},
                ],
            ),
        ]
        path = str(tmp_path / "all.csv")
        rows = write_all_vulnerabilities(features, path)
        assert len(rows) == 2

    def test_empty_features(self, tmp_path: Path) -> None:
        path = str(tmp_path / "all.csv")
        rows = write_all_vulnerabilities([], path)
        assert rows == []


class TestWriteHighCritical:
    def test_filters_critical_and_high(self, tmp_path: Path) -> None:
        rows = [
            make_row("CVE-1", "Critical", "pkg"),
            make_row("CVE-2", "High", "pkg"),
            make_row("CVE-3", "Medium", "pkg"),
            make_row("CVE-4", "Low", "pkg"),
        ]
        path = str(tmp_path / "hc.csv")
        filtered = write_high_critical(rows, path)

        assert len(filtered) == 2
        assert {r["CVE"] for r in filtered} == {"CVE-1", "CVE-2"}

    def test_empty_when_no_critical_or_high(self, tmp_path: Path) -> None:
        rows = [
            make_row("CVE-1", "Medium", "pkg"),
            make_row("CVE-2", "Low", "pkg"),
        ]
        path = str(tmp_path / "hc.csv")
        filtered = write_high_critical(rows, path)
        assert filtered == []

    def test_writes_csv_file(self, tmp_path: Path) -> None:
        rows = [make_row("CVE-1", "Critical", "pkg")]
        path = str(tmp_path / "hc.csv")
        write_high_critical(rows, path)

        with open(path) as fh:
            reader = csv.DictReader(fh)
            written = list(reader)

        assert len(written) == 1
        assert written[0]["CVE"] == "CVE-1"


class TestExtractPackageSummary:
    def test_counts_by_severity(self) -> None:
        features = [
            make_feature(
                "openssl",
                "1.1.1",
                [
                    {"name": "CVE-1", "severity": "Critical"},
                    {"name": "CVE-2", "severity": "High"},
                    {"name": "CVE-3", "severity": "High"},
                ],
            ),
        ]
        summary = extract_package_summary(features)
        counts = summary[("openssl", "1.1.1")]
        assert counts["Critical"] == 1
        assert counts["High"] == 2
        assert counts["Medium"] == 0
        assert counts["Low"] == 0

    def test_multiple_packages(self) -> None:
        features = [
            make_feature("pkg-a", "1.0", [{"name": "CVE-1", "severity": "Low"}]),
            make_feature("pkg-b", "2.0", [{"name": "CVE-2", "severity": "Medium"}]),
        ]
        summary = extract_package_summary(features)
        assert len(summary) == 2
        assert ("pkg-a", "1.0") in summary
        assert ("pkg-b", "2.0") in summary

    def test_skips_packages_without_vulns(self) -> None:
        features = [
            make_feature("pkg-a", "1.0", [{"name": "CVE-1", "severity": "Low"}]),
            {"Name": "pkg-b", "Version": "2.0"},
        ]
        summary = extract_package_summary(features)
        assert len(summary) == 1
        assert ("pkg-b", "2.0") not in summary

    def test_empty_features(self) -> None:
        assert extract_package_summary([]) == {}


class TestWritePackageSummary:
    def test_writes_header_and_sorted_rows(self, tmp_path: Path) -> None:
        summary = {
            ("pkg-low", "1.0"): {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 1,
                "Negligible": 0,
            },
            ("pkg-high", "2.0"): {
                "Critical": 2,
                "High": 1,
                "Medium": 0,
                "Low": 0,
                "Negligible": 0,
            },
        }
        path = str(tmp_path / "summary.csv")
        write_package_summary(summary, path)

        with open(path) as fh:
            reader = csv.reader(fh)
            header = next(reader)
            rows = list(reader)

        assert tuple(header) == SUMMARY_CSV_HEADER
        assert rows[0][0] == "pkg-high"
        assert rows[1][0] == "pkg-low"

    def test_empty_summary(self, tmp_path: Path) -> None:
        path = str(tmp_path / "summary.csv")
        write_package_summary({}, path)

        with open(path) as fh:
            reader = csv.reader(fh)
            header = next(reader)
            rows = list(reader)

        assert tuple(header) == SUMMARY_CSV_HEADER
        assert rows == []


class TestVulnReportBuildParser:
    def test_url_positional(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            ["https://quay.io/repository/org/repo/manifest/sha256:abc"]
        )
        assert args.url == "https://quay.io/repository/org/repo/manifest/sha256:abc"
        assert args.repo is None
        assert args.digest is None

    def test_repo_and_digest_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["--repo", "org/repo", "--digest", "sha256:abc"])
        assert args.url is None
        assert args.repo == "org/repo"
        assert args.digest == "sha256:abc"

    def test_defaults(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["--repo", "org/repo", "--digest", "sha256:abc"])
        assert args.server == "quay.io"
        assert args.output_dir == "csvs"
        assert args.json is False
        assert args.token is None

    def test_all_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "--repo",
                "org/repo",
                "--digest",
                "sha256:abc",
                "--server",
                "quay.example.com",
                "--token",
                "mytoken",
                "-o",
                "/tmp/out",
                "--json",
            ]
        )
        assert args.server == "quay.example.com"
        assert args.token == "mytoken"
        assert args.output_dir == "/tmp/out"
        assert args.json is True


class TestVulnReportMain:
    MINIMAL_SECURITY_REPORT: ClassVar[dict[str, Any]] = {
        "status": "scanned",
        "data": {
            "Layer": {
                "Features": [
                    {
                        "Name": "openssl",
                        "Version": "1.1.1",
                        "Vulnerabilities": [
                            {
                                "Name": "CVE-2024-0001",
                                "Severity": "High",
                                "FixedBy": "1.1.2",
                                "Description": "test vuln",
                                "Link": "https://example.com",
                            }
                        ],
                    }
                ]
            }
        },
    }

    EMPTY_SECURITY_REPORT: ClassVar[dict[str, Any]] = {
        "status": "scanned",
        "data": {"Layer": {"Features": []}},
    }

    def test_runs_with_repo_digest(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-vuln-report",
                "--repo",
                "org/repo/myimage",
                "--digest",
                "sha256:aabbccddee112233",
                "-o",
                str(tmp_path),
            ],
        )
        monkeypatch.setattr(
            vuln_report_script,
            "find_credentials",
            lambda _server: "user:pass",
        )
        monkeypatch.setattr(
            vuln_report_script,
            "fetch_security_report",
            lambda _urls, _d, **_kw: self.MINIMAL_SECURITY_REPORT,
        )

        main()

        out = capsys.readouterr().out
        assert "Fetching security report" in out
        assert "1 vulnerabilities" in out
        assert "all-vulnerabilities.csv" in out
        assert "high-critical-vulnerabilities.csv" in out
        assert "vulnerability-summary-by-package.csv" in out
        assert "Done." in out

    def test_runs_with_url(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-vuln-report",
                "https://quay.io/repository/org/repo/manifest/sha256:aabbccddee112233",
                "-o",
                str(tmp_path),
            ],
        )
        monkeypatch.setattr(
            vuln_report_script,
            "find_credentials",
            lambda _server: "user:pass",
        )
        monkeypatch.setattr(
            vuln_report_script,
            "fetch_security_report",
            lambda _urls, _d, **_kw: self.MINIMAL_SECURITY_REPORT,
        )

        main()

        out = capsys.readouterr().out
        assert "Fetching security report" in out
        assert "Done." in out

    def test_bad_url_exits(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            ["quay-vuln-report", "https://not-a-quay-url.com/nope"],
        )
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 1

    def test_missing_args_exits(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            ["quay-vuln-report", "--repo", "org/repo"],
        )
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 2

    def test_no_vulns_skips_csv(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-vuln-report",
                "--repo",
                "org/repo/myimage",
                "--digest",
                "sha256:aabbccddee112233",
            ],
        )
        monkeypatch.setattr(
            vuln_report_script,
            "find_credentials",
            lambda _server: "user:pass",
        )
        monkeypatch.setattr(
            vuln_report_script,
            "fetch_security_report",
            lambda _urls, _d, **_kw: self.EMPTY_SECURITY_REPORT,
        )

        main()

        out = capsys.readouterr().out
        assert "No vulnerabilities found" in out
        assert "Skipping CSV generation" in out

    def test_warns_on_incomplete_scan(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        report = {
            "status": "indexing",
            "data": {"Layer": {"Features": []}},
        }
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-vuln-report",
                "--repo",
                "org/repo/myimage",
                "--digest",
                "sha256:aabbccddee112233",
            ],
        )
        monkeypatch.setattr(
            vuln_report_script,
            "find_credentials",
            lambda _server: "user:pass",
        )
        monkeypatch.setattr(
            vuln_report_script,
            "fetch_security_report",
            lambda _urls, _d, **_kw: report,
        )

        main()

        err = capsys.readouterr().err
        assert "indexing" in err
        assert "report may be incomplete" in err

    def test_writes_json_when_flag_set(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-vuln-report",
                "--repo",
                "org/repo/myimage",
                "--digest",
                "sha256:aabbccddee112233",
                "-o",
                str(tmp_path),
                "--json",
            ],
        )
        monkeypatch.setattr(
            vuln_report_script,
            "find_credentials",
            lambda _server: "user:pass",
        )
        monkeypatch.setattr(
            vuln_report_script,
            "fetch_security_report",
            lambda _urls, _d, **_kw: self.MINIMAL_SECURITY_REPORT,
        )

        main()

        json_path = tmp_path / "myimage" / "aabbccddee11" / "vulnerabilities.json"
        assert json_path.exists()
        data = json.loads(json_path.read_text())
        assert data["status"] == "scanned"

    def test_no_credentials_warns(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-vuln-report",
                "--repo",
                "org/repo/myimage",
                "--digest",
                "sha256:aabbccddee112233",
                "-o",
                str(tmp_path),
            ],
        )
        monkeypatch.setattr(
            vuln_report_script,
            "find_credentials",
            lambda _server: None,
        )
        monkeypatch.setattr(
            vuln_report_script,
            "fetch_security_report",
            lambda _urls, _d, **_kw: self.MINIMAL_SECURITY_REPORT,
        )

        main()

        err = capsys.readouterr().err
        assert "no credentials found" in err
        assert "trying unauthenticated" in err

    def test_token_skips_credential_lookup(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        tmp_path: Path,
    ) -> None:
        cred_called = False

        def _fail_creds(_server: str) -> str:
            nonlocal cred_called
            cred_called = True
            return "should-not-be-used"

        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-vuln-report",
                "--repo",
                "org/repo/myimage",
                "--digest",
                "sha256:aabbccddee112233",
                "--token",
                "my-bearer-token",
                "-o",
                str(tmp_path),
            ],
        )
        monkeypatch.setattr(
            vuln_report_script,
            "find_credentials",
            _fail_creds,
        )
        monkeypatch.setattr(
            vuln_report_script,
            "fetch_security_report",
            lambda _urls, _d, **_kw: self.MINIMAL_SECURITY_REPORT,
        )

        main()

        assert not cred_called
