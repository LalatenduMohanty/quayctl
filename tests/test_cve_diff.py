"""Tests for quayctllib.cve_diff and quay_cve_diff CLI."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

import quay_cve_diff as cve_diff_script
import quayctllib.cve_diff as cve_diff_mod
from quay_cve_diff import build_parser, main, print_diff_summary
from quayctllib.cve_diff import (
    DIFF_CSV_HEADER,
    DiffResult,
    ImageContext,
    compute_cve_diff,
    fetch_and_diff,
    resolve_previous_image,
    save_reports,
    write_diff_csv,
)
from quayctllib.registry import RegistryURLs
from tests.conftest import make_row


class TestComputeCveDiff:
    def test_identifies_fixed_cves(self) -> None:
        old = [make_row("CVE-1", "High", "pkg")]
        new: list[dict[str, str]] = []
        fixed, new_cves = compute_cve_diff(old, new)
        assert len(fixed) == 1
        assert fixed[0]["CVE"] == "CVE-1"
        assert len(new_cves) == 0

    def test_identifies_new_cves(self) -> None:
        old: list[dict[str, str]] = []
        new = [make_row("CVE-2", "Medium", "pkg")]
        fixed, new_cves = compute_cve_diff(old, new)
        assert len(fixed) == 0
        assert len(new_cves) == 1
        assert new_cves[0]["CVE"] == "CVE-2"

    def test_identical_lists_no_diff(self) -> None:
        rows = [make_row("CVE-1", "High", "pkg")]
        fixed, new_cves = compute_cve_diff(rows, rows)
        assert fixed == []
        assert new_cves == []

    def test_same_cve_different_packages_tracked_independently(self) -> None:
        old = [
            make_row("CVE-1", "High", "pkg-a"),
            make_row("CVE-1", "High", "pkg-b"),
        ]
        new = [make_row("CVE-1", "High", "pkg-a")]
        fixed, _new_cves = compute_cve_diff(old, new)
        assert len(fixed) == 1
        assert fixed[0]["Package"] == "pkg-b"

    def test_mixed_fixed_and_new(self) -> None:
        old = [
            make_row("CVE-1", "Critical", "pkg"),
            make_row("CVE-2", "Low", "pkg"),
        ]
        new = [
            make_row("CVE-2", "Low", "pkg"),
            make_row("CVE-3", "High", "pkg"),
        ]
        fixed, new_cves = compute_cve_diff(old, new)
        assert len(fixed) == 1
        assert fixed[0]["CVE"] == "CVE-1"
        assert len(new_cves) == 1
        assert new_cves[0]["CVE"] == "CVE-3"

    def test_results_sorted_by_severity(self) -> None:
        old = [
            make_row("CVE-1", "Low", "pkg"),
            make_row("CVE-2", "Critical", "pkg"),
        ]
        new: list[dict[str, str]] = []
        fixed, _ = compute_cve_diff(old, new)
        assert fixed[0]["Severity"] == "Critical"
        assert fixed[1]["Severity"] == "Low"

    def test_both_empty(self) -> None:
        fixed, new_cves = compute_cve_diff([], [])
        assert fixed == []
        assert new_cves == []


class TestWriteDiffCsv:
    def test_writes_correct_header_and_rows(self, tmp_path: Path) -> None:
        fixed = [make_row("CVE-1", "High", "pkg", fixed_by="2.0")]
        new_cves = [make_row("CVE-2", "Medium", "pkg2")]
        path = str(tmp_path / "diff.csv")

        write_diff_csv(fixed, new_cves, path)

        with open(path) as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)

        assert list(reader.fieldnames or []) == list(DIFF_CSV_HEADER)
        assert len(rows) == 2
        assert rows[0]["Status"] == "Fixed"
        assert rows[0]["CVE"] == "CVE-1"
        assert rows[1]["Status"] == "New"
        assert rows[1]["CVE"] == "CVE-2"

    def test_fixed_before_new(self, tmp_path: Path) -> None:
        fixed = [make_row("CVE-Z", "Low", "pkg")]
        new_cves = [make_row("CVE-A", "Critical", "pkg")]
        path = str(tmp_path / "diff.csv")

        write_diff_csv(fixed, new_cves, path)

        with open(path) as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)

        assert rows[0]["Status"] == "Fixed"
        assert rows[1]["Status"] == "New"

    def test_empty_diff_header_only(self, tmp_path: Path) -> None:
        path = str(tmp_path / "diff.csv")
        write_diff_csv([], [], path)

        with open(path) as fh:
            reader = csv.DictReader(fh)
            rows = list(reader)

        assert rows == []
        assert list(reader.fieldnames or []) == list(DIFF_CSV_HEADER)


class TestPrintDiffSummary:
    def test_output_contains_key_info(self, capsys: pytest.CaptureFixture[str]) -> None:
        fixed = [make_row("CVE-1", "High", "openssl", "1.1.1", "1.1.2")]
        print_diff_summary("myimage", "3.4.0-100", "3.4.0-200", 5, 4, fixed, [])
        out = capsys.readouterr().out

        assert "myimage" in out
        assert "3.4.0-100" in out
        assert "3.4.0-200" in out
        assert "5 vulnerabilities" in out
        assert "4 vulnerabilities" in out
        assert "CVE-1" in out
        assert "fixed by 1.1.2" in out
        assert "https://example.com" in out
        assert "Fixed (1)" in out
        assert "New (0)" in out

    def test_no_fixed_shows_none(self, capsys: pytest.CaptureFixture[str]) -> None:
        print_diff_summary("img", "old", "new", 0, 0, [], [])
        out = capsys.readouterr().out
        assert "(none)" in out

    def test_new_cves_listed(self, capsys: pytest.CaptureFixture[str]) -> None:
        new_cves = [make_row("CVE-99", "Critical", "curl")]
        print_diff_summary("img", "old", "new", 0, 1, [], new_cves)
        out = capsys.readouterr().out
        assert "CVE-99" in out
        assert "https://example.com" in out
        assert "New (1)" in out

    def test_cross_repo_no_image_name(self, capsys: pytest.CaptureFixture[str]) -> None:
        print_diff_summary(
            "",
            "quay.io/org/old-repo:v1",
            "quay.io/org/new-repo:v2",
            5,
            4,
            [],
            [],
        )
        out = capsys.readouterr().out
        assert "CVE Diff: quay.io/org/old-repo:v1 -> quay.io/org/new-repo:v2" in out


class TestBuildParser:
    def test_defaults(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["quay.io/org/repo:tag"])
        assert args.arch == "amd64"
        assert args.output_dir == "csvs"
        assert args.csv is False
        assert args.json is False
        assert args.token is None
        assert args.previous is None
        assert args.previous_image is None

    def test_all_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "quay.io/org/repo:tag",
                "--previous",
                "old-tag",
                "--arch",
                "arm64",
                "--token",
                "mytoken",
                "-o",
                "/tmp/out",
                "--csv",
                "--json",
            ]
        )
        assert args.previous == "old-tag"
        assert args.previous_image is None
        assert args.arch == "arm64"
        assert args.token == "mytoken"
        assert args.output_dir == "/tmp/out"
        assert args.csv is True
        assert args.json is True

    def test_second_positional_image(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["quay.io/org/repo:new", "quay.io/other/repo:old"])
        assert args.image == "quay.io/org/repo:new"
        assert args.previous_image == "quay.io/other/repo:old"
        assert args.previous is None

    def test_second_positional_with_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "quay.io/org/repo:new",
                "quay.io/other/repo:old",
                "--arch",
                "arm64",
                "--csv",
            ]
        )
        assert args.image == "quay.io/org/repo:new"
        assert args.previous_image == "quay.io/other/repo:old"
        assert args.arch == "arm64"
        assert args.csv is True

    def test_previous_image_and_previous_flag_mutually_exclusive(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-cve-diff",
                "quay.io/org/repo:new",
                "quay.io/org/repo:old",
                "--previous",
                "some-tag",
            ],
        )
        with pytest.raises(SystemExit) as exc_info:
            main()
        assert exc_info.value.code == 2

    def test_missing_image_exits(self) -> None:
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args([])


class TestResolvePreviousImage:
    def test_rejects_current_tag_not_in_tag_list(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "quayctllib.cve_diff.list_all_tags",
            lambda _urls, _token: ["3.4.0-1000000000", "3.4.0-2000000000"],
        )
        urls = RegistryURLs("quay.io", "org/repo")
        ctx = ImageContext(urls, "user:pass", "bearer-tok")

        with pytest.raises(ValueError, match=r"tag '3\.4\.0-9999999999' not found"):
            resolve_previous_image(ctx, "3.4.0-9999999999")

    def test_accepts_current_tag_in_tag_list(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "quayctllib.cve_diff.list_all_tags",
            lambda _urls, _token: ["3.4.0-1000000000", "3.4.0-2000000000"],
        )
        urls = RegistryURLs("quay.io", "org/repo")
        ctx = ImageContext(urls, "user:pass", "bearer-tok")

        _prev_ctx, prev_tag = resolve_previous_image(ctx, "3.4.0-2000000000")
        assert prev_tag == "3.4.0-1000000000"


class TestMainCrossRepo:
    MINIMAL_SECURITY_REPORT: ClassVar[dict[str, Any]] = {
        "status": "scanned",
        "data": {"Layer": {"Features": []}},
    }

    def test_cross_repo_runs_to_completion(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(
            "sys.argv",
            [
                "quay-cve-diff",
                "quay.io/org/new-repo:v2",
                "quay.io/org/old-repo:v1",
            ],
        )
        monkeypatch.setattr(
            cve_diff_script,
            "resolve_image_auth",
            lambda _urls, _token: ("user:pass", "bearer-tok"),
        )
        monkeypatch.setattr(
            "quayctllib.cve_diff.get_v2_bearer_token",
            lambda _urls, _creds: "bearer-tok",
        )
        monkeypatch.setattr(
            "quayctllib.cve_diff.resolve_to_platform_digest",
            lambda _urls, _t, _a, _v: "sha256:abc123",
        )
        monkeypatch.setattr(
            "quayctllib.cve_diff.fetch_security_report",
            lambda _urls, _d, **_kw: self.MINIMAL_SECURITY_REPORT,
        )

        main()

        out = capsys.readouterr().out
        assert "quay.io/org/old-repo:v1" in out
        assert "quay.io/org/new-repo:v2" in out
        assert "CVE Diff:" in out


class TestSaveReports:
    def _make_diff(self) -> DiffResult:
        return DiffResult(
            current_rows=[make_row("CVE-1", "High", "pkg")],
            previous_rows=[
                make_row("CVE-1", "High", "pkg"),
                make_row("CVE-2", "Low", "pkg"),
            ],
            fixed=[make_row("CVE-2", "Low", "pkg")],
            new_cves=[],
            current_data={"status": "scanned", "data": {}},
            previous_data={"status": "scanned", "data": {}},
        )

    def test_writes_csv_when_flag_set(self, tmp_path: Path) -> None:
        diff = self._make_diff()
        paths = save_reports(str(tmp_path), "myimage", "v2", "v1", diff, write_csv=True)
        assert len(paths) == 1
        assert paths[0].endswith(".csv")
        assert Path(paths[0]).exists()

    def test_writes_json_when_flag_set(self, tmp_path: Path) -> None:
        diff = self._make_diff()
        paths = save_reports(
            str(tmp_path), "myimage", "v2", "v1", diff, write_json=True
        )
        assert len(paths) == 2
        for p in paths:
            assert p.endswith(".json")
            data = json.loads(Path(p).read_text())
            assert data["status"] == "scanned"

    def test_no_flags_returns_empty_list(self, tmp_path: Path) -> None:
        diff = self._make_diff()
        paths = save_reports(str(tmp_path), "myimage", "v2", "v1", diff)
        assert paths == []

    def test_creates_output_directory(self, tmp_path: Path) -> None:
        diff = self._make_diff()
        out_dir = tmp_path / "nested" / "dir"
        save_reports(str(out_dir), "myimage", "v2", "v1", diff, write_csv=True)
        assert (out_dir / "myimage").is_dir()


class TestFetchAndDiff:
    SCANNED_REPORT: ClassVar[dict[str, Any]] = {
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
                                "Description": "test",
                                "Link": "https://example.com",
                            }
                        ],
                    }
                ]
            }
        },
    }

    def test_returns_diff_result(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            cve_diff_mod,
            "resolve_to_platform_digest",
            lambda _urls, _tag, _arch, _tok: "sha256:abc",
        )
        monkeypatch.setattr(
            cve_diff_mod,
            "fetch_security_report",
            lambda _urls, _digest, **_kw: self.SCANNED_REPORT,
        )
        urls = RegistryURLs("quay.io", "org/repo")
        ctx = ImageContext(urls, "user:pass", "tok")

        result = fetch_and_diff(ctx, ctx, "v2", "v1", "amd64", None)

        assert isinstance(result, DiffResult)
        assert len(result.current_rows) == 1
        assert result.warnings == []

    def test_cross_origin_omits_token_for_previous(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured_kw: list[dict[str, Any]] = []

        def _fake_fetch(_urls: RegistryURLs, _digest: str, **kw: Any) -> dict[str, Any]:
            captured_kw.append(kw)
            return self.SCANNED_REPORT

        monkeypatch.setattr(
            cve_diff_mod,
            "resolve_to_platform_digest",
            lambda _urls, _tag, _arch, _tok: "sha256:abc",
        )
        monkeypatch.setattr(cve_diff_mod, "fetch_security_report", _fake_fetch)

        cur_urls = RegistryURLs("quay.io", "org/repo-new")
        prev_urls = RegistryURLs("quay.io", "org/repo-old")
        cur_ctx = ImageContext(cur_urls, "user:pass", "tok")
        prev_ctx = ImageContext(prev_urls, "prev:creds", "prev-tok")

        fetch_and_diff(cur_ctx, prev_ctx, "v2", "v1", "amd64", "my-token")

        assert captured_kw[0]["token"] == "my-token"
        assert captured_kw[1]["token"] is None

    def test_adds_warning_for_non_scanned_status(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        indexing_report: dict[str, Any] = {
            "status": "indexing",
            "data": {"Layer": {"Features": []}},
        }
        monkeypatch.setattr(
            cve_diff_mod,
            "resolve_to_platform_digest",
            lambda _urls, _tag, _arch, _tok: "sha256:abc",
        )
        monkeypatch.setattr(
            cve_diff_mod,
            "fetch_security_report",
            lambda _urls, _digest, **_kw: indexing_report,
        )
        urls = RegistryURLs("quay.io", "org/repo")
        ctx = ImageContext(urls, "user:pass", "tok")

        result = fetch_and_diff(ctx, ctx, "v2", "v1", "amd64", None)

        assert len(result.warnings) == 2
        assert all("indexing" in w for w in result.warnings)
