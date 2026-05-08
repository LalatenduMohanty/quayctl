"""Tests for quayctllib.list_builds and quay_list_builds CLI."""

from __future__ import annotations

import dataclasses
import sys
from typing import ClassVar

import pytest

from quayctllib.list_builds import (
    BuildInfo,
    filter_builds,
    find_builds_by_digest,
    format_build_line,
    resolve_build_digests,
)
from quayctllib.registry import RegistryURLs


class TestBuildInfo:
    def test_fields(self) -> None:
        b = BuildInfo(tag="3.4.0-1776274667", version="3.4.0", timestamp=1776274667)
        assert b.tag == "3.4.0-1776274667"
        assert b.version == "3.4.0"
        assert b.timestamp == 1776274667
        assert b.digest is None

    def test_fields_with_digest(self) -> None:
        b = BuildInfo(
            tag="3.4.0-1776274667",
            version="3.4.0",
            timestamp=1776274667,
            digest="sha256:abc123",
        )
        assert b.digest == "sha256:abc123"

    def test_is_frozen(self) -> None:
        b = BuildInfo(tag="3.4.0-1776274667", version="3.4.0", timestamp=1776274667)
        with pytest.raises(dataclasses.FrozenInstanceError):
            b.tag = "other"  # type: ignore[misc]


class TestFilterBuilds:
    SAMPLE_TAGS: ClassVar[list[str]] = [
        "3.4.0-1773328752",
        "3.4.0-1776274667",
        "3.4.0-1773957977",
        "3.3.1-1775076046",
        "3.3.1-1775671404",
        "3.4.0-1776274667-source",
        "008cff3",
        "3.4.0",
        "latest",
    ]

    def test_filters_by_version_prefix(self) -> None:
        builds = filter_builds(self.SAMPLE_TAGS, "3.4.0")
        versions = {b.version for b in builds}
        assert versions == {"3.4.0"}
        assert len(builds) == 3

    def test_returns_sorted_by_timestamp(self) -> None:
        builds = filter_builds(self.SAMPLE_TAGS, "3.4.0")
        timestamps = [b.timestamp for b in builds]
        assert timestamps == sorted(timestamps)

    def test_ignores_non_build_tags(self) -> None:
        builds = filter_builds(
            ["latest", "3.4.0", "008cff3", "3.4.0-1776274667-source"],
            "3.4.0",
        )
        assert builds == []

    def test_empty_tag_list(self) -> None:
        assert filter_builds([], "3.4.0") == []

    def test_no_matching_version(self) -> None:
        assert filter_builds(self.SAMPLE_TAGS, "9.9.9") == []

    def test_single_match(self) -> None:
        builds = filter_builds(["3.4.0-1776274667"], "3.4.0")
        assert len(builds) == 1
        assert builds[0].tag == "3.4.0-1776274667"

    def test_different_prefix(self) -> None:
        builds = filter_builds(self.SAMPLE_TAGS, "3.3.1")
        assert len(builds) == 2
        tags = [b.tag for b in builds]
        assert tags == ["3.3.1-1775076046", "3.3.1-1775671404"]

    def test_no_prefix_returns_all_builds(self) -> None:
        builds = filter_builds(self.SAMPLE_TAGS)
        assert len(builds) == 5
        versions = {b.version for b in builds}
        assert versions == {"3.4.0", "3.3.1"}

    def test_no_prefix_sorted_by_timestamp(self) -> None:
        builds = filter_builds(self.SAMPLE_TAGS)
        timestamps = [b.timestamp for b in builds]
        assert timestamps == sorted(timestamps)

    def test_no_prefix_empty_list(self) -> None:
        assert filter_builds([]) == []


class TestFormatBuildLine:
    def test_contains_tag_and_date(self) -> None:
        b = BuildInfo(tag="3.4.0-1776274667", version="3.4.0", timestamp=1776274667)
        line = format_build_line(b)
        assert "3.4.0-1776274667" in line
        assert "UTC" in line

    def test_known_timestamp(self) -> None:
        b = BuildInfo(tag="3.4.0-1000000000", version="3.4.0", timestamp=1000000000)
        line = format_build_line(b)
        assert "2001-09-09 01:46:40 UTC" in line

    def test_show_digest(self) -> None:
        b = BuildInfo(
            tag="3.4.0-1776274667",
            version="3.4.0",
            timestamp=1776274667,
            digest="sha256:abc123",
        )
        line = format_build_line(b, show_digest=True)
        assert "sha256:abc123" in line

    def test_show_digest_without_digest_value(self) -> None:
        b = BuildInfo(tag="3.4.0-1776274667", version="3.4.0", timestamp=1776274667)
        line = format_build_line(b, show_digest=True)
        assert "sha256" not in line


class TestResolveBuildDigests:
    def test_resolves_digests(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import quayctllib.list_builds

        call_log: list[str] = []

        def fake_resolve(_urls: RegistryURLs, tag: str, _arch: str, _token: str) -> str:
            call_log.append(tag)
            return f"sha256:digest-for-{tag}"

        monkeypatch.setattr(
            quayctllib.list_builds, "resolve_to_platform_digest", fake_resolve
        )

        builds = [
            BuildInfo(tag="3.4.0-1000000000", version="3.4.0", timestamp=1000000000),
            BuildInfo(tag="3.4.0-2000000000", version="3.4.0", timestamp=2000000000),
        ]
        urls = RegistryURLs(server="quay.io", repo="org/repo")
        result = resolve_build_digests(builds, urls, "fake-token")
        assert len(result) == 2
        assert result[0].digest == "sha256:digest-for-3.4.0-1000000000"
        assert result[1].digest == "sha256:digest-for-3.4.0-2000000000"
        assert call_log == ["3.4.0-1000000000", "3.4.0-2000000000"]

    def test_calls_progress(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import quayctllib.list_builds

        monkeypatch.setattr(
            quayctllib.list_builds,
            "resolve_to_platform_digest",
            lambda _u, _t, _a, _tok: "sha256:abc",
        )

        progress_calls: list[tuple[int, int]] = []
        builds = [
            BuildInfo(tag="3.4.0-1000000000", version="3.4.0", timestamp=1000000000),
        ]
        urls = RegistryURLs(server="quay.io", repo="org/repo")
        resolve_build_digests(
            builds, urls, "tok", progress=lambda c, t: progress_calls.append((c, t))
        )
        assert progress_calls == [(1, 1)]


class TestFindBuildsByDigest:
    SAMPLE_TAGS: ClassVar[list[str]] = [
        "3.4.0-1773328752",
        "3.4.0-1776274667",
        "3.3.1-1775076046",
        "latest",
    ]

    def test_finds_matching_digest(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import quayctllib.list_builds

        digest_map = {
            "3.4.0-1773328752": "sha256:aaa",
            "3.4.0-1776274667": "sha256:bbb",
            "3.3.1-1775076046": "sha256:ccc",
        }

        monkeypatch.setattr(
            quayctllib.list_builds,
            "resolve_to_platform_digest",
            lambda _u, tag, _a, _tok: digest_map[tag],
        )

        urls = RegistryURLs(server="quay.io", repo="org/repo")
        matches = find_builds_by_digest(self.SAMPLE_TAGS, "sha256:bbb", urls, "tok")
        assert len(matches) == 1
        assert matches[0].tag == "3.4.0-1776274667"
        assert matches[0].digest == "sha256:bbb"

    def test_no_match(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import quayctllib.list_builds

        monkeypatch.setattr(
            quayctllib.list_builds,
            "resolve_to_platform_digest",
            lambda _u, _tag, _a, _tok: "sha256:nomatch",
        )

        urls = RegistryURLs(server="quay.io", repo="org/repo")
        matches = find_builds_by_digest(self.SAMPLE_TAGS, "sha256:target", urls, "tok")
        assert matches == []


class TestListBuildsBuildParser:
    def test_image_required(self) -> None:
        import quay_list_builds

        parser = quay_list_builds.build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args([])

    def test_defaults(self) -> None:
        import quay_list_builds

        parser = quay_list_builds.build_parser()
        args = parser.parse_args(["quay.io/org/repo:3.4.0"])
        assert args.image == "quay.io/org/repo:3.4.0"
        assert args.token is None

    def test_with_token(self) -> None:
        import quay_list_builds

        parser = quay_list_builds.build_parser()
        args = parser.parse_args(["quay.io/org/repo:3.4.0", "--token", "mytoken"])
        assert args.token == "mytoken"

    def test_show_digest_flag(self) -> None:
        import quay_list_builds

        parser = quay_list_builds.build_parser()
        args = parser.parse_args(["quay.io/org/repo:3.4.0", "--show-digest"])
        assert args.show_digest is True

    def test_show_digest_default_false(self) -> None:
        import quay_list_builds

        parser = quay_list_builds.build_parser()
        args = parser.parse_args(["quay.io/org/repo:3.4.0"])
        assert args.show_digest is False

    def test_arch_flag(self) -> None:
        import quay_list_builds

        parser = quay_list_builds.build_parser()
        args = parser.parse_args(["quay.io/org/repo:3.4.0", "--arch", "arm64"])
        assert args.arch == "arm64"

    def test_arch_default(self) -> None:
        import quay_list_builds

        parser = quay_list_builds.build_parser()
        args = parser.parse_args(["quay.io/org/repo:3.4.0"])
        assert args.arch == "amd64"


class TestListBuildsMain:
    FAKE_TAGS: ClassVar[list[str]] = [
        "3.4.0-1776274667",
        "3.4.0-1773328752",
        "3.3.1-1775076046",
        "latest",
    ]

    def test_lists_matching_builds(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(sys, "argv", ["prog", "quay.io/org/repo:3.4.0"])
        monkeypatch.setattr(
            quay_list_builds,
            "resolve_image_auth",
            lambda _urls, _token: (None, "fake-token"),
        )
        monkeypatch.setattr(
            quay_list_builds,
            "list_all_tags",
            lambda _urls, _token: self.FAKE_TAGS,
        )

        quay_list_builds.main()
        out = capsys.readouterr().out
        assert "3.4.0-1773328752" in out
        assert "3.4.0-1776274667" in out
        assert "2 found" in out
        assert "3.3.1" not in out

    def test_no_matching_builds(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(sys, "argv", ["prog", "quay.io/org/repo:9.9.9"])
        monkeypatch.setattr(
            quay_list_builds,
            "resolve_image_auth",
            lambda _urls, _token: (None, "fake-token"),
        )
        monkeypatch.setattr(
            quay_list_builds,
            "list_all_tags",
            lambda _urls, _token: self.FAKE_TAGS,
        )

        quay_list_builds.main()
        out = capsys.readouterr().out
        assert "No builds found" in out

    def test_auth_error_exits(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds
        from quayctllib.exceptions import RegistryConnectionError

        monkeypatch.setattr(sys, "argv", ["prog", "quay.io/org/repo:3.4.0"])

        def raise_auth(_urls: RegistryURLs, _token: str | None) -> None:
            raise RegistryConnectionError("no credentials found for quay.io.")

        monkeypatch.setattr(quay_list_builds, "resolve_image_auth", raise_auth)

        with pytest.raises(SystemExit, match="1"):
            quay_list_builds.main()
        err = capsys.readouterr().err
        assert "no credentials found" in err

    def test_lists_all_builds_without_tag(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(sys, "argv", ["prog", "quay.io/org/repo"])
        monkeypatch.setattr(
            quay_list_builds,
            "resolve_image_auth",
            lambda _urls, _token: (None, "fake-token"),
        )
        monkeypatch.setattr(
            quay_list_builds,
            "list_all_tags",
            lambda _urls, _token: self.FAKE_TAGS,
        )

        quay_list_builds.main()
        out = capsys.readouterr().out
        assert "3.4.0-1776274667" in out
        assert "3.4.0-1773328752" in out
        assert "3.3.1-1775076046" in out
        assert "All builds" in out
        assert "3 found" in out

    def test_no_builds_without_tag(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(sys, "argv", ["prog", "quay.io/org/repo"])
        monkeypatch.setattr(
            quay_list_builds,
            "resolve_image_auth",
            lambda _urls, _token: (None, "fake-token"),
        )
        monkeypatch.setattr(
            quay_list_builds,
            "list_all_tags",
            lambda _urls, _token: ["latest", "008cff3"],
        )

        quay_list_builds.main()
        out = capsys.readouterr().out
        assert "No builds found" in out

    def test_digest_lookup_finds_match(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(
            sys,
            "argv",
            ["prog", "quay.io/org/repo@sha256:targetdigest"],
        )
        monkeypatch.setattr(
            quay_list_builds,
            "resolve_image_auth",
            lambda _urls, _token: (None, "fake-token"),
        )
        monkeypatch.setattr(
            quay_list_builds,
            "list_all_tags",
            lambda _urls, _token: self.FAKE_TAGS,
        )

        from quayctllib import list_builds as lb_mod

        digest_map = {
            "3.4.0-1776274667": "sha256:targetdigest",
            "3.4.0-1773328752": "sha256:other",
            "3.3.1-1775076046": "sha256:other2",
        }
        monkeypatch.setattr(
            lb_mod,
            "resolve_to_platform_digest",
            lambda _u, tag, _a, _tok: digest_map[tag],
        )

        quay_list_builds.main()
        out = capsys.readouterr().out
        assert "3.4.0-1776274667" in out
        assert "1 found" in out
        assert "3.4.0-1773328752" not in out

    def test_digest_lookup_no_match(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(
            sys,
            "argv",
            ["prog", "quay.io/org/repo@sha256:missing"],
        )
        monkeypatch.setattr(
            quay_list_builds,
            "resolve_image_auth",
            lambda _urls, _token: (None, "fake-token"),
        )
        monkeypatch.setattr(
            quay_list_builds,
            "list_all_tags",
            lambda _urls, _token: self.FAKE_TAGS,
        )

        from quayctllib import list_builds as lb_mod

        monkeypatch.setattr(
            lb_mod,
            "resolve_to_platform_digest",
            lambda _u, _tag, _a, _tok: "sha256:nomatch",
        )

        quay_list_builds.main()
        out = capsys.readouterr().out
        assert "No build tags found" in out

    def test_show_digest_flag(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(
            sys,
            "argv",
            ["prog", "quay.io/org/repo:3.4.0", "--show-digest"],
        )
        monkeypatch.setattr(
            quay_list_builds,
            "resolve_image_auth",
            lambda _urls, _token: (None, "fake-token"),
        )
        monkeypatch.setattr(
            quay_list_builds,
            "list_all_tags",
            lambda _urls, _token: self.FAKE_TAGS,
        )

        from quayctllib import list_builds as lb_mod

        monkeypatch.setattr(
            lb_mod,
            "resolve_to_platform_digest",
            lambda _u, _tag, _a, _tok: "sha256:abcdef",
        )

        quay_list_builds.main()
        out = capsys.readouterr().out
        assert "sha256:abcdef" in out
        assert "Digest" in out

    def test_invalid_image_ref_exits(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import quay_list_builds

        monkeypatch.setattr(sys, "argv", ["prog", "noslash"])

        with pytest.raises(SystemExit, match="1"):
            quay_list_builds.main()
        err = capsys.readouterr().err
        assert "invalid image reference" in err
