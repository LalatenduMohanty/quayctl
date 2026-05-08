"""Tests for quayctllib.image."""

from __future__ import annotations

from typing import ClassVar

import pytest

from quayctllib.image import (
    find_previous_build_tag,
    parse_build_tag,
    parse_image_ref,
    parse_image_repo,
)


class TestParseImageRef:
    def test_standard_reference(self) -> None:
        server, repo, tag = parse_image_ref("quay.io/myorg/images/myapp:v1.0")
        assert server == "quay.io"
        assert repo == "myorg/images/myapp"
        assert tag == "v1.0"

    def test_two_part_repo(self) -> None:
        server, repo, tag = parse_image_ref("quay.io/myorg/myimage:latest")
        assert server == "quay.io"
        assert repo == "myorg/myimage"
        assert tag == "latest"

    def test_deeply_nested_repo(self) -> None:
        server, repo, tag = parse_image_ref("registry.example.com/a/b/c/d:v1")
        assert server == "registry.example.com"
        assert repo == "a/b/c/d"
        assert tag == "v1"

    def test_no_colon_raises(self) -> None:
        with pytest.raises(ValueError, match="invalid image reference"):
            parse_image_ref("quay.io/myorg/myimage")

    def test_no_slash_raises(self) -> None:
        with pytest.raises(ValueError, match="invalid image reference"):
            parse_image_ref("noslash:latest")

    def test_sha256_ref_raises(self) -> None:
        with pytest.raises(ValueError, match="invalid image reference"):
            parse_image_ref("sha256:abc123def456")


class TestParseImageRepo:
    def test_with_tag(self) -> None:
        server, repo, tag, digest = parse_image_repo("quay.io/myorg/images/myapp:v1.0")
        assert server == "quay.io"
        assert repo == "myorg/images/myapp"
        assert tag == "v1.0"
        assert digest is None

    def test_without_tag(self) -> None:
        server, repo, tag, digest = parse_image_repo("quay.io/myorg/images/myapp")
        assert server == "quay.io"
        assert repo == "myorg/images/myapp"
        assert tag is None
        assert digest is None

    def test_two_part_repo_without_tag(self) -> None:
        server, repo, tag, digest = parse_image_repo("quay.io/myorg/myimage")
        assert server == "quay.io"
        assert repo == "myorg/myimage"
        assert tag is None
        assert digest is None

    def test_digest_reference(self) -> None:
        server, repo, tag, digest = parse_image_repo(
            "quay.io/myorg/images/myapp@sha256:71cde0e82158"
        )
        assert server == "quay.io"
        assert repo == "myorg/images/myapp"
        assert tag is None
        assert digest == "sha256:71cde0e82158"

    def test_no_slash_raises(self) -> None:
        with pytest.raises(ValueError, match="invalid image reference"):
            parse_image_repo("noslash")

    def test_sha256_ref_raises(self) -> None:
        with pytest.raises(ValueError, match="invalid image reference"):
            parse_image_repo("sha256:abc123def456")

    def test_no_slash_with_tag_raises(self) -> None:
        with pytest.raises(ValueError, match="invalid image reference"):
            parse_image_repo("noslash:latest")

    def test_no_slash_with_digest_raises(self) -> None:
        with pytest.raises(ValueError, match="invalid image reference"):
            parse_image_repo("noslash@sha256:abc123")


class TestParseBuildTag:
    def test_valid_semver_with_timestamp(self) -> None:
        result = parse_build_tag("3.4.0-1776274667")
        assert result == ("3.4.0", 1776274667)

    def test_valid_two_part_version(self) -> None:
        result = parse_build_tag("0.1-1744729883")
        assert result == ("0.1", 1744729883)

    def test_source_tag_returns_none(self) -> None:
        assert parse_build_tag("3.4.0-1776274667-source") is None

    def test_bare_version_returns_none(self) -> None:
        assert parse_build_tag("3.4.0") is None

    def test_commit_hash_returns_none(self) -> None:
        assert parse_build_tag("008cff3") is None

    def test_long_commit_hash_returns_none(self) -> None:
        assert parse_build_tag("008cff3093d5706591da3b0f946da1801cff96e9") is None

    def test_short_number_suffix_returns_none(self) -> None:
        assert parse_build_tag("v1-123") is None

    def test_bare_version_tag_returns_none(self) -> None:
        assert parse_build_tag("1.0") is None

    def test_latest_returns_none(self) -> None:
        assert parse_build_tag("latest") is None


class TestFindPreviousBuildTag:
    SAMPLE_TAGS: ClassVar[list[str]] = [
        "3.4.0-1773328752",
        "3.4.0-1773428606",
        "3.4.0-1773957977",
        "3.4.0-1774635932",
        "3.4.0-1775569200",
        "3.4.0-1775836626",
        "3.4.0-1776274667",
        "3.4.0-1777052637",
        "3.3.1-1775076046",
        "3.3.1-1775671404",
        "3.4.0-1776274667-source",
        "008cff3",
        "3.4.0",
        "latest",
    ]

    def test_finds_previous(self) -> None:
        result = find_previous_build_tag(self.SAMPLE_TAGS, "3.4.0-1776274667")
        assert result == "3.4.0-1775836626"

    def test_finds_previous_not_latest(self) -> None:
        result = find_previous_build_tag(self.SAMPLE_TAGS, "3.4.0-1777052637")
        assert result == "3.4.0-1776274667"

    def test_oldest_returns_none(self) -> None:
        result = find_previous_build_tag(self.SAMPLE_TAGS, "3.4.0-1773328752")
        assert result is None

    def test_different_version_prefix_ignored(self) -> None:
        result = find_previous_build_tag(self.SAMPLE_TAGS, "3.3.1-1775671404")
        assert result == "3.3.1-1775076046"

    def test_no_match_for_version(self) -> None:
        result = find_previous_build_tag(self.SAMPLE_TAGS, "9.9.9-1776274667")
        assert result is None

    def test_unparseable_current_tag(self) -> None:
        result = find_previous_build_tag(self.SAMPLE_TAGS, "latest")
        assert result is None

    def test_empty_tag_list(self) -> None:
        result = find_previous_build_tag([], "3.4.0-1776274667")
        assert result is None
