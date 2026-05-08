"""Tests for quayctllib.registry."""

from __future__ import annotations

import json

import pytest

import quayctllib.registry as registry_mod
from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError
from quayctllib.registry import (
    RegistryURLs,
    get_v2_bearer_token,
    list_all_tags,
    resolve_image_auth,
    resolve_platform_digest,
    resolve_tag_to_digest,
    resolve_to_platform_digest,
)


class TestRegistryURLs:
    def test_security_report_url(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        result = urls.security_report("sha256:abc123")
        assert result == (
            "https://quay.io/api/v1/repository/org/repo"
            "/manifest/sha256:abc123/security?vulnerabilities=true"
        )

    def test_v2_auth_url(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        result = urls.v2_auth()
        assert "https://quay.io/v2/auth?" in result
        assert "service=quay.io" in result
        assert "scope=repository%3Aorg%2Frepo%3Apull" in result

    def test_v2_manifest_url(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        assert (
            urls.v2_manifest("sha256:abc")
            == "https://quay.io/v2/org/repo/manifests/sha256:abc"
        )

    def test_v2_manifest_url_with_tag(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        assert urls.v2_manifest("v1.0") == "https://quay.io/v2/org/repo/manifests/v1.0"

    def test_v2_tags_url_default_page_size(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        assert urls.v2_tags() == "https://quay.io/v2/org/repo/tags/list?n=500"

    def test_v2_tags_url_custom_page_size(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        assert urls.v2_tags(100) == "https://quay.io/v2/org/repo/tags/list?n=100"

    def test_absolute_url_relative_path(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        assert (
            urls.absolute_url("/v2/org/repo/tags/list?last=abc")
            == "https://quay.io/v2/org/repo/tags/list?last=abc"
        )

    def test_absolute_url_already_absolute(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        full = "https://quay.io/v2/org/repo/tags/list?last=abc"
        assert urls.absolute_url(full) == full

    def test_deeply_nested_repo(self) -> None:
        urls = RegistryURLs("registry.example.com", "a/b/c/d")
        assert (
            urls.v2_manifest("latest")
            == "https://registry.example.com/v2/a/b/c/d/manifests/latest"
        )

    def test_frozen_dataclass(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(AttributeError):
            urls.server = "other.io"  # type: ignore[misc]

    def test_equality_same_origin(self) -> None:
        a = RegistryURLs("quay.io", "org/repo")
        b = RegistryURLs("quay.io", "org/repo")
        assert a == b

    def test_equality_different_origin(self) -> None:
        a = RegistryURLs("quay.io", "org/repo-a")
        b = RegistryURLs("quay.io", "org/repo-b")
        assert a != b


class TestResolveImageAuth:
    def test_returns_token_when_provided(self) -> None:
        urls = RegistryURLs("quay.io", "org/repo")
        creds, token = resolve_image_auth(urls, "my-token")
        assert creds is None
        assert token == "my-token"

    def test_exchanges_credentials_for_v2_token(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_mod, "find_credentials", lambda _server: "user:pass"
        )
        monkeypatch.setattr(
            registry_mod,
            "get_v2_bearer_token",
            lambda _urls, _creds: "v2-bearer",
        )
        urls = RegistryURLs("quay.io", "org/repo")
        creds, token = resolve_image_auth(urls, None)
        assert creds == "user:pass"
        assert token == "v2-bearer"

    def test_raises_when_no_credentials(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(registry_mod, "find_credentials", lambda _server: None)
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryConnectionError, match="no credentials found"):
            resolve_image_auth(urls, None)


class TestGetV2BearerToken:
    def test_returns_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            registry_mod,
            "registry_request",
            lambda _url, **_kw: json.dumps({"token": "abc123"}).encode(),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        assert get_v2_bearer_token(urls, "user:pass") == "abc123"

    def test_raises_on_missing_token_field(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_mod,
            "registry_request",
            lambda _url, **_kw: json.dumps({"access_token": "x"}).encode(),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="did not contain a token"):
            get_v2_bearer_token(urls, "user:pass")

    def test_raises_on_http_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _fail(_url: str, **_kw: object) -> bytes:
            raise RegistryHTTPError("HTTP 401", status_code=401)

        monkeypatch.setattr(registry_mod, "registry_request", _fail)
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="token exchange failed"):
            get_v2_bearer_token(urls, "bad:creds")


class TestResolveTagToDigest:
    def test_returns_digest_and_is_list_false(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_mod,
            "registry_head",
            lambda _url, **_kw: {
                "Docker-Content-Digest": "sha256:aaa",
                "Content-Type": "application/vnd.docker.distribution.manifest.v2+json",
            },
        )
        urls = RegistryURLs("quay.io", "org/repo")
        digest, is_list = resolve_tag_to_digest(urls, "v1.0", "tok")
        assert digest == "sha256:aaa"
        assert is_list is False

    def test_returns_is_list_true_for_oci_index(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_mod,
            "registry_head",
            lambda _url, **_kw: {
                "Docker-Content-Digest": "sha256:bbb",
                "Content-Type": "application/vnd.oci.image.index.v1+json",
            },
        )
        urls = RegistryURLs("quay.io", "org/repo")
        digest, is_list = resolve_tag_to_digest(urls, "v2.0", "tok")
        assert digest == "sha256:bbb"
        assert is_list is True

    def test_raises_on_404(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _fail(_url: str, **_kw: object) -> dict[str, str]:
            raise RegistryHTTPError("HTTP 404", status_code=404)

        monkeypatch.setattr(registry_mod, "registry_head", _fail)
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="not found"):
            resolve_tag_to_digest(urls, "missing", "tok")

    def test_raises_on_non_404_http_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fail(_url: str, **_kw: object) -> dict[str, str]:
            raise RegistryHTTPError("HTTP 500", status_code=500)

        monkeypatch.setattr(registry_mod, "registry_head", _fail)
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="HTTP error resolving tag"):
            resolve_tag_to_digest(urls, "v1.0", "tok")

    def test_raises_on_missing_digest_header(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_mod,
            "registry_head",
            lambda _url, **_kw: {"Content-Type": "application/json"},
        )
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(RegistryHTTPError, match="Docker-Content-Digest"):
            resolve_tag_to_digest(urls, "v1.0", "tok")


class TestResolvePlatformDigest:
    def test_finds_correct_arch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        index = {
            "manifests": [
                {"digest": "sha256:arm", "platform": {"architecture": "arm64"}},
                {"digest": "sha256:amd", "platform": {"architecture": "amd64"}},
            ]
        }
        monkeypatch.setattr(
            registry_mod,
            "registry_request",
            lambda _url, **_kw: json.dumps(index).encode(),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        result = resolve_platform_digest(urls, "sha256:idx", "amd64", "tok")
        assert result == "sha256:amd"

    def test_raises_on_missing_arch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        index = {
            "manifests": [
                {"digest": "sha256:arm", "platform": {"architecture": "arm64"}},
            ]
        }
        monkeypatch.setattr(
            registry_mod,
            "registry_request",
            lambda _url, **_kw: json.dumps(index).encode(),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        with pytest.raises(ValueError, match=r"amd64.*not found.*arm64"):
            resolve_platform_digest(urls, "sha256:idx", "amd64", "tok")


class TestResolveToPlatformDigest:
    def test_single_manifest_returns_digest_directly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_mod,
            "resolve_tag_to_digest",
            lambda _urls, _tag, _tok: ("sha256:single", False),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        assert resolve_to_platform_digest(urls, "v1", "amd64", "tok") == "sha256:single"

    def test_manifest_list_delegates_to_platform_digest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            registry_mod,
            "resolve_tag_to_digest",
            lambda _urls, _tag, _tok: ("sha256:idx", True),
        )
        monkeypatch.setattr(
            registry_mod,
            "resolve_platform_digest",
            lambda _urls, _digest, _arch, _tok: "sha256:platform",
        )
        urls = RegistryURLs("quay.io", "org/repo")
        assert (
            resolve_to_platform_digest(urls, "v1", "amd64", "tok") == "sha256:platform"
        )


class TestListAllTags:
    def test_single_page(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            registry_mod,
            "registry_request_with_headers",
            lambda _url, **_kw: (
                json.dumps({"tags": ["v1", "v2"]}).encode(),
                {},
            ),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        assert list_all_tags(urls, "tok") == ["v1", "v2"]

    def test_multiple_pages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        call_count = 0

        def _paginated(_url: str, **_kw: object) -> tuple[bytes, dict[str, str]]:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return (
                    json.dumps({"tags": ["v1"]}).encode(),
                    {"Link": '</v2/org/repo/tags/list?last=v1&n=500>; rel="next"'},
                )
            return (json.dumps({"tags": ["v2"]}).encode(), {})

        monkeypatch.setattr(registry_mod, "registry_request_with_headers", _paginated)
        urls = RegistryURLs("quay.io", "org/repo")
        assert list_all_tags(urls, "tok") == ["v1", "v2"]

    def test_empty_tags(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            registry_mod,
            "registry_request_with_headers",
            lambda _url, **_kw: (json.dumps({"tags": []}).encode(), {}),
        )
        urls = RegistryURLs("quay.io", "org/repo")
        assert list_all_tags(urls, "tok") == []
