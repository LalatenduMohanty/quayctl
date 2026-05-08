"""Tests for quayctllib.http."""

from __future__ import annotations

import urllib.error
import urllib.request
from email.message import Message
from typing import Any

import pytest

from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError
from quayctllib.http import (
    registry_head,
    registry_request,
    registry_request_with_headers,
)


class _FakeResponse:
    """Minimal stand-in for the object returned by ``urllib.request.urlopen``."""

    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self._body = body
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: Any) -> None:
        pass


class TestRegistryRequest:
    def test_returns_response_body(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "urllib.request.urlopen",
            lambda *_a, **_kw: _FakeResponse(b'{"tags":["v1"]}'),
        )
        body = registry_request("https://registry.invalid/v2/repo/tags/list")
        assert body == b'{"tags":["v1"]}'

    def test_forwards_headers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: list[urllib.request.Request] = []

        def _capture(req: urllib.request.Request, **_kw: Any) -> _FakeResponse:
            captured.append(req)
            return _FakeResponse(b"ok")

        monkeypatch.setattr("urllib.request.urlopen", _capture)
        registry_request(
            "https://registry.invalid/v2/",
            headers={"Authorization": "Bearer tok"},
        )
        assert captured[0].get_header("Authorization") == "Bearer tok"

    def test_raises_on_http_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _mock_urlopen(*_args: Any, **_kwargs: Any) -> None:
            raise urllib.error.HTTPError(
                "https://registry.invalid",
                500,
                "Server Error",
                {},
                None,  # type: ignore[arg-type]
            )

        monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen)
        with pytest.raises(RegistryHTTPError, match="HTTP 500"):
            registry_request("https://registry.invalid/v2/repo/tags/list")

    def test_raises_on_url_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _mock_urlopen(*_args: Any, **_kwargs: Any) -> None:
            raise urllib.error.URLError("Name resolution failed")

        monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen)
        with pytest.raises(RegistryConnectionError, match="could not connect"):
            registry_request("https://registry.invalid/v2/repo/tags/list")


class TestRegistryRequestWithHeaders:
    def test_returns_body_and_headers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "urllib.request.urlopen",
            lambda *_a, **_kw: _FakeResponse(
                b"body", {"Content-Type": "application/json"}
            ),
        )
        body, headers = registry_request_with_headers("https://r.invalid/v2/")
        assert body == b"body"
        assert headers["Content-Type"] == "application/json"

    def test_passes_custom_method(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: list[urllib.request.Request] = []

        def _capture(req: urllib.request.Request, **_kw: Any) -> _FakeResponse:
            captured.append(req)
            return _FakeResponse(b"")

        monkeypatch.setattr("urllib.request.urlopen", _capture)
        registry_request_with_headers("https://r.invalid/v2/", method="PUT")
        assert captured[0].get_method() == "PUT"


class TestRegistryHead:
    def test_returns_response_headers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "urllib.request.urlopen",
            lambda *_a, **_kw: _FakeResponse(
                b"", {"Docker-Content-Digest": "sha256:abc123"}
            ),
        )
        headers = registry_head("https://registry.invalid/v2/repo/manifests/latest")
        assert headers["Docker-Content-Digest"] == "sha256:abc123"

    def test_raises_on_http_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _mock_urlopen(*_args: Any, **_kwargs: Any) -> None:
            raise urllib.error.HTTPError(
                "https://registry.invalid",
                404,
                "Not Found",
                {},
                None,  # type: ignore[arg-type]
            )

        monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen)
        with pytest.raises(RegistryHTTPError, match="HTTP 404"):
            registry_head("https://registry.invalid/v2/repo/manifests/latest")

    def test_raises_on_url_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _mock_urlopen(*_args: Any, **_kwargs: Any) -> None:
            raise urllib.error.URLError("Connection refused")

        monkeypatch.setattr("urllib.request.urlopen", _mock_urlopen)
        with pytest.raises(RegistryConnectionError, match="could not connect"):
            registry_head("https://registry.invalid/v2/repo/manifests/latest")
