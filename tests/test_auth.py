"""Tests for quayctllib.auth."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from quayctllib.auth import auth_header, find_credentials


class TestAuthHeader:
    def test_bearer_token(self) -> None:
        result = auth_header(token="my-token")
        assert result == {"Authorization": "Bearer my-token"}

    def test_basic_credentials(self) -> None:
        result = auth_header(basic_credentials="user:pass")
        assert "Authorization" in result
        assert result["Authorization"].startswith("Basic ")

    def test_bearer_takes_precedence(self) -> None:
        result = auth_header(token="tok", basic_credentials="user:pass")
        assert result["Authorization"] == "Bearer tok"

    def test_no_credentials_returns_empty(self) -> None:
        assert auth_header() == {}


def _write_auth_json(path: Path, auths: dict[str, dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"auths": auths}))


def _encode_creds(creds: str) -> str:
    return base64.b64encode(creds.encode()).decode()


class TestFindCredentials:
    def test_finds_credentials_in_xdg_runtime_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        auth_file = tmp_path / "containers" / "auth.json"
        _write_auth_json(auth_file, {"quay.io": {"auth": _encode_creds("u:p")}})
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        monkeypatch.setattr("os.path.expanduser", lambda _p: "/nonexistent")

        assert find_credentials("quay.io") == "u:p"

    def test_finds_credentials_in_docker_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        docker_cfg = tmp_path / ".docker" / "config.json"
        _write_auth_json(docker_cfg, {"quay.io": {"auth": _encode_creds("d:k")}})
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        monkeypatch.setattr(
            "os.path.expanduser",
            lambda p: str(tmp_path / p.removeprefix("~/")),
        )

        assert find_credentials("quay.io") == "d:k"

    def test_matches_https_prefix_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        auth_file = tmp_path / "containers" / "auth.json"
        _write_auth_json(auth_file, {"https://quay.io": {"auth": _encode_creds("u:p")}})
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        monkeypatch.setattr("os.path.expanduser", lambda _p: "/nonexistent")

        assert find_credentials("quay.io") == "u:p"

    def test_matches_https_v2_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        auth_file = tmp_path / "containers" / "auth.json"
        _write_auth_json(
            auth_file, {"https://quay.io/v2/": {"auth": _encode_creds("u:p")}}
        )
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        monkeypatch.setattr("os.path.expanduser", lambda _p: "/nonexistent")

        assert find_credentials("quay.io") == "u:p"

    def test_no_matching_server_returns_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        auth_file = tmp_path / "containers" / "auth.json"
        _write_auth_json(
            auth_file, {"registry.example.com": {"auth": _encode_creds("u:p")}}
        )
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
        monkeypatch.setattr("os.path.expanduser", lambda _p: "/nonexistent")

        assert find_credentials("quay.io") is None

    def test_no_auth_files_returns_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        monkeypatch.setattr("os.path.expanduser", lambda _p: "/nonexistent")

        assert find_credentials("quay.io") is None

    def test_xdg_path_takes_priority(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        xdg_file = tmp_path / "xdg" / "containers" / "auth.json"
        _write_auth_json(xdg_file, {"quay.io": {"auth": _encode_creds("xdg:cred")}})

        docker_dir = tmp_path / "home"
        docker_file = docker_dir / ".docker" / "config.json"
        encoded = _encode_creds("docker:cred")
        _write_auth_json(docker_file, {"quay.io": {"auth": encoded}})

        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "xdg"))
        monkeypatch.setattr(
            "os.path.expanduser",
            lambda p: str(docker_dir / p.removeprefix("~/")),
        )

        assert find_credentials("quay.io") == "xdg:cred"
