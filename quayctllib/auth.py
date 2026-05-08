"""Credential lookup and authentication header building."""

from __future__ import annotations

import base64
import json
import os


def find_credentials(server: str) -> str | None:
    """Look up base64-encoded credentials for *server* in podman/docker auth files."""
    auth_paths = [
        os.path.join(os.environ.get("XDG_RUNTIME_DIR", ""), "containers/auth.json"),
        os.path.expanduser("~/.docker/config.json"),
    ]
    for path in auth_paths:
        if not os.path.isfile(path):
            continue
        with open(path) as fh:
            data = json.load(fh)
        auths = data.get("auths", {})
        for key in (server, f"https://{server}", f"https://{server}/v2/"):
            entry = auths.get(key, {})
            if entry.get("auth"):
                return base64.b64decode(entry["auth"]).decode()
    return None


def auth_header(
    token: str | None = None,
    basic_credentials: str | None = None,
) -> dict[str, str]:
    """Return an Authorization header dict from a bearer token or basic credentials."""
    if token:
        return {"Authorization": f"Bearer {token}"}
    if basic_credentials:
        encoded = base64.b64encode(basic_credentials.encode()).decode()
        return {"Authorization": f"Basic {encoded}"}
    return {}
