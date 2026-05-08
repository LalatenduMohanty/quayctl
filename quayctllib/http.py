"""Low-level HTTP helpers wrapping urllib for registry interactions."""

from __future__ import annotations

import urllib.error
import urllib.request

from quayctllib.constants import HTTP_TIMEOUT_SECONDS
from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError


def registry_request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
) -> bytes:
    """Execute an HTTP request and return the response body bytes.

    Raises RegistryHTTPError on HTTP errors and RegistryConnectionError on
    network failures.
    """
    body, _ = registry_request_with_headers(url, headers=headers, method=method)
    return body


def registry_request_with_headers(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
) -> tuple[bytes, dict[str, str]]:
    """Execute an HTTP request and return (body_bytes, response_headers).

    Raises RegistryHTTPError on HTTP errors and RegistryConnectionError on
    network failures.
    """
    req = urllib.request.Request(url, method=method)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            return resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        raise RegistryHTTPError(
            f"HTTP {exc.code} from {url}", status_code=exc.code
        ) from exc
    except urllib.error.URLError as exc:
        raise RegistryConnectionError(
            f"could not connect to server: {exc.reason}"
        ) from exc


def registry_head(
    url: str,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, str]:
    """Execute a HEAD request and return response headers as a dict.

    Raises RegistryHTTPError / RegistryConnectionError on failure.
    """
    _, resp_headers = registry_request_with_headers(url, headers=headers, method="HEAD")
    return resp_headers
