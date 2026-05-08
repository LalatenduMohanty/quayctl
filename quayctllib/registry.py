"""Registry URL builder and OCI Distribution v2 API operations."""

from __future__ import annotations

import dataclasses
import json
import re
import urllib.parse
from typing import Any

from quayctllib.auth import auth_header, find_credentials
from quayctllib.constants import TAG_PAGE_SIZE
from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError
from quayctllib.http import (
    registry_head,
    registry_request,
    registry_request_with_headers,
)

OCI_MANIFEST_ACCEPT = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.docker.distribution.manifest.v2+json, "
    "application/vnd.oci.image.manifest.v1+json"
)

MANIFEST_LIST_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}


@dataclasses.dataclass(frozen=True)
class RegistryURLs:
    """Centralised URL builder for Quay API v1 and OCI Distribution v2 endpoints."""

    server: str
    repo: str

    @property
    def _base(self) -> str:
        return f"https://{self.server}"

    def security_report(self, digest: str) -> str:
        return (
            f"{self._base}/api/v1/repository/{self.repo}"
            f"/manifest/{digest}/security?vulnerabilities=true"
        )

    def v2_auth(self) -> str:
        params = urllib.parse.urlencode(
            {"service": self.server, "scope": f"repository:{self.repo}:pull"}
        )
        return f"{self._base}/v2/auth?{params}"

    def v2_manifest(self, reference: str) -> str:
        return f"{self._base}/v2/{self.repo}/manifests/{reference}"

    def v2_tags(self, page_size: int = TAG_PAGE_SIZE) -> str:
        return f"{self._base}/v2/{self.repo}/tags/list?n={page_size}"

    def absolute_url(self, path: str) -> str:
        """Turn a server-relative path into an absolute URL."""
        if path.startswith("/"):
            return f"{self._base}{path}"
        return path


def get_v2_bearer_token(urls: RegistryURLs, basic_credentials: str) -> str:
    """Exchange podman/docker credentials for a v2 registry bearer token."""
    url = urls.v2_auth()
    headers = auth_header(basic_credentials=basic_credentials)
    try:
        body = registry_request(url, headers=headers)
    except RegistryHTTPError as exc:
        raise RegistryHTTPError(
            f"v2 token exchange failed. Verify your login for {urls.server}."
        ) from exc
    data: dict[str, Any] = json.loads(body)
    token = data.get("token")
    if not token:
        raise RegistryHTTPError("v2 auth response did not contain a token.")
    result: str = token
    return result


def resolve_image_auth(urls: RegistryURLs, token: str | None) -> tuple[str | None, str]:
    """Resolve credentials and obtain a v2 bearer token for an image.

    Returns (basic_credentials, v2_token).
    """
    if token:
        return None, token

    basic_credentials = find_credentials(urls.server)
    if basic_credentials:
        v2_token = get_v2_bearer_token(urls, basic_credentials)
        return basic_credentials, v2_token

    raise RegistryConnectionError(f"no credentials found for {urls.server}.")


def resolve_tag_to_digest(
    urls: RegistryURLs, tag: str, v2_token: str
) -> tuple[str, bool]:
    """Resolve a tag to its manifest digest via the v2 API.

    Returns (digest, is_manifest_list).
    """
    url = urls.v2_manifest(tag)
    headers = {**auth_header(token=v2_token), "Accept": OCI_MANIFEST_ACCEPT}
    try:
        resp_headers = registry_head(url, headers=headers)
    except RegistryHTTPError as exc:
        if exc.status_code == 404:
            raise RegistryHTTPError(
                f"tag '{tag}' not found in {urls.repo}.",
                status_code=404,
            ) from exc
        raise RegistryHTTPError(
            f"HTTP error resolving tag '{tag}': {exc}",
            status_code=exc.status_code,
        ) from exc
    digest = resp_headers.get("Docker-Content-Digest", "")
    if not digest:
        raise RegistryHTTPError(
            f"registry did not return Docker-Content-Digest header for tag '{tag}'."
        )
    content_type = resp_headers.get("Content-Type", "")
    is_list = content_type in MANIFEST_LIST_TYPES
    return digest, is_list


def resolve_platform_digest(
    urls: RegistryURLs, index_digest: str, arch: str, v2_token: str
) -> str:
    """Extract the platform-specific manifest digest from a manifest index."""
    url = urls.v2_manifest(index_digest)
    headers = {**auth_header(token=v2_token), "Accept": OCI_MANIFEST_ACCEPT}
    body = registry_request(url, headers=headers)
    data: dict[str, Any] = json.loads(body)

    manifests = data.get("manifests", [])
    available_archs = []
    for m in manifests:
        platform = m.get("platform", {})
        m_arch = platform.get("architecture", "")
        available_archs.append(m_arch)
        if m_arch == arch:
            result: str = m["digest"]
            return result

    raise ValueError(
        f"architecture '{arch}' not found in manifest index. "
        f"Available: {', '.join(available_archs)}"
    )


def resolve_to_platform_digest(
    urls: RegistryURLs, tag: str, arch: str, v2_token: str
) -> str:
    """Resolve a tag to its platform-specific manifest digest."""
    digest, is_list = resolve_tag_to_digest(urls, tag, v2_token)
    if is_list:
        return resolve_platform_digest(urls, digest, arch, v2_token)
    return digest


def list_all_tags(urls: RegistryURLs, v2_token: str) -> list[str]:
    """List all tags for a repository, handling pagination."""
    all_tags: list[str] = []
    next_url: str | None = urls.v2_tags(TAG_PAGE_SIZE)
    headers = auth_header(token=v2_token)

    while next_url:
        body, resp_headers = registry_request_with_headers(next_url, headers=headers)
        data: dict[str, Any] = json.loads(body)
        all_tags.extend(data.get("tags", []))

        link_header = resp_headers.get("Link", "")
        if 'rel="next"' in link_header:
            match = re.search(r"<([^>]+)>", link_header)
            next_url = urls.absolute_url(match.group(1)) if match else None
        else:
            next_url = None

    return all_tags
