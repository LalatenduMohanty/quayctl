"""Image reference and build tag parsing utilities."""

from __future__ import annotations

import re


def parse_image_ref(ref: str) -> tuple[str, str, str]:
    """Parse an image reference into (server, repo, tag).

    Example: 'quay.io/myorg/myimage:v1.0'
      -> ('quay.io', 'myorg/myimage', 'v1.0')
    """
    if ":" not in ref or ref.startswith("sha256:"):
        raise ValueError(
            f"invalid image reference '{ref}'. Expected format: server/repo:tag"
        )

    last_colon = ref.rfind(":")
    image_part = ref[:last_colon]
    tag = ref[last_colon + 1 :]

    parts = image_part.split("/")
    if len(parts) < 2:
        raise ValueError(
            f"invalid image reference '{ref}'. Expected format: server/repo:tag"
        )

    server = parts[0]
    repo = "/".join(parts[1:])
    return server, repo, tag


def parse_image_repo(ref: str) -> tuple[str, str, str | None, str | None]:
    """Parse an image reference into (server, repo, tag, digest).

    Tag and digest are both optional.

    Examples:
      'quay.io/myorg/myimage'
        -> ('quay.io', 'myorg/myimage', None, None)
      'quay.io/myorg/myimage:v1.0'
        -> ('quay.io', 'myorg/myimage', 'v1.0', None)
      'quay.io/myorg/myimage@sha256:71cde...'
        -> ('quay.io', 'myorg/myimage', None, 'sha256:71cde...')
    """
    if ref.startswith("sha256:"):
        raise ValueError(
            f"invalid image reference '{ref}'. "
            "Expected format: server/repo[:tag|@sha256:digest]"
        )

    tag: str | None = None
    digest: str | None = None

    if "@sha256:" in ref:
        at_idx = ref.index("@sha256:")
        image_part = ref[:at_idx]
        digest = ref[at_idx + 1 :]
    elif ":" in ref:
        last_colon = ref.rfind(":")
        image_part = ref[:last_colon]
        tag = ref[last_colon + 1 :]
    else:
        image_part = ref

    parts = image_part.split("/")
    if len(parts) < 2:
        raise ValueError(
            f"invalid image reference '{ref}'. "
            "Expected format: server/repo[:tag|@sha256:digest]"
        )

    server = parts[0]
    repo = "/".join(parts[1:])
    return server, repo, tag, digest


def parse_build_tag(tag: str) -> tuple[str, int] | None:
    """Parse a build tag like '3.4.0-1776274667' into (version_prefix, timestamp).

    Returns None for tags that don't match the expected pattern or end with
    '-source'.
    """
    if tag.endswith("-source"):
        return None
    match = re.match(r"^(.+)-(\d{10,})$", tag)
    if not match:
        return None
    return match.group(1), int(match.group(2))


def find_previous_build_tag(all_tags: list[str], current_tag: str) -> str | None:
    """Find the previous build tag with the same version prefix."""
    current_parsed = parse_build_tag(current_tag)
    if not current_parsed:
        return None

    current_version, current_ts = current_parsed

    candidates: list[tuple[int, str]] = []
    for tag in all_tags:
        parsed = parse_build_tag(tag)
        if not parsed:
            continue
        version, ts = parsed
        if version == current_version and ts < current_ts:
            candidates.append((ts, tag))

    if not candidates:
        return None

    candidates.sort()
    return candidates[-1][1]
