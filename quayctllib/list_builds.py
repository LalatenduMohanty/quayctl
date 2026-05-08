"""List build tags for a Quay.io container image by version prefix."""

from __future__ import annotations

import dataclasses
import sys
from collections.abc import Callable
from datetime import UTC, datetime

from quayctllib.constants import DEFAULT_ARCH
from quayctllib.image import parse_build_tag
from quayctllib.registry import RegistryURLs, resolve_to_platform_digest


@dataclasses.dataclass(frozen=True)
class BuildInfo:
    """A single build tag with its parsed version prefix and timestamp."""

    tag: str
    version: str
    timestamp: int
    digest: str | None = None


def filter_builds(
    all_tags: list[str], version_prefix: str | None = None
) -> list[BuildInfo]:
    """Filter tags to those matching a version prefix, sorted oldest-first.

    When version_prefix is None, returns all parseable build tags.
    """
    builds: list[BuildInfo] = []
    for tag in all_tags:
        parsed = parse_build_tag(tag)
        if not parsed:
            continue
        version, ts = parsed
        if version_prefix is None or version == version_prefix:
            builds.append(BuildInfo(tag=tag, version=version, timestamp=ts))
    builds.sort(key=lambda b: b.timestamp)
    return builds


def resolve_build_digests(
    builds: list[BuildInfo],
    urls: RegistryURLs,
    v2_token: str,
    arch: str = DEFAULT_ARCH,
    progress: Callable[[int, int], None] | None = None,
) -> list[BuildInfo]:
    """Resolve the platform-specific manifest digest for each build."""
    resolved: list[BuildInfo] = []
    total = len(builds)
    for i, build in enumerate(builds):
        if progress:
            progress(i + 1, total)
        digest = resolve_to_platform_digest(urls, build.tag, arch, v2_token)
        resolved.append(dataclasses.replace(build, digest=digest))
    return resolved


def find_builds_by_digest(
    all_tags: list[str],
    target_digest: str,
    urls: RegistryURLs,
    v2_token: str,
    arch: str = DEFAULT_ARCH,
    progress: Callable[[int, int], None] | None = None,
) -> list[BuildInfo]:
    """Find build tags whose platform-specific digest matches the target."""
    builds = filter_builds(all_tags)
    resolved = resolve_build_digests(
        builds, urls, v2_token, arch=arch, progress=progress
    )
    return [b for b in resolved if b.digest == target_digest]


def _default_progress(current: int, total: int) -> None:
    print(f"\rResolving digests... {current}/{total}", end="", file=sys.stderr)


def format_build_line(build: BuildInfo, show_digest: bool = False) -> str:
    """Format a BuildInfo as a human-readable line with tag and UTC date."""
    dt = datetime.fromtimestamp(build.timestamp, tz=UTC)
    date_str = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    line = f"  {build.tag:<40} {date_str}"
    if show_digest and build.digest:
        line += f"  {build.digest}"
    return line
