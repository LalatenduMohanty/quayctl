#!/usr/bin/env python3
"""List build tags for a Quay.io container image by version prefix."""

from __future__ import annotations

import argparse
import sys

from quayctllib.constants import DEFAULT_ARCH
from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError
from quayctllib.image import parse_image_repo
from quayctllib.list_builds import (
    _default_progress,
    filter_builds,
    find_builds_by_digest,
    format_build_line,
    resolve_build_digests,
)
from quayctllib.registry import RegistryURLs, list_all_tags, resolve_image_auth


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "List build tags for a Quay.io container image that match "
            "a version prefix, or look up a digest to find its tag. "
            "Examples: quay.io/org/repo:3.4.0, quay.io/org/repo, "
            "quay.io/org/repo@sha256:abc..."
        ),
    )
    parser.add_argument(
        "image",
        help=(
            "Image reference: server/repo[:tag] to list builds, "
            "or server/repo@sha256:digest to look up a digest"
        ),
    )
    parser.add_argument(
        "--token",
        help="OAuth bearer token; skips podman/docker credential lookup",
    )
    parser.add_argument(
        "--show-digest",
        action="store_true",
        help="resolve and display the manifest digest for each build tag",
    )
    parser.add_argument(
        "--arch",
        default=DEFAULT_ARCH,
        help=f"target architecture for multi-arch images (default: {DEFAULT_ARCH})",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        server, repo, version_prefix, digest = parse_image_repo(args.image)
        urls = RegistryURLs(server, repo)

        _creds, v2_token = resolve_image_auth(urls, args.token)

        print(f"Listing tags for {repo}...")
        all_tags = list_all_tags(urls, v2_token)

        if digest:
            matches = find_builds_by_digest(
                all_tags,
                digest,
                urls,
                v2_token,
                arch=args.arch,
                progress=_default_progress,
            )
            print(file=sys.stderr)
            if not matches:
                print(f"\nNo build tags found for digest {digest}.")
                return
            print(f"\nBuild tags matching digest ({len(matches)} found):\n")
            print(f"  {'Tag':<40} {'Build Date':<25} Digest")
            for build in matches:
                print(format_build_line(build, show_digest=True))
            print()
            return

        builds = filter_builds(all_tags, version_prefix)
        if not builds:
            if version_prefix:
                print(f"\nNo builds found matching '{version_prefix}'.")
            else:
                print("\nNo builds found.")
            return

        if args.show_digest:
            builds = resolve_build_digests(
                builds, urls, v2_token, arch=args.arch, progress=_default_progress
            )
            print(file=sys.stderr)

        if version_prefix:
            print(f"\nBuilds matching '{version_prefix}' ({len(builds)} found):\n")
        else:
            print(f"\nAll builds ({len(builds)} found):\n")

        header_line = f"  {'Tag':<40} {'Build Date'}"
        if args.show_digest:
            header_line += f"{'':>7}Digest"
        print(header_line)
        for build in builds:
            print(format_build_line(build, show_digest=args.show_digest))
        print()

    except (RegistryHTTPError, RegistryConnectionError, ValueError) as exc:
        msg = str(exc)
        if "no credentials found" in msg or "Authentication required" in msg:
            msg += " Log in via 'podman login' / 'docker login' or pass --token."
        print(f"Error: {msg}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
