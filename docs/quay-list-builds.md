# quay-list-builds

List build tags for a container image, optionally filtered by version prefix. Can also look up which build tag corresponds to a manifest digest. Shows each build with its human-readable timestamp, sorted chronologically.

## Quick Start

```bash
# 1. Log in (if the repository is private)
podman login quay.io

# 2. List all builds for a version prefix:
./quay_list_builds.py quay.io/myorg/myimage:3.4.0
```

This prints a chronologically sorted list:

```
Listing tags for myorg/myimage...

Builds matching '3.4.0' (7 found):

  Tag                                      Build Date
  3.4.0-1773425522                         2026-03-13 18:12:02 UTC
  3.4.0-1777052628                         2026-04-24 17:43:48 UTC
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `image` (positional) | Image reference: `server/repo[:tag]` to list builds, or `server/repo@sha256:digest` to look up a digest | -- |
| `--token` | OAuth bearer token (skips podman/docker credential lookup) | -- |
| `--show-digest` | Resolve and display the manifest digest for each build tag | off |
| `--arch` | Target architecture for multi-arch images | `amd64` |

## Examples

```bash
# List all builds (no version filter)
./quay_list_builds.py quay.io/myorg/myimage

# Filter by version prefix
./quay_list_builds.py quay.io/myorg/myimage:3.4.0

# Look up which build tag corresponds to a digest
./quay_list_builds.py quay.io/myorg/myimage@sha256:abc123...

# Show manifest digests alongside each build
./quay_list_builds.py quay.io/myorg/myimage --show-digest

# Use a different architecture
./quay_list_builds.py quay.io/myorg/myimage --arch arm64

# Use an OAuth bearer token instead of podman/docker credentials
./quay_list_builds.py quay.io/myorg/myimage:3.4.0 --token <token>
```
