# quay-list-builds

List all build tags matching a version prefix for a container image. Shows each build with its human-readable timestamp, sorted chronologically.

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
| `image` (positional) | Image reference with version prefix as tag (`server/repo:version`) | -- |
| `--token` | OAuth bearer token | -- |

## Examples

```bash
# Use an OAuth bearer token instead of podman/docker credentials
./quay_list_builds.py quay.io/myorg/myimage:3.4.0 --token <token>
```
