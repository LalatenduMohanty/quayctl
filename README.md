# quayctl

A command-line toolkit for [Quay.io](https://quay.io) container registries.

- No external dependencies -- uses only the Python standard library.
- Automatically picks up `podman login` / `docker login` credentials.
- The `quayctllib` package is a reusable library -- other projects can `from quayctllib import RegistryURLs, fetch_security_report` to interact with Quay programmatically.

## Tools

| Tool | Description | Docs |
|------|-------------|------|
| `quay_cve_diff.py` | Compare CVE reports between two builds to identify fixed and new vulnerabilities | [docs/quay-cve-diff.md](docs/quay-cve-diff.md) |
| `quay_vuln_report.py` | Download Clair vulnerability reports and export them as CSV files | [docs/quay-vuln-report.md](docs/quay-vuln-report.md) |
| `quay_list_builds.py` | List all build tags matching a version prefix, sorted chronologically | [docs/quay-list-builds.md](docs/quay-list-builds.md) |

## Prerequisites

- Python 3.12+
- `podman login quay.io` or `docker login quay.io` (for private repositories)

## Development

This project uses [Hatch](https://hatch.pypa.io/) for development tooling.

### Setup

```bash
pip install hatch
```

### Linting (ruff)

```bash
hatch run lint:check          # check for issues
hatch run lint:fix            # auto-fix what's possible
hatch run lint:format         # check formatting
hatch run lint:format-fix     # auto-format
hatch run lint:all            # run check + format together
```

### Type checking (mypy)

```bash
hatch run type:check
```

## Authentication

The scripts resolve credentials in this order:

1. **`--token` flag** -- OAuth bearer token, sent as `Authorization: Bearer <token>`
2. **Podman auth file** -- `$XDG_RUNTIME_DIR/containers/auth.json`
3. **Docker config** -- `~/.docker/config.json`
4. **No auth** -- unauthenticated request (public repositories only)

To generate an OAuth token via the Quay UI: Organization > Applications > Create New Application > Generate Token (select `repo:read` scope).

## API Reference

The tools call Quay REST API endpoints including:

```
GET /api/v1/repository/{repository}/manifest/{digest}/security?vulnerabilities=true
GET /api/v1/repository/{repository}/tag/?specificTag={tag}
```

- Requires `repo:read` OAuth scope.
- Returns JSON with Clair scan results.
- [Quay.io API documentation](https://docs.quay.io/api/)
