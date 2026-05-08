# CLAUDE.md

Python 3.12+ CLI toolkit for Quay.io container image security analysis. Zero external runtime dependencies (stdlib only). Three commands: `quay-cve-diff` (compare CVEs between builds), `quay-vuln-report` (download vulnerability reports as CSV), and `quay-list-builds` (list build tags matching a version prefix).

## Development Commands

All commands use [Hatch](https://hatch.pypa.io/) as the task runner:

```sh
hatch run test:run          # run pytest suite
hatch run lint:check        # ruff check
hatch run lint:format       # check formatting (no changes)
hatch run lint:all          # check + format check (what CI runs)
hatch run lint:fix          # auto-fix lint issues
hatch run lint:format-fix   # auto-format code
hatch run type:check        # mypy strict type check
```

CI runs via GitHub Actions (`.github/workflows/ci.yml`): `test:run`, `lint:all`, and `type:check` — all three must pass.

## Architecture

Library package: `quayctllib/` — reusable modules for interacting with Quay.io (no CLI code, no argparse, no sys.exit).

```
quayctllib/
  __init__.py     Public API re-exports
  constants.py    Shared constants (severity order, timeouts, page size)
  exceptions.py   RegistryHTTPError, RegistryConnectionError
  auth.py         Credential lookup from podman/docker auth files
  http.py         urllib wrapper (registry_request, registry_head)
  image.py        Image reference parsing, build tag detection
  registry.py     OCI Distribution v2 API ops, RegistryURLs dataclass
  security.py     Clair security report fetching, vulnerability extraction
  cve_diff.py     CVE diff computation, report writing (ImageContext, DiffResult)
  vuln_report.py  Vulnerability report helpers (CSV writing, package summaries)
  list_builds.py  Build tag listing by version prefix (BuildInfo, filter_builds)
```

CLI scripts at repo root contain `main()`, argparse, and user-facing output:
- `quay_cve_diff.py` — compare CVEs between two image builds
- `quay_vuln_report.py` — download vulnerability reports as CSV
- `quay_list_builds.py` — list build tags matching a version prefix

Dependency flow (lower modules never import higher ones):
`constants/exceptions` → `auth` → `http` → `registry` → `security` → `cve_diff/vuln_report`

## Code Conventions

- `from __future__ import annotations` in every `.py` file
- Full PEP 484 type annotations on all functions (mypy strict: `disallow_untyped_defs = true`)
- Frozen dataclasses for immutable data (`RegistryURLs`), regular dataclasses for mutable bundles (`ImageContext`, `DiffResult`)
- Error output to `sys.stderr`, progress messages to `sys.stdout`
- `argparse` for CLI argument parsing
- No external runtime dependencies — stdlib only (`urllib`, `json`, `csv`, `argparse`, `dataclasses`)
- Line length: 88 characters
- Ruff rules: `E, W, F, I, UP, B, SIM, RUF`
- No decorative separator comments (no `# ---` or `# ===` banners)
- Commit messages: imperative mood, no trailing period (e.g., `Add tag pagination support`)

## Testing

Tests live in `tests/`, one file per `quayctllib/` module (e.g., `test_image.py` tests `quayctllib.image`).

- **Class-based organization**: group tests in `TestXxx` classes by function under test
- **Monkeypatching**: use `monkeypatch` to stub external calls (network, file I/O); never make real HTTP requests
- **Factory helpers**: `make_feature()` and `make_row()` in `tests/conftest.py` build test data
- **capsys**: capture and assert on stdout/stderr output
- **tmp_path**: use pytest's `tmp_path` fixture for any file I/O tests

When adding a new module to `quayctllib/`, create a corresponding `tests/test_<module>.py`.
