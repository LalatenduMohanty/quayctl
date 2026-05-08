# quay-vuln-report

Download security scanner (Clair) vulnerability reports and export them as CSV files. Accepts either a Quay UI URL or explicit `--repo` / `--digest` arguments.

## Quick Start

```bash
# 1. Log in (if the repository is private)
podman login quay.io

# 2. Copy the vulnerability-tab URL from your browser and run:
./quay_vuln_report.py "https://quay.io/repository/myorg/myimage/manifest/sha256:abc123...?tab=vulnerabilities"
```

This produces three CSV files organized by image name and digest:

```
csvs/myimage/abc123456789/
    all-vulnerabilities.csv
    high-critical-vulnerabilities.csv
    vulnerability-summary-by-package.csv
```

## Usage

### From a Quay UI URL

```bash
./quay_vuln_report.py "https://quay.io/repository/myorg/myimage/manifest/sha256:e47f7c2cb1...?tab=vulnerabilities"
```

The script extracts the server, repository path, and digest from the URL automatically. Query parameters like `?tab=vulnerabilities` are ignored.

### From repository and digest

```bash
./quay_vuln_report.py \
  --repo myorg/myimage \
  --digest sha256:e47f7c2cb1ce788efec9948684035d1884313844bbd55e454008f93e9abe7273
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `url` (positional) | Full Quay UI vulnerability page URL | -- |
| `--repo` | Repository path (e.g. `org/repo/name`) | -- |
| `--digest` | Manifest digest (e.g. `sha256:abc123...`) | -- |
| `--server` | Quay server hostname | `quay.io` |
| `--token` | OAuth bearer token (skips credential file lookup) | -- |
| `-o`, `--output-dir` | Base output directory | `csvs` |
| `--json` | Also save the raw JSON report | off |

Either a `url` **or** both `--repo` and `--digest` are required.

## Examples

```bash
# Save reports to a specific directory
./quay_vuln_report.py "https://quay.io/repository/myorg/myimage/manifest/sha256:abc123..." \
  -o ./reports

# Include the raw JSON alongside CSVs
./quay_vuln_report.py --repo myorg/myimage --digest sha256:abc123... --json

# Use an OAuth bearer token instead of podman/docker credentials
./quay_vuln_report.py --repo myorg/myimage --digest sha256:abc123... --token <token>

# Use a self-hosted Quay instance
./quay_vuln_report.py --repo myorg/myimage --digest sha256:abc123... --server quay.example.com
```

## Output Files

Reports are saved under `<output-dir>/<image-name>/<short-sha>/`, where `<short-sha>` is the first 12 characters of the manifest digest. This keeps reports for different image versions separate and easy to compare.

```
csvs/
  myimage/
    e47f7c2cb1ce/
      all-vulnerabilities.csv
      high-critical-vulnerabilities.csv
      vulnerability-summary-by-package.csv
    a1b2c3d4e5f6/
      ...
```

| File | Contents |
|------|----------|
| `all-vulnerabilities.csv` | Every vulnerability, sorted by severity |
| `high-critical-vulnerabilities.csv` | Critical and High severity only |
| `vulnerability-summary-by-package.csv` | Per-package counts by severity |

### CSV columns

**Vulnerability files** (`all` and `high-critical`):

| Column | Description |
|--------|-------------|
| CVE | CVE identifier (e.g. `CVE-2026-4519`) |
| Severity | `Critical`, `High`, `Medium`, or `Low` |
| Package | Affected package name |
| Installed_Version | Version present in the image |
| Fixed_By | Version that resolves the CVE (blank if no fix available) |
| Description | Brief description (truncated to 300 characters) |
| Link | Primary reference URL |

**Package summary file**:

| Column | Description |
|--------|-------------|
| Package | Package name |
| Version | Installed version |
| Total_Vulns | Total vulnerability count |
| Critical | Count of Critical severity |
| High | Count of High severity |
| Medium | Count of Medium severity |
| Low | Count of Low severity |

### Sample output

```
$ ./quay_vuln_report.py "https://quay.io/repository/myorg/myimage/manifest/sha256:e47f7c2cb1..."

Fetching security report for myorg/myimage @ sha256:e47f7c2cb1ce7...
Found 63 vulnerabilities across 546 packages.
  csvs/myimage/e47f7c2cb1ce/all-vulnerabilities.csv (63 rows)
  csvs/myimage/e47f7c2cb1ce/high-critical-vulnerabilities.csv (7 rows)
  csvs/myimage/e47f7c2cb1ce/vulnerability-summary-by-package.csv (17 rows)
Done.
```
