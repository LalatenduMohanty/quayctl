"""quay-sec-tools: library for Quay.io container image security analysis."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("quay-sec-tools")
except PackageNotFoundError:
    __version__ = "0.0.0"

from quayctllib.auth import auth_header, find_credentials
from quayctllib.constants import (
    DEFAULT_ARCH,
    SCAN_STATUS_FAILED,
    SCAN_STATUS_LAYER_TOO_LARGE,
    SCAN_STATUS_QUEUED,
    SCAN_STATUS_SCANNED,
    SCAN_STATUS_UNSUPPORTED,
)
from quayctllib.cve_diff import (
    DiffResult,
    ImageContext,
    compute_cve_diff,
    fetch_and_diff,
    resolve_previous_image,
    save_reports,
    write_diff_csv,
)
from quayctllib.exceptions import RegistryConnectionError, RegistryHTTPError
from quayctllib.image import (
    find_previous_build_tag,
    parse_build_tag,
    parse_image_ref,
    parse_image_repo,
)
from quayctllib.list_builds import (
    BuildInfo,
    filter_builds,
    find_builds_by_digest,
    format_build_line,
    resolve_build_digests,
)
from quayctllib.registry import (
    RegistryURLs,
    get_v2_bearer_token,
    list_all_tags,
    resolve_image_auth,
    resolve_platform_digest,
    resolve_tag_to_digest,
    resolve_to_platform_digest,
)
from quayctllib.security import extract_vuln_rows, fetch_security_report
from quayctllib.vuln_report import (
    extract_package_summary,
    parse_quay_url,
    write_all_vulnerabilities,
    write_high_critical,
    write_package_summary,
    write_vuln_csv,
)

__all__ = [
    "DEFAULT_ARCH",
    "SCAN_STATUS_FAILED",
    "SCAN_STATUS_LAYER_TOO_LARGE",
    "SCAN_STATUS_QUEUED",
    "SCAN_STATUS_SCANNED",
    "SCAN_STATUS_UNSUPPORTED",
    "BuildInfo",
    "DiffResult",
    "ImageContext",
    "RegistryConnectionError",
    "RegistryHTTPError",
    "RegistryURLs",
    "__version__",
    "auth_header",
    "compute_cve_diff",
    "extract_package_summary",
    "extract_vuln_rows",
    "fetch_and_diff",
    "fetch_security_report",
    "filter_builds",
    "find_builds_by_digest",
    "find_credentials",
    "find_previous_build_tag",
    "format_build_line",
    "get_v2_bearer_token",
    "list_all_tags",
    "parse_build_tag",
    "parse_image_ref",
    "parse_image_repo",
    "parse_quay_url",
    "resolve_build_digests",
    "resolve_image_auth",
    "resolve_platform_digest",
    "resolve_previous_image",
    "resolve_tag_to_digest",
    "resolve_to_platform_digest",
    "save_reports",
    "write_all_vulnerabilities",
    "write_diff_csv",
    "write_high_critical",
    "write_package_summary",
    "write_vuln_csv",
]
