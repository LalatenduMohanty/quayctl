"""Shared constants for quay-sec-tools."""

from __future__ import annotations

SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Negligible": 4,
    "Unknown": 5,
}
SCAN_STATUS_SCANNED = "scanned"
SCAN_STATUS_FAILED = "failed"
SCAN_STATUS_QUEUED = "queued"
SCAN_STATUS_UNSUPPORTED = "unsupported"
SCAN_STATUS_LAYER_TOO_LARGE = "manifest_layer_too_large"

MAX_DESCRIPTION_LENGTH = 300
HTTP_TIMEOUT_SECONDS = 30
TAG_PAGE_SIZE = 500
DEFAULT_ARCH = "amd64"
