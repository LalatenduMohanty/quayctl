"""Custom exception types for registry and API interactions."""

from __future__ import annotations


class RegistryHTTPError(Exception):
    """An HTTP error from a registry or Quay API call."""

    def __init__(self, message: str, status_code: int = 0) -> None:
        super().__init__(message)
        self.status_code = status_code


class RegistryConnectionError(Exception):
    """Could not connect to the registry."""
