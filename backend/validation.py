"""Input validation and structured JSON response contracts for KVM Manager."""

from __future__ import annotations

import math
import os
import re
from pathlib import PurePosixPath
from typing import Any

SCHEMA_VERSION = 1

PRODUCTION_URI = "qemu:///system"
TEST_URI = "test:///default"
ALLOWED_URIS = frozenset({PRODUCTION_URI, TEST_URI})

# Creation name rules: starts with alphanumeric, 1..100 chars total,
# only ASCII letters, digits, dot, underscore, hyphen.
# Uses \A...\Z (never $) so trailing newlines are strictly rejected.
_NAME_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}\Z")

# Standard 36-character RFC 4122 UUID format (strictly no trailing newline).
_UUID_RE = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)

DEFAULT_TIMEOUT_SECONDS = 10.0
MIN_TIMEOUT_SECONDS = 0.5
MAX_TIMEOUT_SECONDS = 120.0


class BackendError(Exception):
    """Structured error mapped directly to the backend JSON error envelope."""

    def __init__(self, code: str, message: str, details: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details


def ok_response(data: Any, *, request_id: str | None = None) -> dict[str, Any]:
    """Build a standardized success response envelope."""
    payload: dict[str, Any] = {
        "ok": True,
        "schemaVersion": SCHEMA_VERSION,
        "data": data,
    }
    if request_id is not None:
        payload["id"] = request_id
    return payload


def error_response(
    code: str,
    message: str,
    *,
    details: Any = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Build a standardized error response envelope."""
    err: dict[str, Any] = {
        "code": code,
        "message": message,
    }
    if details is not None:
        err["details"] = details
    payload: dict[str, Any] = {
        "ok": False,
        "schemaVersion": SCHEMA_VERSION,
        "error": err,
    }
    if request_id is not None:
        payload["id"] = request_id
    return payload


def validate_uri(uri: Any, *, allow_test: bool = False) -> str:
    """Validate a libvirt connection URI against the strict allowlist.

    Explicitly rejects ``None``, empty strings, non-strings, and any URI outside
    the allowlist. Production calls only permit ``qemu:///system``. Automated
    tests may opt in to ``test:///default`` via ``allow_test=True``.
    """
    allowed = ALLOWED_URIS if allow_test else frozenset({PRODUCTION_URI})
    if not isinstance(uri, str) or not uri:
        raise BackendError(
            "INVALID_URI",
            "Connection URI must be a non-empty allowlisted string.",
            details={"allowed": sorted(allowed)},
        )
    if uri not in allowed:
        raise BackendError(
            "INVALID_URI",
            f"Unsupported connection URI: {uri!r}.",
            details={"allowed": sorted(allowed)},
        )
    return uri


def validate_resource_name(name: Any, *, label: str = "resource") -> str:
    """Validate a newly created VM, pool, network, or snapshot name."""
    if not isinstance(name, str):
        raise BackendError("INVALID_NAME", f"{label} name must be a string.")
    if name in (".", "..") or name.startswith("-"):
        raise BackendError(
            "INVALID_NAME",
            f"{label} name cannot be '.', '..', or start with '-'.",
        )
    if _NAME_RE.fullmatch(name) is None:
        raise BackendError(
            "INVALID_NAME",
            (
                f"Invalid {label} name. Must be 1-100 characters matching "
                "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$."
            ),
        )
    return name


def validate_uuid(value: Any) -> str:
    """Validate and normalize a domain UUID string."""
    if not isinstance(value, str) or _UUID_RE.fullmatch(value) is None:
        raise BackendError("INVALID_UUID", "Domain UUID must be a valid RFC 4122 UUID.")
    return value.lower()


def validate_path(path: Any, *, must_be_absolute: bool = True) -> str:
    """Validate a filesystem path against null bytes and traversal segments."""
    if not isinstance(path, str) or not path.strip():
        raise BackendError("INVALID_PATH", "Path must be a non-empty string.")
    if "\x00" in path or "\n" in path or "\r" in path:
        raise BackendError("INVALID_PATH", "Path contains illegal control characters.")
    parsed = PurePosixPath(path)
    if must_be_absolute and not parsed.is_absolute():
        raise BackendError("INVALID_PATH", "Path must be absolute.")
    if ".." in parsed.parts:
        raise BackendError("INVALID_PATH", "Path must not contain '..' traversal segments.")
    return os.path.normpath(path)


def validate_timeout(
    timeout: Any,
    *,
    default: float = DEFAULT_TIMEOUT_SECONDS,
    maximum: float = MAX_TIMEOUT_SECONDS,
) -> float:
    """Validate and bound a finite backend operation timeout in seconds."""
    if timeout is None:
        return default
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise BackendError("INVALID_TIMEOUT", "Timeout must be a number of seconds.")
    value = float(timeout)
    if not math.isfinite(value) or value < MIN_TIMEOUT_SECONDS or value > maximum:
        raise BackendError(
            "INVALID_TIMEOUT",
            f"Timeout must be a finite number between {MIN_TIMEOUT_SECONDS} and {maximum} seconds.",
        )
    return value
