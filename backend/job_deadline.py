"""One monotonic time budget across all stages of a streaming job."""

from __future__ import annotations

import time
from typing import Callable

from backend.validation import BackendError, validate_timeout


def job_timeout(value: float | None) -> float:
    return validate_timeout(value, default=3600, maximum=86400)


class JobDeadline:
    """Feed expiry through existing cancellation and artifact recovery paths."""

    def __init__(self, timeout: float | None, cancel_check: Callable[[], bool] | None):
        self.seconds = job_timeout(timeout)
        self.end = time.monotonic() + self.seconds
        self.cancel_check = cancel_check
        self.expired = False
        self.cancelled = False

    def __call__(self) -> bool:
        if not self.expired and not self.cancelled:
            self.cancelled = bool(self.cancel_check and self.cancel_check())
            self.expired = not self.cancelled and time.monotonic() >= self.end
        return self.expired or self.cancelled

    def remaining(self) -> float:
        return max(0.0, self.end - time.monotonic())

    def raise_if_expired(self, exc: BackendError, *, recovery: dict | None = None) -> None:
        """Keep explicit cancellations and unconfirmed termination distinguishable."""
        if not self.expired:
            if self.cancelled or exc.code.endswith("_CANCELLED") or self.remaining() > 0:
                return
        details = {"partialArtifacts": [], **(recovery or exc.details or {}), "timeoutSeconds": self.seconds}
        if exc.code.endswith("_TERMINATION_UNCONFIRMED"):
            raise BackendError(exc.code, f"Job timed out after {self.seconds:g}s. {exc.message}", details) from exc
        raise BackendError(
            "OPERATION_TIMEOUT",
            f"Job timed out after {self.seconds:g}s. Check for partial artifacts before retrying.",
            details,
        ) from exc
