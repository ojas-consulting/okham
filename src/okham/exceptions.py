"""What a daemon says when something is wrong."""

from __future__ import annotations

from typing import Any


class OkhamRpcError(Exception):
    """The answer was an error. Some are also a PermissionError, TimeoutError or ConnectionError."""

    def __init__(self, error: dict[str, Any]) -> None:
        super().__init__(error)
        #: For programs, for example ``OBJ_QUERY_INVALID``.
        self.code: str = error["code"]
        self.category: str = error.get("category", "internal")
        self.message: str = error.get("message", "")
        #: If the same call can work later.
        self.retryable: bool = error.get("retryable", False)
        #: What to do now.
        self.hint: str = error.get("hint", "")
        self.trace_id: str | None = error.get("trace_id")
        self.details: Any = error.get("details")

    def __str__(self) -> str:
        return f"{self.code}: {self.message} {self.hint}".rstrip()


class OkhamPermissionError(OkhamRpcError, PermissionError):
    """The caller may not do this."""


class OkhamTimeoutError(OkhamRpcError, TimeoutError):
    """It took too long."""


class OkhamConnectionError(OkhamRpcError, ConnectionError):
    """The daemon did not answer."""


_KINDS: dict[str, type[OkhamRpcError]] = {
    "permission": OkhamPermissionError,
    "timeout": OkhamTimeoutError,
    "backend": OkhamConnectionError,
}


def from_error(error: dict[str, Any]) -> OkhamRpcError:
    """The exception for the ``error`` of an answer."""
    return _KINDS.get(error.get("category", ""), OkhamRpcError)(error)
