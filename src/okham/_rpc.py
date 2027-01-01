"""One question to one daemon: a line of JSON each way over a Unix socket (DESIGN.md §2.4)."""

from __future__ import annotations

import json
import os
import socket
from typing import Any, NamedTuple

from .exceptions import from_error

# No daemon takes or sends a longer line.
_MAX_FRAME = 1024 * 1024
# On top of the time that the daemon may take.
_PATIENCE_S = 30.0
_UNAUTHORIZED = -32001
_BUSY = -32002


class Plane(NamedTuple):
    """A daemon, and what to say when it does not answer."""

    prefix: str
    daemon: str
    variable: str
    socket: str
    unavailable: str
    lost: str
    lost_hint: str

    def call(self, method: str, params: dict[str, Any], seconds: float = 0.0) -> dict[str, Any]:
        """Its answer. ``seconds`` is how long the daemon may take."""
        token = os.environ.get("OKHAM_CAP_TOKEN")
        if token is not None:
            params = {**params, "cap_token": token}
        request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        frame = json.dumps(request, allow_nan=False, ensure_ascii=False).encode()
        if len(frame) > _MAX_FRAME:
            raise ValueError(f"{method}: {len(frame)} bytes are too many, the most is {_MAX_FRAME}")
        path = os.environ.get(self.variable) or self.socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(seconds + _PATIENCE_S)
            try:
                stream.connect(path)
            except OSError as error:
                raise self._no_answer("BACKEND_UNAVAILABLE", path, error, self.unavailable) from error
            try:
                stream.sendall(frame + b"\n")
                with stream.makefile("rb") as lines:
                    line = lines.readline(_MAX_FRAME + 1)
                answer = json.loads(line) if line.endswith(b"\n") else None
            except (OSError, ValueError) as error:
                raise self._no_answer(self.lost, path, error, self.lost_hint) from error
        if not isinstance(answer, dict):
            raise self._no_answer(self.lost, path, "it hung up", self.lost_hint)
        if "error" in answer:
            raise self._refused(answer["error"])
        result: dict[str, Any] = answer["result"]
        if "error" in result:
            raise from_error(result["error"])
        return result

    def _no_answer(self, code: str, path: str, why: object, hint: str) -> Exception:
        message = f"No answer from {self.daemon} at {path}: {why}."
        return from_error(
            {"code": f"{self.prefix}_{code}", "category": "backend", "message": message, "hint": hint}
        )

    def _refused(self, error: dict[str, Any]) -> Exception:
        number = error.get("code")
        busy = number == _BUSY
        stranger = number == _UNAUTHORIZED
        hint = f"/etc/okham/{self.daemon}.conf says who may ask." if stranger else ""
        return from_error(
            {
                "code": f"{self.prefix}_{'BUSY' if busy else 'REFUSED'}",
                "category": "permission" if stranger else "internal",
                "message": f"{self.daemon} refused: {error.get('message')}.",
                "retryable": busy,
                "hint": "Try again in a moment." if busy else hint,
            }
        )
