"""Where data is from, and what may be done with it, like the command cap taint."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from typing import Any

from .._rpc import Plane
from ..exceptions import from_error

__all__ = ["check_sink", "escalate", "get", "tag"]

_PLANE = Plane(
    prefix="CAP",
    daemon="capsd",
    variable="OKHAM_CAPS_SOCKET",
    socket="/run/okham/caps.sock",
    unavailable="Start it: `systemctl start capsd`.",
    lost="BACKEND_UNAVAILABLE",
    lost_hint="Do not go on as if it were allowed. Start it: `systemctl start capsd`.",
)


def get(path: str | os.PathLike[str]) -> dict[str, Any] | None:
    """The tag of a file as `caps.taint.v1`, or None if nobody tagged it."""
    return _cap("get", _name(path))


def tag(
    path: str | os.PathLike[str],
    *,
    source: str,
    taint: str = "external",
    url: str | None = None,
    verdict: str | None = None,
) -> dict[str, Any] | None:
    """Tag a file, and give back the tag that it has now. Needs root. A tag never gets lower."""
    options = {"source": source, "taint": taint, "url": url, "verdict": verdict}
    return _cap("tag", _name(path), *(f"--{key}={value}" for key, value in options.items() if value is not None))


def check_sink(
    action: str | dict[str, Any],
    *,
    inputs: Iterable[str | dict[str, Any]] = ("external",),
    sink: str = "execve",
    owner: str | None = None,
    grant_id: str | None = None,
) -> dict[str, Any]:
    """Whether `action` may be done: `allowed`, and `why` if not. Only for daemons, which run as root.

    `inputs` is what it was made from: tags, names of levels or paths. With a `grant_id` the
    permission is used up. `owner` is who wants it, `uid:N` or `task:ID`.
    """
    params = {"sink": sink, "action": _action(action), "inputs": list(inputs), "owner": owner or _me()}
    if grant_id is not None:
        params["grant_id"] = grant_id
    return _PLANE.call("taint.check_sink", params)


def escalate(
    action: str | dict[str, Any],
    *,
    reason: str,
    inputs: Iterable[str | dict[str, Any]] = ("external",),
    sink: str = "execve",
) -> dict[str, Any]:
    """Ask a person to allow `action`: `grant_id` and `state`. Only a person can answer, with `cap-human`."""
    params = {"sink": sink, "action": _action(action), "inputs": list(inputs), "reason": reason}
    return _PLANE.call("taint.escalate.request", params)


def _me() -> str:
    task = os.environ.get("OKHAM_TASK_ID")
    return f"task:{task}" if task else f"uid:{os.getuid()}"


def _action(action: str | dict[str, Any]) -> dict[str, Any]:
    return {"cmd": action, "cwd": os.getcwd()} if isinstance(action, str) else action


def _name(path: str | os.PathLike[str]) -> str:
    name = os.fspath(path)
    # Then it can look like an option or an address, and is a file all the same.
    return name if name.startswith("file:") else f"file://{os.path.abspath(name)}"


def _cap(*args: str) -> dict[str, Any] | None:
    """Tags belong to root, so no daemon writes them for others: `cap` does it."""
    import subprocess  # Most programs never need it, and it takes time to load.

    why: object
    try:
        done = subprocess.run(["cap", "taint", *args], stdin=subprocess.DEVNULL, capture_output=True, check=False)
        answer = json.loads(done.stdout if done.returncode == 0 else done.stderr)
        if done.returncode == 0:
            found: dict[str, Any] | None = answer["tag"]
            return found
        error: dict[str, Any] = answer["error"]
    except (OSError, ValueError, KeyError, TypeError) as wrong:
        why = wrong
    else:
        raise from_error(error)
    raise from_error(
        {
            "code": "CAP_BACKEND_UNAVAILABLE",
            "category": "backend",
            "message": f"The program cap does not answer: {why}.",
            "hint": "Install okham-caps. Until then the file counts as external.",
        }
    )
