"""Make a change of several commands with checks, like the command plan."""

from __future__ import annotations

from typing import Any

from ._rpc import Plane

_PLANE = Plane(
    prefix="PLAN",
    daemon="planbusd",
    variable="OKHAM_PLANBUS_SOCKET",
    socket="/run/okham/planbus/planbus.sock",
    unavailable="Nothing was run. Start planbusd: `systemctl start planbusd`.",
    lost="BACKEND_LOST",
    lost_hint="The plan may have run. Look before you submit it again: `plan status`.",
)


def submit(plan: dict[str, Any], *, wait: int = 100) -> dict[str, Any]:
    """Start a plan and give back its report when it has ended, or after `wait` seconds.

    A step that failed is no exception: look at `report["state"]`, and at `report["next"]`
    for what to do. Only a plan that was not taken at all raises one.
    """
    return _PLANE.call("plan.submit", {"plan": plan, "wait_s": wait}, wait)
