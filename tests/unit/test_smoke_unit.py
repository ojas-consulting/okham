"""Representative unit test (fast, pure helper, zero external I/O)."""

from __future__ import annotations

import pytest

_CANONICAL_PREFIXES: dict[str, str] = {
    "task": "t-",
    "plan": "p-",
    "step": "s-",
    "handle": "objstore://q/",
    "snapshot": "snap-",
    "clone": "clone-",
    "context": "ctx-",
    "kv_lease": "kvl-",
    "grant": "gr-",
    "event": "ev-",
    "audit": "au-",
}


def _has_canonical_prefix(kind: str, entity_id: str) -> bool:
    """Pure helper verifying DESIGN.md §2.4.2 entity ID prefix rules."""
    prefix = _CANONICAL_PREFIXES.get(kind)
    if prefix is None or not entity_id.startswith(prefix):
        return False
    suffix = entity_id[len(prefix) :]
    return len(suffix) > 0 and not any(ch.isspace() for ch in suffix)


@pytest.mark.unit
def test_canonical_entity_id_prefix_helper(canonical_id_prefixes: dict[str, str]) -> None:
    """Smoke unit test exercising a pure helper with zero I/O."""
    assert canonical_id_prefixes == _CANONICAL_PREFIXES
    assert _has_canonical_prefix("plan", "p-123") is True
    assert _has_canonical_prefix("handle", "objstore://q/9f3a") is True
    assert _has_canonical_prefix("snapshot", "snap-") is False
    assert _has_canonical_prefix("unknown", "x-1") is False
