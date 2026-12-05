"""Interval estimates used for agent quarantine and evaluation."""

from __future__ import annotations

import math


def wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a proportion."""
    if total == 0:
        return 0.0, 1.0
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, math.ceil(q * len(ordered)) - 1))]


def agent_health(records, ceiling: float = 0.20, min_calls: int = 30) -> list[dict]:
    """Quarantine an agent only when even the optimistic violation rate is too high."""
    totals: dict[str, list[int]] = {}
    for record in records:
        entry = totals.setdefault(record["agent_id"], [0, 0])
        entry[0] += record["verdict"] == "VIOLATION"
        entry[1] += 1
    rows = []
    for agent, (bad, total) in totals.items():
        low, high = wilson(bad, total)
        rows.append({"agent_id": agent, "calls": total, "violations": bad,
                     "low": low, "high": high, "quarantine": total >= min_calls and low > ceiling})
    return sorted(rows, key=lambda r: (-r["low"], r["agent_id"]))
