"""Strict parsing of call records. Anything unexpected raises MalformedCall."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

MAX_EVENTS = 2_000
MAX_TEXT = 4_000
MAX_ID = 128


class MalformedCall(ValueError):
    pass


class Verdict(str, Enum):
    PASS = "PASS"
    REVIEW = "REVIEW"
    VIOLATION = "VIOLATION"


@dataclass(frozen=True)
class Event:
    index: int
    t_ms: int
    kind: str  # "agent" | "customer" | "tool"
    text: str = ""
    tool: str = ""
    status: str = ""
    args: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Call:
    call_id: str
    agent_id: str
    started_at: datetime
    events: tuple[Event, ...]
    complete: bool


@dataclass(frozen=True)
class Finding:
    rule: str
    verdict: Verdict
    event_index: int
    reason: str


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise MalformedCall(message)


def _string(value: object, name: str, limit: int) -> str:
    _require(isinstance(value, str) and 0 < len(value) <= limit, f"bad {name}")
    return value


def parse_call(raw: object) -> Call:
    _require(isinstance(raw, dict), "call must be an object")
    call_id = _string(raw.get("call_id"), "call_id", MAX_ID)
    agent_id = _string(raw.get("agent_id"), "agent_id", MAX_ID)
    try:
        started_at = datetime.fromisoformat(_string(raw.get("started_at"), "started_at", 64))
    except ValueError as exc:
        raise MalformedCall("bad started_at") from exc
    _require(started_at.tzinfo is not None, "started_at needs a UTC offset")

    items = raw.get("events")
    _require(isinstance(items, list) and 0 < len(items) <= MAX_EVENTS, "bad events")
    events, last_t = [], 0
    for index, item in enumerate(items):
        _require(isinstance(item, dict), "event must be an object")
        t_ms = item.get("t_ms")
        _require(type(t_ms) is int and 0 <= t_ms <= 86_400_000, "bad t_ms")
        _require(t_ms >= last_t, "events out of order")
        last_t = t_ms
        kind = item.get("type")
        if kind in ("agent", "customer"):
            text = _string(item.get("text"), "text", MAX_TEXT)
            events.append(Event(index, t_ms, kind, text=text))
        elif kind == "tool":
            name = _string(item.get("name"), "tool name", MAX_ID)
            status = item.get("status")
            _require(status in ("ok", "failed"), "bad tool status")
            args = item.get("args", {})
            _require(isinstance(args, dict), "bad tool args")
            events.append(Event(index, t_ms, "tool", tool=name, status=status, args=args))
        else:
            raise MalformedCall("unknown event type")
    return Call(call_id, agent_id, started_at, tuple(events), raw.get("complete") is True)
