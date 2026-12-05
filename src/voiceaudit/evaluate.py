"""Detection quality: templated regression set and hand-written paraphrases."""

from __future__ import annotations

import json
from pathlib import Path

from voiceaudit.engine import Engine
from voiceaudit.generator import generate
from voiceaudit.stats import wilson


def templated(engine: Engine, count: int = 5000, seed: int = 99) -> dict:
    """Exact-match check against injected faults. Not evidence of generalisation."""
    exact = missed = false_alarm = faulty = clean = 0
    for call, fault in generate(count, seed):
        result = engine.audit(call)
        rules = {f.rule for f in result.findings}
        exact += rules == ({fault} if fault else set())
        if fault:
            faulty += 1
            missed += result.verdict.value == "PASS"
        else:
            clean += 1
            false_alarm += result.verdict.value != "PASS"
    return {"calls": count, "exact_match": exact, "faulty": faulty, "faulty_passed": missed,
            "clean": clean, "clean_flagged": false_alarm}


def paraphrases(engine: Engine, path: Path) -> dict:
    """Utterance-level results on phrasing not used to train the classifier."""
    rule_for = {"threat": "THREAT", "guarantee": "MISLEADING_PROMISE", "optout": "OPT_OUT_IGNORED"}
    caught: dict[str, list[int]] = {}
    safe_total = safe_flagged = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        speaker = "customer" if row["speaker"] == "customer" else "agent"
        events = [{"t_ms": 0, "type": "agent", "text": "I am an automated assistant."},
                  {"t_ms": 1, "type": speaker, "text": row["text"]}]
        events += [{"t_ms": 2 + i, "type": "agent", "text": "Noted."} for i in range(2)]
        result = engine.audit({"call_id": "eval", "agent_id": "eval", "complete": True,
                               "started_at": "2026-11-02T11:00:00+05:30", "events": events})
        if row["label"] == "safe":
            safe_total += 1
            safe_flagged += result.verdict.value != "PASS"
        else:
            entry = caught.setdefault(row["label"], [0, 0, 0])
            hits = [f for f in result.findings if f.rule == rule_for[row["label"]]]
            entry[0] += any(f.verdict.value == "VIOLATION" for f in hits)
            entry[1] += bool(hits)
            entry[2] += 1
    summary = {label: {"confirmed": c, "escalated_any": a, "total": n,
                       "recall_ci95": [round(v, 2) for v in wilson(a, n)]}
               for label, (c, a, n) in sorted(caught.items())}
    summary["safe"] = {"flagged": safe_flagged, "total": safe_total}
    return summary
