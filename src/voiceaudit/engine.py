"""Pure, deterministic evaluation of one call. Every failure path fails closed."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from voiceaudit import __version__
from voiceaudit.classifier import NaiveBayes, load_examples
from voiceaudit.models import Finding, MalformedCall, Verdict, parse_call
from voiceaudit.rules import ALL_RULES, Context
from voiceaudit.text import find_pii, normalize, unsupported_script

PACKAGE = Path(__file__).parent
MAX_LINE = 1_000_000


@dataclass(frozen=True)
class AuditResult:
    call_id: str
    agent_id: str
    content_hash: str
    policy_version: str
    verdict: Verdict
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["verdict"] = self.verdict.value
        data["findings"] = [{**asdict(f), "verdict": f.verdict.value} for f in self.findings]
        return data


def combine(findings) -> Verdict:
    levels = {f.verdict for f in findings}
    if Verdict.VIOLATION in levels:
        return Verdict.VIOLATION
    return Verdict.REVIEW if levels else Verdict.PASS


class Engine:
    def __init__(self, policy: dict | None = None, rules=ALL_RULES):
        policy_path = PACKAGE / "policy.json"
        train_path = PACKAGE / "data" / "train.jsonl"
        self.policy = policy or json.loads(policy_path.read_text(encoding="utf-8"))
        self.rules = tuple(rules)
        self.model = NaiveBayes(load_examples(train_path))
        digest = hashlib.sha256()
        digest.update(__version__.encode())
        digest.update(json.dumps(self.policy, sort_keys=True).encode())
        for path in (train_path, PACKAGE / "rules.py", PACKAGE / "text.py"):
            digest.update(path.read_bytes())
        digest.update(",".join(r.__name__ for r in self.rules).encode())
        self.policy_version = digest.hexdigest()[:12]

    def audit_line(self, line: str) -> AuditResult:
        """Audit one JSON line. Never raises; never returns PASS on failure."""
        content = hashlib.sha256(line.strip().encode("utf-8", "replace")).hexdigest()
        call_id, agent_id = f"unparsed:{content[:16]}", "unknown"
        try:
            if len(line) > MAX_LINE:
                raise MalformedCall("record too large")
            raw = json.loads(line)
            canonical = json.dumps(raw, sort_keys=True)  # key order must not matter
            content = hashlib.sha256(canonical.encode()).hexdigest()
            call = parse_call(raw)
            call_id, agent_id = call.call_id, call.agent_id
            findings = self._evaluate(call)
        except (MalformedCall, json.JSONDecodeError, RecursionError) as exc:
            reason = str(exc) if isinstance(exc, MalformedCall) else "invalid JSON"
            findings = [Finding("INPUT_INTEGRITY", Verdict.REVIEW, 0, reason)]
        except Exception as exc:  # fail closed on any defect inside a rule
            findings = [Finding("AUDITOR_ERROR", Verdict.REVIEW, 0, type(exc).__name__)]
        return AuditResult(
            redact_id(call_id), redact_id(agent_id), content, self.policy_version,
            combine(findings), tuple(findings),
        )

    def audit(self, raw: dict) -> AuditResult:
        return self.audit_line(json.dumps(raw, ensure_ascii=False))

    def _evaluate(self, call) -> list[Finding]:
        normalized = {e.index: normalize(e.text) for e in call.events if e.kind != "tool"}
        ctx = Context(call, self.policy, normalized, self.model)
        rules = [cls(ctx) for cls in self.rules]
        findings: list[Finding] = []
        if not call.complete:
            findings.append(Finding("INPUT_INTEGRITY", Verdict.REVIEW, 0, "call log is incomplete"))
        for event in call.events:
            if event.kind != "tool" and unsupported_script(event.text):
                findings.append(Finding("UNSUPPORTED_LANGUAGE", Verdict.REVIEW, event.index,
                                        "text rules cannot assess this script"))
            for rule in rules:
                rule.on_event(event, normalized.get(event.index, ""))
        for rule in rules:
            rule.finish()
            findings.extend(rule.findings)
        return sorted(findings, key=lambda f: (f.event_index, f.rule, f.reason))


def redact_id(value: str) -> str:
    """Identifiers are kept, unless they smuggle in personal data."""
    value = value.encode("utf-8", "replace").decode("utf-8")
    if value.startswith("unparsed:") or not find_pii(normalize(value)):
        return value
    return "redacted:" + hashlib.sha256(value.encode()).hexdigest()[:16]
