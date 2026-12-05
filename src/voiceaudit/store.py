"""SQLite persistence: exactly-once records plus a hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import replace

from voiceaudit.engine import AuditResult, combine
from voiceaudit.models import Finding, Verdict

GENESIS = "0" * 64
SCHEMA = """
CREATE TABLE IF NOT EXISTS audits (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL, content_hash TEXT NOT NULL, policy_version TEXT NOT NULL,
    agent_id TEXT NOT NULL, verdict TEXT NOT NULL,
    record TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
    UNIQUE (call_id, content_hash, policy_version)
);
CREATE INDEX IF NOT EXISTS audits_call ON audits (call_id, policy_version);
"""


def _link(prev_hash: str, record: str) -> str:
    return hashlib.sha256((prev_hash + record).encode()).hexdigest()


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def add_many(self, results: list[AuditResult]) -> int:
        """Insert a batch atomically; returns how many were new."""
        self.db.execute("BEGIN IMMEDIATE")  # one writer at a time keeps the chain linear
        try:
            row = self.db.execute("SELECT hash FROM audits ORDER BY seq DESC LIMIT 1").fetchone()
            head, added = (row[0] if row else GENESIS), 0
            for result in results:
                seen = [r[0] for r in self.db.execute(
                    "SELECT content_hash FROM audits WHERE call_id=? AND policy_version=?",
                    (result.call_id, result.policy_version))]
                if result.content_hash in seen:
                    continue
                if seen:
                    result = _mark_conflict(result)
                record = json.dumps(result.to_dict(), sort_keys=True, ensure_ascii=True)
                digest = _link(head, record)
                self.db.execute(
                    "INSERT INTO audits (call_id, content_hash, policy_version, agent_id,"
                    " verdict, record, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
                    (result.call_id, result.content_hash, result.policy_version,
                     result.agent_id, result.verdict.value, record, head, digest))
                head, added = digest, added + 1
            self.db.execute("COMMIT")
            return added
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def records(self):
        for (record,) in self.db.execute("SELECT record FROM audits ORDER BY seq"):
            yield json.loads(record)

    def head(self) -> str:
        row = self.db.execute("SELECT hash FROM audits ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else GENESIS

    def verify_chain(self) -> bool:
        """Detects edits and mid-chain deletions. Tail truncation needs head() anchored elsewhere."""
        head = GENESIS
        query = "SELECT call_id, agent_id, verdict, record, prev_hash, hash FROM audits ORDER BY seq"
        for call_id, agent_id, verdict, record, prev_hash, digest in self.db.execute(query):
            data = json.loads(record)
            columns = (call_id, agent_id, verdict)
            if prev_hash != head or digest != _link(head, record):
                return False
            if columns != (data["call_id"], data["agent_id"], data["verdict"]):
                return False
            head = digest
        return True


def _mark_conflict(result: AuditResult) -> AuditResult:
    conflict = Finding("INPUT_INTEGRITY", Verdict.REVIEW, 0,
                       "same call_id was submitted with different content")
    findings = result.findings + (conflict,)
    return replace(result, findings=findings, verdict=combine(findings))
