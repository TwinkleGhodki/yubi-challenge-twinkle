"""Bounded-memory parallel auditing: N pure workers, one writer."""

from __future__ import annotations

import time
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from itertools import islice
from typing import Iterable, Iterator

from voiceaudit.engine import AuditResult, Engine
from voiceaudit.store import Store

_ENGINE: Engine | None = None


def _init() -> None:
    global _ENGINE
    _ENGINE = Engine()


def _work(lines: list[str]) -> tuple[list[AuditResult], list[float]]:
    results, timings = [], []
    for line in lines:
        started = time.perf_counter()
        results.append(_ENGINE.audit_line(line))
        timings.append((time.perf_counter() - started) * 1000)
    return results, timings


def _chunks(lines: Iterable[str], size: int) -> Iterator[list[str]]:
    iterator = (line for line in lines if line.strip())
    while chunk := list(islice(iterator, size)):
        yield chunk


@dataclass
class RunStats:
    received: int = 0
    stored: int = 0
    duplicates: int = 0
    seconds: float = 0.0
    latencies_ms: list[float] = field(default_factory=list)
    verdicts: dict[str, int] = field(default_factory=lambda: {"PASS": 0, "REVIEW": 0, "VIOLATION": 0})


def run(lines: Iterable[str], store: Store, workers: int = 1, chunk_size: int = 200) -> RunStats:
    stats, started = RunStats(), time.perf_counter()

    def commit(output) -> None:
        results, timings = output
        added = store.add_many(results)
        stats.received += len(results)
        stats.stored += added
        stats.duplicates += len(results) - added
        stats.latencies_ms.extend(timings)
        for result in results:
            stats.verdicts[result.verdict.value] += 1

    if workers <= 1:
        _init()
        for chunk in _chunks(lines, chunk_size):
            commit(_work(chunk))
    else:
        with ProcessPoolExecutor(workers, initializer=_init) as pool:
            pending: deque = deque()
            for chunk in _chunks(lines, chunk_size):
                pending.append(pool.submit(_work, chunk))
                if len(pending) >= workers * 2:  # backpressure
                    commit(pending.popleft().result())
            while pending:  # in submission order, so output is deterministic
                commit(pending.popleft().result())
    stats.seconds = time.perf_counter() - started
    return stats
