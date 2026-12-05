"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from voiceaudit import evaluate, generator, pipeline
from voiceaudit.engine import Engine
from voiceaudit.report import render
from voiceaudit.server import make_server
from voiceaudit.stats import percentile
from voiceaudit.store import Store

HELDOUT = Path("tests/data/paraphrases.jsonl")


def _audit(lines, db: str, workers: int, out: Path) -> dict:
    store = Store(db)
    try:
        stats = pipeline.run(lines, store, workers)
        ok = store.verify_chain()
        out.write_text(render(store.records(), ok, store.head()), encoding="utf-8")
    finally:
        store.close()
    return {
        "received": stats.received, "stored": stats.stored, "duplicates": stats.duplicates,
        "verdicts": stats.verdicts, "chain_intact": ok, "workers": workers,
        "seconds": round(stats.seconds, 2),
        "calls_per_second": round(stats.received / max(stats.seconds, 1e-9)),
        "latency_ms": {f"p{int(q * 100)}": round(percentile(stats.latencies_ms, q), 3)
                       for q in (0.50, 0.95, 0.99)},
        "report": str(out),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="voiceaudit")
    sub = parser.add_subparsers(dest="command", required=True)
    cpus = os.cpu_count() or 1
    demo = sub.add_parser("demo", help="generate, audit, evaluate and report")
    demo.add_argument("--calls", type=int, default=100_000)
    demo.add_argument("--workers", type=int, default=cpus)
    demo.add_argument("--out", type=Path, default=Path("out"))
    audit = sub.add_parser("audit", help="audit a JSONL file")
    audit.add_argument("input", type=Path)
    audit.add_argument("--db", default="audit.db")
    audit.add_argument("--workers", type=int, default=cpus)
    audit.add_argument("--report", type=Path, default=Path("report.html"))
    serve = sub.add_parser("serve", help="run the HTTP ingestion service")
    serve.add_argument("--db", default="audit.db")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    if args.command == "serve":
        print(f"listening on http://{args.host}:{args.port}")
        make_server(args.db, args.host, args.port).serve_forever()
        return 0
    if args.command == "audit":
        with args.input.open(encoding="utf-8", errors="replace") as handle:
            summary = _audit(handle, args.db, args.workers, args.report)
    else:
        args.out.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as tmp:  # fresh database every demo run
            summary = _audit(generator.lines(args.calls), f"{tmp}/audit.db",
                             args.workers, args.out / "report.html")
        engine = Engine()
        summary["templated_eval"] = evaluate.templated(engine)
        if HELDOUT.exists():
            summary["paraphrase_eval"] = evaluate.paraphrases(engine, HELDOUT)
    json.dump(summary, sys.stdout, indent=2)
    print()
    return 0 if summary["chain_intact"] else 1
