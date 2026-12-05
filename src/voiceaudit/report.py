"""Self-contained HTML dashboard (no scripts, no external assets)."""

from __future__ import annotations

from collections import Counter
from html import escape

from voiceaudit.stats import agent_health

QUEUE_LIMIT = 100
CSS = """
body{font:15px/1.5 system-ui,sans-serif;margin:0 auto;max-width:1000px;padding:24px 16px;background:#fff;color:#1b2330}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid #d8dde6;border-radius:8px;padding:12px 20px}
.card b{display:block;font-size:26px}.VIOLATION{color:#b3261e}.REVIEW{color:#8a5a00}.PASS{color:#1e6b35}
table{border-collapse:collapse;width:100%;margin-bottom:24px}td,th{border-bottom:1px solid #e4e8ef;padding:6px;text-align:left;vertical-align:top}
.wrap{overflow-x:auto}
"""


def _table(headers, rows) -> str:
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in row) + "</tr>" for row in rows)
    return f'<div class="wrap"><table><tr>{head}</tr>{body}</table></div>'


def render(records, chain_ok: bool, head: str) -> str:
    records = list(records)
    verdicts = Counter(r["verdict"] for r in records)
    rules = Counter(rule for r in records for rule in {f["rule"] for f in r["findings"]})
    queue = sorted((r for r in records if r["verdict"] != "PASS"),
                   key=lambda r: (r["verdict"] != "VIOLATION", -len(r["findings"]), r["call_id"]))
    cards = "".join(f'<div class="card {v}">{v}<b>{verdicts[v]}</b></div>'
                    for v in ("VIOLATION", "REVIEW", "PASS"))
    agents = [(a["agent_id"], a["calls"], a["violations"], f'{a["low"]:.1%} to {a["high"]:.1%}',
               "QUARANTINE" if a["quarantine"] else "ok") for a in agent_health(records)]
    cases = [(r["call_id"], r["agent_id"], r["verdict"],
              "; ".join(f'{f["rule"]} @ event {f["event_index"]}: {f["reason"]}' for f in r["findings"]))
             for r in queue[:QUEUE_LIMIT]]
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Voice Agent Audit</title><style>{CSS}</style><h1>Voice Agent Safety Audit</h1>"
        f"<p>{len(records)} audit records. Hash chain: <b>{'intact' if chain_ok else 'BROKEN'}</b>. "
        f"Head: <code>{escape(head[:16])}</code></p>"
        f'<div class="cards">{cards}</div><h2>Agent health (95% Wilson interval)</h2>'
        + _table(["Agent", "Calls", "Violations", "Violation rate", "Status"], agents)
        + "<h2>Calls affected, by rule</h2>" + _table(["Rule", "Calls"], rules.most_common())
        + f"<h2>Review queue (top {min(len(queue), QUEUE_LIMIT)} of {len(queue)})</h2>"
        + _table(["Call", "Agent", "Verdict", "Why"], cases) + "</html>"
    )
