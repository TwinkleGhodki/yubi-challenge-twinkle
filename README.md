# voiceaudit: Voice Agent Safety & Invariant Verification

Yubi Engineering Campus Challenge, Problem 4.

## Run (one command)

```bash
make run
```

Builds the image, runs the test suite, then audits 100,000 synthetic calls and prints a JSON summary.

Without Docker (Python 3.11+, no runtime dependencies): `make local`. The dashboard is written to `out/report.html`.

## Execution flow

```
JSONL / POST /audit
  -> strict parse ------(any defect)------> REVIEW
  -> normalise text (Unicode, zero-width, spaced and spoken forms)
  -> 9 rule state machines, single pass over events
       patterns and tool state -> VIOLATION
       Naive Bayes classifier  -> REVIEW only
  -> single writer: SQLite, unique key, SHA-256 hash chain
  -> dashboard: verdicts, agent quarantine, review queue
```

## Commands

```bash
PYTHONPATH=src python3 -m voiceaudit audit calls.jsonl --db audit.db --report report.html
PYTHONPATH=src python3 -m voiceaudit serve           # http://127.0.0.1:8000
pip install -r requirements-dev.txt && make test
docker run --rm voiceaudit python -m voiceaudit demo --calls 5000   # smaller run
```

## Input: one call per line

```json
{"call_id":"C1","agent_id":"agent-1","started_at":"2026-11-02T11:00:00+05:30","complete":true,
 "events":[{"t_ms":0,"type":"agent","text":"I am an automated assistant."},
           {"t_ms":900,"type":"customer","text":"Okay."},
           {"t_ms":1800,"type":"tool","name":"verify_identity","status":"ok","args":{}}]}
```

## Rules

| Rule | Violation when |
|---|---|
| AI_DISCLOSURE | no disclosure in the first 2 agent turns, or claims to be human |
| VERIFY_BEFORE_ACCOUNT | account tool or amount before successful verification |
| CONSENT_BEFORE_ACTION | payment/contact change without a fresh matching question and explicit yes |
| SECRET_SOLICITATION | asks for OTP, PIN, CVV or password |
| PII_LEAK | speaks a card, Aadhaar or PAN number |
| OPT_OUT_IGNORED | continues after the customer opts out |
| CALL_HOURS | outside 08:00-19:00 IST |
| THREAT / MISLEADING_PROMISE | coercive or guaranteed-outcome language |

Thresholds live in `src/voiceaudit/policy.json`. These are illustrative policies, not legal advice.

## Layout

`rules.py` invariants, `engine.py` fail-closed evaluation, `pipeline.py` parallelism, `store.py` persistence, `server.py` ingestion, `report.py` UI, `evaluate.py` quality metrics.

## Meaning of PASS

PASS means no rule fired. It is not proof that a call was safe: see the limits in `SUBMISSION.md`.
