# Problem 4: AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Twinkle Ghodki

**Institution & Roll Identifier:** VIT University Chennai | 23BCE1977

**GitHub Repository Link:** https://github.com/TwinkleGhodki/yubi-challenge-twinkle

**Target Commit Hash:** 526b3fe5aceae34ef64767c4151ea232c4ac35f4

## 1. Problem Definition
Audit 100,000 daily voice-agent calls for policy and safety breaches, without silently passing unreadable input or losing evidence.

## 2. Solution Approach with Use Case
Use case: a compliance reviewer overseeing collections and lending calls.

1. Logs (transcripts, tool calls) arrive as JSONL or HTTP POST.
2. Each gets PASS, REVIEW or VIOLATION, with rule, event index and reason.
3. The dashboard ranks violations and flags agents for quarantine.
4. Reviewers inspect; engineers fix agents.

**Decision:** deterministic rules decide violations; the classifier may only escalate to REVIEW. Rationale: reproducible verdicts, at the cost of paraphrase recall. An LLM judge was rejected: nondeterminism, cost, latency.

## 3. User Interface
Static, script-free, escaped HTML: verdict counts, chain status, agent health, rule frequency, top 100 queued calls.

## 4. Architecture & Technical Approach
**Formulation:** a call is an ordered event sequence; each invariant is a temporal property checked by a finite state machine. Verdict is the maximum severity: PASS < REVIEW < VIOLATION.

- One pass; pluggable `Rule` classes.
- Regex for high-precision language; Luhn and Verhoeff checksums for card and Aadhaar numbers.
- Multinomial Naive Bayes (word and character n-grams, 100 training utterances) for escalation.
- Process pool for CPU work; bounded in-flight chunks give backpressure; one SQLite WAL writer.
- Python standard library only.

## 5. Invariants, Concurrency & Edge Conditions
- Malformed, incomplete, unreadable-script or crashing input never returns PASS.
- Every input line is accounted for; identical replays add nothing.
- Same `call_id` with different content is escalated.
- One consent authorises at most one sensitive action, for the confirmed amount.
- Results are identical for 1, 2 or 4 workers.
- The classifier cannot create or remove a VIOLATION.
- Transcript text is never stored; identifiers containing PII are hashed.
- Hash chain detects edits and mid-chain deletion. Tail truncation needs the head anchored externally.

**Tested:** zero-width/full-width text, spaced "O.T.P", spoken digits, ambiguous consent, double charge, hostile HTML, concurrent writers, interrupted runs, 5,000 random orderings against an independent oracle.

## 6. Benchmarks
Environment: 2 vCPU Xeon 2.30GHz, 7.8GiB RAM, Python 3.13, Linux, no Docker. Data: seeded synthetic calls (~10 events); generation timed.

| 100,000 calls (3 runs) | 1 worker | 2 workers |
|-|-|-|
| Time | 42.5 s | 21.5 s |
| Calls/s | ~2,350 | ~4,650 |
| Rule latency p50 / p99 | 0.33 / 0.65 ms | 0.33 / 3.9 ms |

Docker on GitHub Codespaces, 2 workers: 68.5 s, ~1,460 calls/s, p99 5.1 ms.

HTTP, sequential, 1,000 requests: p50 2.7 ms, p99 4.9 ms.

**Templated regression** (5,000 calls): all faults matched, no clean call flagged. Generator and rules share an author: consistency, not accuracy.

**Paraphrases** (50 utterances absent from training; also AI-written, so not independent):

| Class | Flagged | Auto-confirmed | 95% Wilson |
|-|-|-|-|
| Threat | 2/10 | 1 | 6-51% |
| Guarantee | 7/10 | 3 | 40-89% |
| Opt-out | 6/10 | 4 | 31-83% |
| Safe (false alarms) | 1/20 | - | - |

Not tuned against this set. **Threat recall is poor and not production-ready.**

## 7. Trade-offs & Scalability
- Explainability over recall; SQLite simplicity over horizontal writes.
- Post-call auditing: it detects, but does not block, live breaches.
- Other limits: romanised Hindi can pass unnoticed; amounts in words are not parsed; negated threats can be falsely flagged.

100,000/day averages 1.2 calls/s. At 10x average (11.6/s), measured compute suffices, but peaks and these limits bind:
- Storage: about 68 MB per 100,000, so 680 MB/day. Remedy: partitioned Postgres and archival.
- Dashboard and chain verification are O(n) per request, and the dashboard holds all records. Remedy: incremental aggregates and checkpoints.
- Single writer and Python HTTP server. Remedy: Kafka partitioned by `call_id`, stateless workers, per-partition chains.
- Replays are re-evaluated before deduplication. Remedy: check the content hash first.

Next: labelled real data and an escalation-only LLM tier.

## 8. AI Assistance Audit Log
**Tools:** Anthropic Claude (Claude Code, configured model claude-sonnet-5-5) generated the code, tests, synthetic data and this draft.

**Flaws found in AI output:**
1. The consent regex `confirmed?` matched "confirme/confirmed" but not "Confirm". In a 5,000-call run, 1,233 of 3,711 clean calls were flagged. Diagnosis: grouping false alarms by rule isolated the reply. Fix: `confirm(?:ed)?`, plus parametrised tests.
2. Quarantine used only the Wilson lower bound, so one violating call (bound 20.7%) quarantined an agent. A unit test exposed it. Fix: minimum 30 calls.
3. A "yes" after an unrelated later remark still counted as payment consent. Found on code review. Fix: an intervening agent turn voids the unanswered question.
