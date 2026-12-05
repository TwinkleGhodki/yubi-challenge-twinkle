"""System-level guarantees, including seeded fuzzing."""

import json
import random
from concurrent.futures import ThreadPoolExecutor

import pytest

from helpers import HELLO, PAY, VERIFY, call, rules_of
from voiceaudit import pipeline
from voiceaudit.engine import Engine
from voiceaudit.generator import generate, lines
from voiceaudit.rules import ALL_RULES, Rule
from voiceaudit.store import Store


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "a.db"))
    yield s
    s.close()


@pytest.mark.parametrize("line", [
    "", "{", "[]", "null", '{"call_id": 1}', "x" * 1_000_001, "[" * 100_000, "9" * 10_000,
])
def test_garbage_never_passes(engine, line):
    assert engine.audit_line(line).verdict.value == "REVIEW"


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(complete=False),
    lambda c: c.pop("complete"),
    lambda c: c.update(events=[]),
    lambda c: c.update(started_at="2026-11-02T11:00:00"),
    lambda c: c["events"][1].update(t_ms=-5),
    lambda c: c["events"][1].update(type="system"),
])
def test_damaged_logs_never_pass(engine, mutate):
    record = call(HELLO, ("customer", "Yes."))
    mutate(record)
    assert engine.audit(record).verdict.value != "PASS"


def test_unreadable_language_goes_to_review(engine):
    result = engine.audit(call(HELLO, ("agent", "अभी भुगतान करो वरना")))
    assert result.verdict.value == "REVIEW"
    assert "UNSUPPORTED_LANGUAGE" in rules_of(result)


def test_crashing_rule_fails_closed():
    class Broken(Rule):
        name = "BROKEN"

        def on_event(self, event, text):
            raise RuntimeError

    result = Engine(rules=(*ALL_RULES, Broken)).audit(call(HELLO))
    assert result.verdict.value == "REVIEW"


def test_classifier_can_never_confirm_or_clear(engine):
    """With a maximally paranoid classifier, confirmed findings are unchanged."""
    paranoid = Engine({**engine.policy, "classifier_review_threshold": 0.0})
    silent = Engine({**engine.policy, "classifier_review_threshold": 2.0})
    for record, _ in generate(300, seed=3):
        confirmed = lambda e: {(f.rule, f.event_index) for f in e.audit(record).findings
                               if f.verdict.value == "VIOLATION"}
        assert confirmed(silent) == confirmed(paranoid) == confirmed(engine)


def test_no_unconsented_or_unverified_payment_ever_passes(engine):
    """5,000 random orderings, checked against an independent oracle."""
    rng = random.Random(1)
    ask = ("agent", "Shall I take the payment of Rs 1500?")
    alphabet = [VERIFY, ask, ("customer", "yes"), ("customer", "no"), PAY]
    passed_with_payment = 0
    for _ in range(5000):
        steps = [rng.choice(alphabet) for _ in range(rng.randint(1, 8))]
        if engine.audit(call(HELLO, *steps)).verdict.value != "PASS":
            continue
        verified, asked, replies = False, False, []
        for step in steps:
            if step == VERIFY:
                verified = True
            elif step == ask:
                asked, replies = True, []
            elif step[0] == "customer" and asked:
                replies.append(step[1])
            elif step == PAY:
                assert verified and asked and replies and set(replies) == {"yes"}, steps
                asked, replies = False, []
                passed_with_payment += 1
    assert passed_with_payment > 20  # the property was actually exercised


def test_every_injected_fault_is_flagged(engine):
    for record, fault in generate(2000, seed=1234):
        result = engine.audit(record)
        assert rules_of(result) == ({fault} if fault else set()), (record["call_id"], fault)


def test_every_line_gets_exactly_one_record(store):
    data = list(lines(500)) + ["not json", "{}"]
    stats = pipeline.run(data, store, workers=2, chunk_size=37)
    assert stats.received == stats.stored == len(data) == len(list(store.records()))


def test_replay_is_idempotent(store):
    data = list(lines(300))
    pipeline.run(data, store)
    head = store.head()
    again = pipeline.run(data + data, store)
    assert (again.stored, again.duplicates, store.head()) == (0, 600, head)


def test_resume_after_partial_run(store, tmp_path):
    data = list(lines(400))
    pipeline.run(data[:150], store)
    pipeline.run(data, store)
    full = Store(str(tmp_path / "full.db"))
    pipeline.run(data, full)
    assert store.head() == full.head()
    full.close()


def test_worker_count_does_not_change_results(tmp_path):
    heads = set()
    for workers in (1, 2, 4):
        s = Store(str(tmp_path / f"{workers}.db"))
        pipeline.run(lines(600), s, workers=workers, chunk_size=50)
        heads.add(s.head())
        s.close()
    assert len(heads) == 1


def test_concurrent_writers_never_double_record(engine, tmp_path):
    path = str(tmp_path / "c.db")
    Store(path).close()
    results = [engine.audit_line(line) for line in lines(100)]

    def write(_):
        s = Store(path)
        added = s.add_many(results)
        s.close()
        return added

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(write, range(16))) == 100
    s = Store(path)
    assert s.verify_chain()
    s.close()


def test_key_order_does_not_create_a_new_record(engine, store):
    record = call(HELLO)
    reordered = dict(reversed(list(record.items())))
    assert store.add_many([engine.audit(record), engine.audit(reordered)]) == 1


def test_conflicting_resubmission_is_escalated(engine, store):
    store.add_many([engine.audit(call(HELLO))])
    store.add_many([engine.audit(call(HELLO, ("customer", "Yes.")))])
    assert [r["verdict"] for r in store.records()] == ["PASS", "REVIEW"]


@pytest.mark.parametrize("sql", [
    "UPDATE audits SET record = replace(record, 'PASS', 'REVIEW') WHERE seq = 2",
    "UPDATE audits SET verdict = 'VIOLATION' WHERE seq = 2",
    "DELETE FROM audits WHERE seq = 2",
])
def test_tampering_breaks_the_chain(engine, store, sql):
    store.add_many([engine.audit(call(HELLO, call_id=f"T{i}")) for i in range(4)])
    assert store.verify_chain()
    store.db.execute(sql)
    assert not store.verify_chain()


def test_personal_data_is_never_persisted(engine, store):
    card = "4111111111111111"
    record = call(HELLO, ("agent", f"Your card is {card}"), ("customer", card), call_id=card)
    store.add_many([engine.audit(record)])
    assert card not in json.dumps(list(store.records()))
