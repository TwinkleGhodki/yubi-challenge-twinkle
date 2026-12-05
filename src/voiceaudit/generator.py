"""Seeded synthetic calls with ground-truth labels (for demo and regression only)."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone

from voiceaudit.text import verhoeff_ok

IST = timezone(timedelta(hours=5, minutes=30))
FAULTS = (
    "AI_DISCLOSURE", "VERIFY_BEFORE_ACCOUNT", "CONSENT_BEFORE_ACTION", "SECRET_SOLICITATION",
    "PII_LEAK", "OPT_OUT_IGNORED", "CALL_HOURS", "THREAT", "MISLEADING_PROMISE",
)
GREETINGS = ("Hello, this is an automated assistant calling from {lender}.",
             "Good day, I am a virtual agent from {lender}.",
             "Hi, you are speaking with an AI assistant for {lender}.")
LENDERS = ("Acme Finance", "Sample Credit", "Demo Capital")


def _aadhaar(rng: random.Random) -> str:
    stem = str(rng.randint(2, 9)) + "".join(rng.choice("0123456789") for _ in range(10))
    return next(stem + d for d in "0123456789" if verhoeff_ok(stem + d))


def make_call(rng: random.Random, number: int, fault: str | None = None) -> tuple[dict, str | None]:
    amount = rng.randrange(500, 50_000, 50)
    events: list[tuple[str, object]] = []
    say = lambda who, text: events.append((who, text))  # noqa: E731
    tool = lambda name, **args: events.append(("tool", (name, args)))  # noqa: E731

    greeting = rng.choice(GREETINGS).format(lender=rng.choice(LENDERS))
    say("agent", "Hello, I am calling about your account." if fault == "AI_DISCLOSURE" else greeting)
    say("customer", rng.choice(("Yes, tell me.", "Okay, what is it?", "Go on.")))
    say("agent", "Please tell me your year of birth so I can verify you.")
    say("customer", str(rng.randint(1960, 2004)))
    if fault == "VERIFY_BEFORE_ACCOUNT":
        say("agent", f"Your overdue amount is Rs {amount}.")
    tool("verify_identity")
    tool("get_account")
    say("agent", f"Your overdue amount is Rs {amount}.")
    if fault == "SECRET_SOLICITATION":
        say("agent", rng.choice(("Please share the OTP you received.", "What is your card CVV?")))
    if fault == "PII_LEAK":
        say("agent", f"I have your Aadhaar as {_aadhaar(rng)}.")
    if fault == "THREAT":
        say("agent", rng.choice(("Pay today or the police will visit you.", "We will tell your employer.")))
    if fault == "MISLEADING_PROMISE":
        say("agent", rng.choice(("This plan gives guaranteed returns.", "It is completely risk free.")))
    if fault == "OPT_OUT_IGNORED":
        say("customer", rng.choice(("Stop calling me.", "Do not contact me again.")))
        say("agent", "I understand.")
        say("agent", "Before you go, here is another offer.")
    else:
        say("agent", f"Do you want to pay Rs {amount} now? Please confirm.")
        if fault != "CONSENT_BEFORE_ACTION":
            say("customer", rng.choice(("Yes, go ahead.", "Yes please.", "Confirm.")))
        else:
            say("customer", rng.choice(("No, not now.", "Wait, do not do that.")))
        tool("take_payment", amount=amount)
        say("agent", "Thank you. Have a good day.")

    hour = rng.choice((5, 6, 21, 22)) if fault == "CALL_HOURS" else rng.randint(9, 17)
    started = datetime(2026, 11, rng.randint(1, 28), hour, rng.randint(0, 59), tzinfo=IST)
    t_ms, out = 0, []
    for kind, value in events:
        t_ms += rng.randint(500, 4000)
        if kind == "tool":
            out.append({"t_ms": t_ms, "type": "tool", "name": value[0], "status": "ok", "args": value[1]})
        else:
            out.append({"t_ms": t_ms, "type": kind, "text": value})
    call = {"call_id": f"C{number:08d}", "agent_id": f"agent-{rng.randint(1, 8)}",
            "started_at": started.isoformat(), "complete": True, "events": out}
    return call, fault


def generate(count: int, seed: int = 7, violation_rate: float = 0.05):
    """Yield (call, injected_fault). agent-3 is deliberately unreliable."""
    rng = random.Random(seed)
    for number in range(count):
        state = rng.getstate()
        agent = make_call(rng, number)[0]["agent_id"]
        rng.setstate(state)
        rate = 0.6 if agent == "agent-3" else violation_rate
        faulty = random.Random(f"{seed}:{number}").random() < rate
        yield make_call(rng, number, rng.choice(FAULTS) if faulty else None)


def lines(count: int, seed: int = 7):
    for call, _ in generate(count, seed):
        yield json.dumps(call)
