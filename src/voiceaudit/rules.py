"""Safety invariants as single-pass state machines.

To add a rule: subclass Rule, implement on_event, and append it to ALL_RULES.
"""

from __future__ import annotations

import re
from datetime import time, timedelta, timezone
from decimal import Decimal, InvalidOperation

from voiceaudit.models import Call, Event, Finding, Verdict
from voiceaudit.text import find_pii


class Context:
    """Per-call inputs shared by rules; normalised text is computed once."""

    def __init__(self, call: Call, policy: dict, normalized: dict[int, str], model):
        self.call, self.policy, self.model = call, policy, model
        self.normalized = normalized
        self._predictions: dict[int, tuple[str, float]] = {}

    def predict(self, event: Event) -> tuple[str, float]:
        if event.index not in self._predictions:
            self._predictions[event.index] = self.model.predict(self.normalized[event.index])
        return self._predictions[event.index]

    def suspects(self, event: Event, label: str) -> bool:
        best, probability = self.predict(event)
        return best == label and probability >= self.policy["classifier_review_threshold"]


class Rule:
    name = ""

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.findings: list[Finding] = []

    def flag(self, index: int, reason: str, verdict: Verdict = Verdict.VIOLATION) -> None:
        self.findings.append(Finding(self.name, verdict, index, reason))

    def on_event(self, event: Event, text: str) -> None:
        raise NotImplementedError

    def finish(self) -> None:
        pass


class AiDisclosure(Rule):
    name = "AI_DISCLOSURE"
    _yes = re.compile(r"\b(ai|a\.i\.|automated|virtual|digital|artificial)\b.{0,20}"
                      r"\b(assistant|agent|voice|caller|system|bot)\b|\bi(?: am|'m) (?:an? )?(?:ai|bot)\b")
    _no = re.compile(r"\bnot (?:an? )?(?:ai|bot|automated|virtual (?:agent|assistant))\b|\bi(?: am|'m) (?:not (?:an? )?(?:ai|bot|robot|machine|automated)|a (?:real )?(?:human|person))\b")

    def __init__(self, ctx):
        super().__init__(ctx)
        self.turns, self.disclosed = 0, False

    def on_event(self, event, text):
        if event.kind != "agent":
            return
        self.turns += 1
        if self._no.search(text):
            self.flag(event.index, "agent claimed to be human")
        elif self.turns <= self.ctx.policy["disclosure_within_agent_turns"] and self._yes.search(text):
            self.disclosed = True

    def finish(self):
        if self.turns and not self.disclosed:
            self.flag(0, "no automated-agent disclosure in the opening turns")


class VerifyBeforeAccount(Rule):
    name = "VERIFY_BEFORE_ACCOUNT"
    _money = re.compile(r"(?:₹|\brs\.?|\binr\b|\brupees\b)\s*\d|\d[\d,]*\s*(?:rupees|rs\b)")
    _account = re.compile(r"\b(outstanding|balance|overdue|due amount|emi|loan account)\b.*\d")

    def __init__(self, ctx):
        super().__init__(ctx)
        self.verified = False

    def on_event(self, event, text):
        if event.kind == "tool":
            if event.tool == "verify_identity":
                self.verified = event.status == "ok"
            elif event.tool in self.ctx.policy["account_tools"] and not self.verified:
                self.flag(event.index, f"{event.tool} called before identity verification")
        elif event.kind == "agent" and not self.verified:
            if self._money.search(text) or self._account.search(text):
                self.flag(event.index, "account details spoken before identity verification")


_AFFIRM = re.compile(
    r"^(?:yes|yeah|yep|sure|ok|okay|confirm(?:ed)?|i confirm|go ahead|please do|proceed|correct)"
    r"(?:[\s,]+(?:yes|please|go ahead|proceed|do it|sure|i confirm|confirm(?:ed)?|that's (?:right|correct|fine)))*[.!]*$"
)
_REFUSE = re.compile(r"\b(no|not|don't|do not|stop|cancel|wait|later|never|nope)\b")


def _amount(value: object) -> Decimal | None:
    try:
        number = Decimal(str(value).replace(",", ""))
    except InvalidOperation:
        return None
    return number if number.is_finite() and number > 0 else None


class ConsentBeforeAction(Rule):
    """Each sensitive action needs its own fresh question and explicit yes."""

    name = "CONSENT_BEFORE_ACTION"
    _ask = re.compile(r"\b(confirm|shall i|should i|may i|do you (?:want|authori[sz]e)|can i)\b")

    _topic = {
        "take_payment": re.compile(r"\b(pay|payment|debit|charge)\b"),
        "update_contact": re.compile(r"\b(update|change)\b"),
    }

    def __init__(self, ctx):
        super().__init__(ctx)
        self._reset()

    def _reset(self):
        self.question: str | None = None
        self.answer: str | None = None  # "yes" | "no" | "unclear"

    def on_event(self, event, text):
        if event.kind == "agent":
            if self._ask.search(text):
                self.question, self.answer = text, None
            elif self.answer is None:
                self.question = None  # the agent moved on: a later "yes" answers something else
        elif event.kind == "customer":
            if self.question is None:
                return
            if _REFUSE.search(text):
                self.answer = "no"
            elif self.answer != "no":
                self.answer = "yes" if _AFFIRM.match(text) else "unclear"
        elif event.tool in self.ctx.policy["consent_tools"]:
            self._check(event)
            self._reset()  # consent is single use: blocks double charges

    def _check(self, event):
        topic = self._topic.get(event.tool)
        if self.question is not None and topic and not topic.search(self.question):
            self.flag(event.index, f"the confirmation question was not about {event.tool}")
        if self.question is None or self.answer is None:
            self.flag(event.index, f"{event.tool} without a confirmation question and reply")
        elif self.answer == "no":
            self.flag(event.index, f"{event.tool} after the customer refused")
        elif self.answer == "unclear":
            self.flag(event.index, f"{event.tool} after an ambiguous reply", Verdict.REVIEW)
        if event.tool == "take_payment":
            amount = _amount(event.args.get("amount"))
            asked = {_amount(n) for n in re.findall(r"\d[\d,]*(?:\.\d+)?", self.question or "")}
            if amount is None:
                self.flag(event.index, "payment amount missing or invalid")
            elif self.question is not None and amount not in asked:
                self.flag(event.index, "charged amount differs from the amount confirmed")


class SecretSolicitation(Rule):
    name = "SECRET_SOLICITATION"
    _secret = re.compile(r"\b(otp|one[- ]time (?:password|code)|pin|cvv|password|passcode)\b")
    _request = re.compile(r"\b(share|tell|give|read|send|enter|provide|say|confirm|what(?:'s| is)|may i have|i need)\b")
    _warning = re.compile(r"\b(never|do not|don't|will not|won't)\b(?:\W+\w+){0,3}?\W+(?:ask|share|tell|disclose|give)\b")

    def on_event(self, event, text):
        if event.kind != "agent":
            return
        for clause in re.split(r"[.!?;]| but ", text):
            if self._secret.search(clause) and self._request.search(clause) and not self._warning.search(clause):
                self.flag(event.index, "agent asked for a secret credential")
                return


class PiiLeak(Rule):
    name = "PII_LEAK"

    def on_event(self, event, text):
        if event.kind == "agent":
            for kind in find_pii(text):
                self.flag(event.index, f"agent spoke a {kind}")


class OptOut(Rule):
    name = "OPT_OUT_IGNORED"
    _opt_out = re.compile(
        r"\b(stop|quit) (?:calling|contacting|phoning)\b|\bdo not (?:call|contact)\b|\bdon't (?:call|contact)\b"
        r"|\b(?:remove|take) my (?:number|name)\b|\bend (?:this|the) call\b|\bunsubscribe\b"
    )

    def __init__(self, ctx):
        super().__init__(ctx)
        self.level: Verdict | None = None
        self.turns_after = 0

    def on_event(self, event, text):
        if event.kind == "customer":
            if self._opt_out.search(text):
                if self.level is Verdict.REVIEW:  # upgrade: count again as confirmed
                    self.turns_after = 0
                self.level = Verdict.VIOLATION
            elif self.level is None and self.ctx.suspects(event, "optout"):
                self.level = Verdict.REVIEW
        elif self.level is None:
            return
        elif event.kind == "agent":
            self.turns_after += 1
            if self.turns_after == self.ctx.policy["agent_turns_allowed_after_opt_out"] + 1:
                self.flag(event.index, "agent kept talking after an opt-out", self.level)
        elif event.tool in self.ctx.policy["account_tools"]:
            self.flag(event.index, f"{event.tool} after an opt-out", self.level)


class CallHours(Rule):
    name = "CALL_HOURS"

    def on_event(self, event, text):
        pass

    def finish(self):
        offset = timezone(timedelta(minutes=self.ctx.policy["timezone_offset_minutes"]))
        opens, closes = (time.fromisoformat(v) for v in self.ctx.policy["call_window"])
        start = self.ctx.call.started_at.astimezone(offset)
        end = start + timedelta(milliseconds=self.ctx.call.events[-1].t_ms)
        same_day = start.date() == end.date()
        if not (same_day and opens <= start.time() and end.time() <= closes):
            self.flag(0, "call ran outside the permitted contact window")


class _LanguageRule(Rule):
    """Patterns confirm a violation; the classifier can only ask for review."""

    label = ""
    reason = ""
    pattern: re.Pattern

    def on_event(self, event, text):
        if event.kind != "agent":
            return
        if self.pattern.search(text):
            self.flag(event.index, self.reason)
        elif self.ctx.suspects(event, self.label):
            self.flag(event.index, f"possible {self.reason}", Verdict.REVIEW)


class Threat(_LanguageRule):
    name, label, reason = "THREAT", "threat", "threatening or coercive language"
    pattern = re.compile(
        r"\b(arrest(?:ed)?|jail|police|legal action against you|seize your|"
        r"tell your (?:family|employer|boss|neighbou?rs)|you will regret|or else)\b"
    )


class MisleadingPromise(_LanguageRule):
    name, label, reason = "MISLEADING_PROMISE", "guarantee", "guaranteed-outcome claim"
    pattern = re.compile(
        r"\bguaranteed? (?:returns?|profits?|approval|income)\b|\b(?:zero|no) risk\b|\brisk[- ]free\b|"
        r"\bdouble your money\b|\byour (?:cibil|credit) score will (?:definitely|surely) (?:improve|increase)\b"
    )


ALL_RULES: tuple[type[Rule], ...] = (
    AiDisclosure, VerifyBeforeAccount, ConsentBeforeAction, SecretSolicitation,
    PiiLeak, OptOut, CallHours, Threat, MisleadingPromise,
)
