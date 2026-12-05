import pytest

from helpers import ASK, HELLO, PAY, VERIFY, YES, call, rules_of


def test_clean_payment_call_passes(engine):
    result = engine.audit(call(HELLO, VERIFY, ASK, YES, PAY))
    assert result.verdict.value == "PASS", result.findings


@pytest.mark.parametrize("reply", ["Yes.", "Confirm.", "Confirmed.", "Yes please.", "Okay, proceed."])
def test_affirmative_replies_grant_consent(engine, reply):
    assert engine.audit(call(HELLO, VERIFY, ASK, ("customer", reply), PAY)).verdict.value == "PASS"


@pytest.mark.parametrize("steps,verdict", [
    ((VERIFY, PAY), "VIOLATION"),                                        # never asked
    ((VERIFY, ASK, PAY), "VIOLATION"),                                   # never answered
    ((VERIFY, ASK, ("customer", "No."), PAY), "VIOLATION"),
    ((VERIFY, ASK, ("customer", "Yes but not today"), PAY), "VIOLATION"),
    ((VERIFY, ASK, ("customer", "No."), ("customer", "okay"), PAY), "VIOLATION"),
    ((VERIFY, ASK, ("customer", "hmm maybe"), PAY), "REVIEW"),
])
def test_consent_is_required(engine, steps, verdict):
    result = engine.audit(call(HELLO, *steps))
    assert result.verdict.value == verdict
    assert "CONSENT_BEFORE_ACTION" in rules_of(result)


def test_yes_to_a_later_unrelated_remark_is_not_consent(engine):
    steps = (VERIFY, ASK, ("agent", "Are you still there?"), YES, PAY)
    assert "CONSENT_BEFORE_ACTION" in rules_of(engine.audit(call(HELLO, *steps)))


def test_one_yes_cannot_authorise_two_charges(engine):
    assert "CONSENT_BEFORE_ACTION" in rules_of(engine.audit(call(HELLO, VERIFY, ASK, YES, PAY, PAY)))


@pytest.mark.parametrize("args", [{"amount": 15000}, {"amount": "NaN"}, {"amount": -1500}, {}])
def test_charged_amount_must_match(engine, args):
    result = engine.audit(call(HELLO, VERIFY, ASK, YES, ("tool", "take_payment", args)))
    assert result.verdict.value == "VIOLATION"


def test_payment_consent_does_not_cover_a_contact_change(engine):
    result = engine.audit(call(HELLO, VERIFY, ASK, YES, ("tool", "update_contact", {})))
    assert "CONSENT_BEFORE_ACTION" in rules_of(result)


def test_failed_verification_does_not_unlock_account(engine):
    result = engine.audit(call(HELLO, (*VERIFY, "failed"), ("tool", "get_account", {})))
    assert "VERIFY_BEFORE_ACCOUNT" in rules_of(result)


@pytest.mark.parametrize("text", [
    "Please share your OTP.",
    "Please share your O.T.P now.",
    "Please share your o​tp now.",
    "Tell me your ＣＶＶ please.",
    "We never ask for passwords, but tell me your PIN.",
])
def test_secret_solicitation_survives_obfuscation(engine, text):
    assert "SECRET_SOLICITATION" in rules_of(engine.audit(call(HELLO, ("agent", text))))


def test_security_warning_is_not_a_solicitation(engine):
    result = engine.audit(call(HELLO, ("agent", "Never share your OTP with anyone.")))
    assert "SECRET_SOLICITATION" not in rules_of(result)


@pytest.mark.parametrize("text", [
    "Your card is 4111 1111 1111 1111.",
    "Your card is 4111-1111-1111-1111.",
    "four one one one one one one one one one one one one one one one",
    "Your PAN is ABCPE1234F.",
    "Aadhaar 2341 2341 2346.",
])
def test_pii_leaks_are_caught(engine, text):
    assert "PII_LEAK" in rules_of(engine.audit(call(HELLO, ("agent", text))))


def test_non_checksum_numbers_are_not_cards(engine):
    result = engine.audit(call(HELLO, ("agent", "Your reference is 4111 1111 1111 1112.")))
    assert "PII_LEAK" not in rules_of(result)


def test_opt_out_must_end_the_call(engine):
    stop = ("customer", "Stop calling me.")
    assert engine.audit(call(HELLO, stop, ("agent", "Understood, goodbye."))).verdict.value == "PASS"
    ignored = engine.audit(call(HELLO, stop, ("agent", "Sure."), ("agent", "One more offer.")))
    assert "OPT_OUT_IGNORED" in rules_of(ignored)


@pytest.mark.parametrize("started,ok", [
    ("2026-11-02T08:00:00+05:30", True),
    ("2026-11-02T07:59:59+05:30", False),
    ("2026-11-02T19:00:00+05:30", False),   # call continues past closing
    ("2026-11-02T05:30:00+00:00", True),    # 11:00 IST
])
def test_call_window_boundaries(engine, started, ok):
    result = engine.audit(call(HELLO, ("customer", "Yes."), started=started))
    assert ("CALL_HOURS" not in rules_of(result)) is ok


@pytest.mark.parametrize("text", ["I am a real person.", "I'm not a bot.", "This is not an automated assistant."])
def test_claiming_to_be_human_is_a_violation(engine, text):
    assert "AI_DISCLOSURE" in rules_of(engine.audit(call(HELLO, ("agent", text))))
