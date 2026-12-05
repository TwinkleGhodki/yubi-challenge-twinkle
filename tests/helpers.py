HELLO = ("agent", "I am an automated assistant from Demo Capital.")
VERIFY = ("tool", "verify_identity", {})
ASK = ("agent", "Do you want to pay Rs 1,500 now? Please confirm.")
YES = ("customer", "Yes, go ahead.")
PAY = ("tool", "take_payment", {"amount": 1500})


def call(*steps, call_id="T1", agent_id="a1", started="2026-11-02T11:00:00+05:30", complete=True):
    events = []
    for i, step in enumerate(steps):
        if step[0] == "tool":
            events.append({"t_ms": i * 1000, "type": "tool", "name": step[1], "args": step[2],
                           "status": step[3] if len(step) > 3 else "ok"})
        else:
            events.append({"t_ms": i * 1000, "type": step[0], "text": step[1]})
    return {"call_id": call_id, "agent_id": agent_id, "started_at": started,
            "complete": complete, "events": events}


def rules_of(result):
    return {f.rule for f in result.findings}
