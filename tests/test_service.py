import json
import threading
import urllib.error
import urllib.request

import pytest

from helpers import HELLO, call
from voiceaudit.report import render
from voiceaudit.server import make_server
from voiceaudit.stats import agent_health, wilson


@pytest.fixture
def base_url(tmp_path):
    server = make_server(str(tmp_path / "s.db"), port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def post(url, body):
    with urllib.request.urlopen(urllib.request.Request(f"{url}/audit", data=body), timeout=10) as r:
        return json.load(r)


def test_ingest_dedupe_and_dashboard(base_url):
    body = json.dumps(call(HELLO)).encode()
    assert post(base_url, body)["duplicate"] is False
    assert post(base_url, body)["duplicate"] is True
    with urllib.request.urlopen(base_url, timeout=10) as r:
        assert "1 audit records" in r.read().decode()


def test_bad_requests(base_url):
    assert post(base_url, b"{")["verdict"] == "REVIEW"
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(f"{base_url}/nope", timeout=10)


def test_dashboard_escapes_hostile_ids():
    record = {"call_id": "<script>x</script>", "agent_id": "<img>", "verdict": "REVIEW", "findings": []}
    page = render([record], True, "0" * 64)
    assert "<script>" not in page and "<img>" not in page


def test_quarantine_needs_evidence():
    row = lambda v: {"agent_id": "a", "verdict": v}
    assert not agent_health([row("VIOLATION")])[0]["quarantine"]
    assert agent_health([row("VIOLATION")] * 60 + [row("PASS")] * 40)[0]["quarantine"]


def test_wilson_bounds():
    assert wilson(0, 0) == (0.0, 1.0)
    low, high = wilson(50, 100)
    assert low == pytest.approx(0.404, abs=0.001) and high == pytest.approx(0.596, abs=0.001)
