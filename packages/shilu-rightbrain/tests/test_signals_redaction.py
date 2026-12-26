"""Signal redaction and transport header safety tests split from test_signals.py for LOC headroom."""

import json

import pytest
from test_signals import NOW, TEXT, event, offer, original, path  # noqa: F401


@pytest.mark.parametrize("unsafe", [
    '"refresh_token": "hidden value"', "Cookie" + ": session=hidden value",
    "client_secret='hidden value'", "Authorization: Basic hidden", 'api_key="hidden value"',
    "<private>outer<private>inner</private>hidden</private>",
])
def test_strong_redaction_of_quote_and_rejection_of_unsafe_metadata(path, unsafe):  # noqa: F811
    def forbidden(_):
        pytest.fail("unsafe metadata")

    for field in ("audience_ref", "session_id", "waterline"):
        assert not offer(path, event(**{field: unsafe}), open_witness=forbidden)
    assert not offer(path, event(topic=unsafe), topic=unsafe, open_witness=forbidden)
    assert not offer(path, event(), session_id=unsafe, open_witness=forbidden)
    for nested in ({unsafe: 1}, {"through": unsafe}, {"refresh_token": "hidden"}):
        assert not offer(path, event(waterline={"nested": nested}), open_witness=forbidden)
    raw = f"{TEXT} {unsafe}"
    e = event(text=raw)
    msg, = offer(path, e, open_witness=lambda _: original(e, raw))
    assert TEXT in msg["text"] and unsafe not in msg["text"]
    for secret in ("hidden", "value", "outer", "inner"):
        assert secret not in json.dumps(msg)


@pytest.mark.parametrize("key", ["openai_api_key", "db_passwd", "my_secret", "session_cookie", "oauth_token"])
def test_prefixed_assignment_never_renders(path, key):  # noqa: F811
    raw = "Plan " + json.dumps({key: 'fake "hidden value" only'})
    e = event(text=raw)
    shown = offer(path, e, open_witness=lambda _: original(e, raw))
    assert "hidden" not in str(shown)
    assert not offer(path, event(2, waterline={key: "opaque"}))


def test_corrupt_transport_header_cannot_displace_valid_focus(path):  # noqa: F811
    valid = event()
    bad = event(2, observed_us=NOW, quote_sha256="x")
    assert offer(path, valid, bad, event(3, observed_us=NOW, waterline=None))[0]["w"] == 1


def test_prefix_gate_once_even_without_candidates_valid_reads_or_pending_claims(path):  # noqa: F811
    calls = []

    def gate():
        calls.append(1)
        return True

    assert not offer(path, before_claim=gate)
    assert not path.parent.exists()
    assert not offer(path, event(actor="assistant"), before_claim=gate)
    assert not offer(path, event(), open_witness=lambda _: None, before_claim=gate)
    assert offer(path, event(), before_claim=gate)
    assert not offer(path, event(), before_claim=gate)
    assert len(calls) == 6
