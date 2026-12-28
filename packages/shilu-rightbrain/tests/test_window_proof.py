from hashlib import sha256

import pytest
from shilu_rightbrain import _neighbor_check as windows
from shilu_rightbrain.query import EvidenceChanged


def row(data):
    raw = data.encode() if isinstance(data, str) else data
    payload = {"text": data} if isinstance(data, str) else {"bytes_hex": raw.hex()}
    return dict(w=135, namespace="notes", revision=1, source="shared", offset=0, total_bytes=33,
                length=len(raw), quote_sha256="b"*64, range_sha256=sha256(raw).hexdigest(), **payload)


@pytest.mark.parametrize("short,long", [("nd layo", "nd layou"), ("甲乙".encode()[:5], "甲乙")])
def test_different_budget_same_original(short, long):
    a, b = row(short), row(long)
    assert windows._merge_window_proof(a, b) is b
    assert windows._merge_window_proof(b, a) is b


@pytest.mark.parametrize("change", [
    dict(text="nd layx"), dict(length=8), dict(quote_sha256="d"*64), dict(range_sha256="1"*64),
    dict(offset=1), dict(total_bytes=34), dict(namespace="other"), dict(revision=True),
    dict(w=136), dict(extra=None), dict(source="other"), dict(bytes_hex="ff"),
    dict(bytes_hex="invalid"), row("nd xayo"),
])
def test_mismatched_proof_aborts(change):
    bad = dict(row("nd layo"), **change)
    for pair in ((bad, row("nd layou")), (row("nd layou"), bad)):
        with pytest.raises(EvidenceChanged, match="^changed window proof$"):
            windows._merge_window_proof(*pair)


def test_nested_metadata_is_type_sensitive():
    with pytest.raises(EvidenceChanged, match="changed window proof"):
        windows._merge_window_proof(dict(row("nd layo"), links=[{"w": 1}]),
                                    dict(row("nd layou"), links=[{"w": True}]))


def test_missing_bytes_and_bad_hex_abort():
    for value in ({}, {"bytes_hex": "not-hex"}):
        bad = row("nd layo")
        del bad["text"]
        with pytest.raises(EvidenceChanged, match="changed window proof"):
            windows._merge_window_proof(row("nd layou"), dict(bad, **value))


def test_two_centers_retain_longest_unread_probe(monkeypatch):
    from types import SimpleNamespace

    samples = {131: row("nd layo"), 132: row("nd layou")}
    consumed = []

    def probe(session, center, radius, *, pages):
        consumed.append(next(pages))
        return {135: samples[center]}

    monkeypatch.setattr(windows, "_possible", lambda *args: True)
    monkeypatch.setattr(windows, "_window", probe)
    monkeypatch.setattr(windows, "_unread", lambda *args: [135])
    session = SimpleNamespace(opened=samples, excluded={})
    proofs = {}
    assert windows.eligible(session, [131, 132], set(), proofs=proofs) == {131: [135], 132: [135]}
    assert proofs[135] is samples[132]
    assert consumed == [0, 1]


def test_exhausted_window_budget_does_not_request_another_page():
    # The session would raise if the reader tried to issue even one request.
    assert windows._window(object(), 131, windows.RADIUS, pages=iter(())) is None
