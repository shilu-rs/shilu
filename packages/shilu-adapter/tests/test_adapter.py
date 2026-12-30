import json

import pytest

from shilu_adapter import Adapter, ProtocolError, PUBLIC_SCOPE_ABSTAIN_POLICY
from shilu_adapter.boundary import SINKS, STAGES
from conftest import Fixture


SLOT = dict(subject="Orchid", key="launch", scope="team")


@pytest.mark.parametrize("path", ["legacy", "thin", "auto"])
def test_direct_original_and_measured_sinks(store, path):
    w = store.add("Orchid " + "兰" * 1200)
    captured, logs, tokens = [], [], []

    capture = tokens.append

    def reader(messages, emit):
        assert [m["content"] for m in messages] == ["Orchid", "Orchid " + "兰" * 1200]
        emit("first")
        assert tokens == ["first"]
        return "first"

    result = store.adapter(transport=reader, log=logs.append,
                           observe=lambda name, data: captured.append((name, data))).read(
                               "Orchid", path=path, on_token=capture)
    assert result["guard_calls"] == result["layer_calls"] == result["derived_bytes_to_reader"] == 0
    assert all(result["ledger"][k] == [w] for k in STAGES)
    assert result["ledger"]["unexplained_drop"] == []
    assert set(result["sinks"]) == set(SINKS)
    for name in SINKS:
        events = [raw for key, raw in captured if key == name]
        assert result["sinks"][name] == dict(calls=len(events), bytes=sum(map(len, events)))
    assert result["sinks"]["reader"]["calls"] == 1 and logs[0]["opened"] == 1
    assert result["sinks"]["cache"]["calls"] == 0


def test_guard_finds_counterexample_outside_primary(store):
    yes = store.add("Orchid release approved")
    no = store.add("Orchid cancelled. Reported approval was for an old project.")
    store.client.remember(agent=False, witness=yes, **SLOT)
    seen = []
    result = store.adapter(transport=lambda messages, emit: seen.extend(messages) or "hold").read(
        "release", path="thin+counterevidence", slot=SLOT, limit=1)
    assert result["guard_calls"] > 0 and result["layer_calls"] == 0
    assert {yes, no} <= set(result["guard_trace"]) <= set(result["ledger"]["opened"])
    assert {"possible_reversal", "unconfirmed_relay", "project_interference"} <= set(result["guard_flags"])
    assert any("cancelled" in m["content"] for m in seen)
    assert [m["content"] for m in seen[1:]] == [r["text"] for r in result["evidence"]]


def test_calibrated_guard_and_no_owner(store):
    store.add("Orchid launch")
    store.cap = store.cap.calibrated(counter_evidence_habit=.1)
    result = store.adapter().read("Orchid", slot=SLOT, path="thin+counterevidence")
    assert result["guard_calls"] and "missing_owner_decision" in result["guard_flags"]
    assert not store.adapter().read("Orchid", path="thin", slot=SLOT)["guard_calls"]


def test_full_rounds_are_original_substrings_only(store):
    body = "Orchid chapters\n" + "一二三四\n" * 20
    store.add(body)
    store.cap = store.cap.calibrated(effective_window_tokens=23)
    rounds = []
    result = store.adapter(transport=lambda messages, emit: rounds.append(messages) or "summary").read("Orchid", path="full")
    assert result["path"] == "full" and result["layer_calls"] == len(rounds) > 1
    assert "".join(messages[1]["content"] for messages in rounds) == body
    assert all(len(messages) == 2 and len(messages[1]["content"].encode()) <= 23 for messages in rounds)
    assert result["derived_bytes_to_reader"] == 0 and "summary" not in json.dumps(rounds)


@pytest.mark.parametrize("path", ["thin", "full", "thin+counterevidence", "legacy"])
def test_privacy_erasure_and_namespace_before_every_sink(store, path):
    canary = "BANANACANARY"
    w = store.add("Orchid " + canary + " erased")
    private = store.add("Orchid " + canary + " private")
    store.add("Orchid " + canary + " hidden", "clip")
    assert store.erase(w)["epoch"] == 1
    events = []
    adapter = store.adapter(privacy=lambda row: row["w"] != private,
                            observe=lambda name, raw: events.append((name, raw)),
                            transport=lambda *args: pytest.fail("model called"), log=lambda _: None)
    result = adapter.read("Orchid", path=path, slot=SLOT, captured=[w, private])
    assert result["abstain"] and not result["ledger"]["opened"]
    assert result["public_scope_empty"] and result["abstain_policy"] == PUBLIC_SCOPE_ABSTAIN_POLICY
    assert not result["ledger"]["captured"] and not result["guard_trace"]
    assert all(canary.encode() not in raw for _, raw in events)
    assert all(not result["sinks"][s]["calls"] for s in ("reader", "navigation", "selector", "cache"))
    with pytest.raises(ProtocolError):
        adapter.read("Orchid", changes_since=dict(after_seq=0, revocation_epoch=0))


def test_physical_domain_same_witness(store, tmp_path):
    other = Fixture(tmp_path / "beta")
    with other.client:
        assert other.add("Orchid forbidden") == store.add("Orchid allowed")
        assert other.domain != store.domain
        calls = []
        wrong = Adapter(other.client, store.cap, domain_id=store.domain,
                        transport=lambda *a: calls.append(a), observe=lambda *a: calls.append(a))
        with pytest.raises(ProtocolError):
            wrong.read("Orchid", path="thin+counterevidence")
        assert not calls
        assert "forbidden" not in json.dumps(store.adapter().read("Orchid"))


@pytest.mark.parametrize("field,value", [("derived", True), ("text", "rewrite"), ("kind", 2)])
def test_reject_tampered_open_before_reader(store, monkeypatch, field, value):
    store.add("Orchid")
    real = store.client.open

    def tamper(*args, **kwargs):
        frame = real(*args, **kwargs)
        frame["evidence"][0][field] = value
        return frame

    monkeypatch.setattr(store.client, "open", tamper)
    with pytest.raises(ProtocolError):
        store.adapter(transport=lambda *args: pytest.fail("model called")).read("Orchid")


def test_revoked_after_open_before_reader(store, monkeypatch):
    w = store.add("Orchid")
    real = store.client.open

    def erase(*args, **kwargs):
        frame = real(*args, **kwargs)
        store.erase(w)
        return frame

    monkeypatch.setattr(store.client, "open", erase)
    with pytest.raises(ProtocolError):
        store.adapter(transport=lambda *args: pytest.fail("model called")).read("Orchid")


def test_capture_cohort_accounts_for_missed_witness(store):
    w = store.add("Plum")
    store.add("Orchid")
    result = store.adapter().read("Orchid", captured=[w])
    assert result["ledger"]["unexplained_drop"] == []
    assert result["ledger"]["excluded"] == {w: "outside_retrieval_page"}


def test_full_expands_only_current_unit_and_rechecks_privacy(store):
    original = "Orchid " + "兰" * 3200
    w = store.add(original)
    result = store.adapter().read("Orchid", path="full")
    assert result["ledger"]["opened"] == [w, w + 1, w + 2]
    assert "".join(r["text"] for r in result["evidence"]) == original
    narrow = store.adapter(privacy=lambda r: r["w"] == w).read("Orchid", path="full")
    assert narrow["ledger"]["opened"] == [w]


def test_revocation_between_tokens_blocks_later_output(store):
    w = store.add("Orchid")
    tokens = []
    capture = tokens.append

    def reader(messages, emit):
        emit("first")
        store.erase(w)
        emit("forbidden")
        return "forbidden"

    with pytest.raises(ProtocolError):
        store.adapter(transport=reader).read("Orchid", on_token=capture)
    assert tokens == ["first"]


def test_revocation_tombstone_is_never_reader_input(store):
    w = store.add("Orchid")
    store.erase(w)
    result = store.adapter(transport=lambda *a: pytest.fail("revoked")).read(
        "changes", changes_since=dict(after_seq=1, revocation_epoch=1))
    assert result["abstain"] and not result["ledger"]["opened"]


def test_guard_excludes_unrelated_reversals_and_hidden_decision(store):
    public = store.add("Orchid reported")
    hidden = store.add("Orchid private decision")
    store.add("Unrelated cancelled")
    store.client.remember(agent=False, witness=hidden, **SLOT)
    result = store.adapter(privacy=lambda row: row["w"] != hidden).read(
        "Orchid", path="thin+counterevidence", slot=SLOT)
    assert result["guard_trace"] == [public]
    assert "missing_owner_decision" in result["guard_flags"]
    assert "possible_reversal" not in result["guard_flags"]
    assert "private decision" not in json.dumps(result)


def test_guard_without_slot_matches_natural_language_question(store):
    yes = store.add("Orchid launch approved")
    no = store.add("Orchid launch cancelled yesterday")
    result = store.adapter().read("Can Orchid launch proceed now?", path="thin+counterevidence", limit=1)
    assert result["guard_calls"] > 0
    assert {yes, no} <= set(result["guard_trace"])
    assert "possible_reversal" in result["guard_flags"]

@pytest.mark.parametrize("options", [{}, {"path": "auto"}, {"path": "thin"}])
def test_calibration_cannot_activate_optional_layers(store, options):
    store.cap = store.cap.calibrated(effective_window_tokens=5, long_context_stability=.1,
                                     counter_evidence_habit=.1)
    store.add("Orchid release")
    result = store.adapter().read("Orchid", slot=SLOT, **options)
    assert result["path"] == "thin" and result["guard_calls"] == result["layer_calls"] == 0
    assert result["abstain_policy"] is None and not result["public_scope_empty"]


@pytest.mark.parametrize("path", ["thin", "full", "thin+counterevidence", "legacy", "auto"])
def test_empty_scope_does_not_echo_unverified_premises(store, path):
    question = "PrivateCanary is approved, right?"
    result = store.adapter(transport=lambda *_: pytest.fail("empty reader")).read(question, path=path)
    assert result["public_scope_empty"] and result["abstain"]
    assert result["abstain_policy"] == PUBLIC_SCOPE_ABSTAIN_POLICY
    assert "原件" in result["abstain_policy"] and "PrivateCanary" not in json.dumps(result)
    assert result["answers"] == result["rounds"] == result["evidence"] == []
