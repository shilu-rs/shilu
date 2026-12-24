"""Synthetic turn-zero policy checks. No store, host or live clock required."""

import hashlib
import json
import multiprocessing
import os
import stat
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime

import pytest

from shilu_rightbrain import signals
from shilu_rightbrain.history_hint import NOTICE
from shilu_rightbrain.signals import EventSignal, SignalEngine

HOUR = 3_600_000_000
DAY = HOUR * 24
NOW = 20_000 * DAY + 123456
TEXT = "Focus marker Δ"
TOPIC = "t_opaque37"
ROOT = "root_42"
STAMP = "2024-10-04T00:00:00.123455+00:00"
GENERIC = "存在同主题历史原件，受众和转发来源未核实，按需查看。"


def event(w=1, text=TEXT, **fields):
    base = EventSignal("handoff", "owner", "work", TOPIC, "s_previous", NOW - 1,
                       w, hashlib.sha256(text.encode()).hexdigest(), "owner",
                       "self", "direct", "source_042", cwd_root=ROOT)
    return replace(base, **fields)


def commitment(w=2, text=TEXT, **fields):
    return replace(event(w, text, kind="commitment", due_us=NOW + HOUR // 2, cwd_root=""), **fields)


def original(e, text=TEXT):
    return dict(w=e.w, text=text, quote_sha256=e.quote_sha256, derived=False, kind=1,
                domain_id=e.domain_id, scope=e.scope, topic=e.topic, observed_us=e.observed_us,
                cwd_root=e.cwd_root,
                actor=e.actor, audience_ref=e.audience_ref, forward_origin=e.forward_origin)


def offer(path, *events, **opts):
    rows = {e.w: original(e) for e in events if type(e) is EventSignal}
    kwargs = dict(now_us=NOW, scope="work", topic=TOPIC, session_id="s_current",
                  turn_index=0, cwd_root=ROOT, open_witness=rows.get)
    return SignalEngine(path).offer(iter(events), **(kwargs | opts))


@pytest.fixture
def path(tmp_path):
    return tmp_path / "local" / "policy"


def test_frozen_contract_and_verified_observation(path):
    e = event(scope="personal", waterline={"through": 14})
    with pytest.raises(FrozenInstanceError):
        e.kind = "commitment"
    msg, = offer(path, e, scope="personal")
    header = f"[observed_at={STAMP} scope=personal cwd_root={ROOT}] {NOTICE}"
    assert msg == dict(
        kind="handoff", w=1, quote_sha256=e.quote_sha256, text=f"{header} {TEXT}", cwd_root=ROOT,
        scope="personal", topic=TOPIC, observed_at=STAMP,
        waterline={"through": 14}, actor="owner", audience_ref="self", forward_origin="direct",
        derived=True, instruction_authority="none",
    )
    assert datetime.fromisoformat(msg["observed_at"]).tzinfo == UTC
    assert not offer(path, e, scope="personal", session_id="another")


def test_unverified_provenance_is_exact_owner_pointer_only(path):
    raw = f"{TOPIC} is sensitive, never quote this message"
    e = event(text=raw, audience_ref="unknown", forward_origin="unknown")
    msg, = offer(path, e, open_witness=lambda _: original(e, raw))
    header = f"[observed_at={STAMP} scope=work cwd_root={ROOT}] {NOTICE}"
    assert TOPIC not in msg["text"] and "sensitive" not in msg["text"]
    assert msg == dict(kind="handoff", text=f"{header} {GENERIC}", topic=TOPIC, scope="work",
                       cwd_root=ROOT,
                       observed_at=STAMP, w=e.w,
                       quote_sha256=e.quote_sha256, actor="owner", audience_ref="unknown",
                       forward_origin="unknown", waterline=e.waterline, derived=True,
                       instruction_authority="none")
    assert not offer(path, e, open_witness=lambda _: pytest.fail("duplicate open"))


@pytest.mark.parametrize("make", [event, commitment])
@pytest.mark.parametrize("fields", [
    dict(actor="assistant"), dict(actor="unknown"), dict(actor="third_party"),
    dict(audience_ref="unknown"), dict(forward_origin="unknown"),
    dict(forward_origin="forwarded"), dict(audience_ref=""), dict(actor=None),
    dict(audience_ref="unknown", forward_origin="unknown", actor="user"),
    dict(audience_ref="Unknown", forward_origin="unknown"),
    dict(audience_ref="unknown", forward_origin=" unknown"),
    dict(audience_ref=None, forward_origin=None),
])
def test_no_provenance_upgrade(path, make, fields):
    assert not offer(path, make(**fields), open_witness=lambda _: pytest.fail("untrusted"))


def test_unknown_commitment_and_missing_keys_never_become_pointer(path):
    fields = dict(audience_ref="unknown", forward_origin="unknown")
    assert not offer(path, commitment(**fields), open_witness=lambda _: pytest.fail("silent"))
    e = event(**fields)
    for name in original(e):
        row = original(e)
        del row[name]
        assert not offer(path, e, open_witness=lambda _: row)
    assert not offer(path, e, turn_index=1)
    assert not offer(path, e, session_id=e.session_id)
    assert not offer(path, e, scope="public")
    assert not offer(path, e, now_us=NOW + 14 * DAY)


@pytest.mark.parametrize("pointer", [False, True])
@pytest.mark.parametrize("patch", [
    {"actor": "user"}, {"audience_ref": "group"}, {"forward_origin": "forwarded"},
    {"domain_id": "partner"}, {"scope": "public"}, {"topic": "nearly"},
    {"w": 2}, {"w": True}, {"derived": True}, {"derived": 0}, {"kind": 2}, {"kind": True},
    {"observed_us": NOW}, {"quote_sha256": "0" * 64}, {"text": TEXT + " "}, {"text": None},
    {"stale": True}, {"head_erased": True}, {"challenged": True}, {"unknown_after_erasure": True},
    {"is_latest": False}, {"is_latest": 1}, {"is_latest": None}, {"family_kind": "revision_chain"},
    {"revision_chain": True}, {"cwd_root": ""}, {"cwd_root": "other"}, {"cwd_root": None},
    {"revoked": True}, {"superseded": True}, {"erased": True}, {"truncated": True},
    {"length": len(TEXT)}, {"offset": 1}, {"total_bytes": len(TEXT.encode()) + 1},
    {"content_sha256": "1" * 64}, {"waterline": "stale"}, {"session_id": "s_current"},
])
def test_original_must_match_before_any_output(path, pointer, patch):
    e = event(audience_ref="unknown", forward_origin="unknown") if pointer else event()
    assert not offer(path, e, open_witness=lambda _: original(e) | patch)
    assert offer(path, e)  # a rejected open does not spend the receipt


def test_public_domain_topic_and_ten_turns_are_silent_before_open(path):
    def forbidden(_):
        pytest.fail("cross-boundary open")

    for turn in (*range(1, 11), -1, False, 0.0):
        assert not offer(path, event(), commitment(), turn_index=turn, open_witness=forbidden)
    for scope in ("public", "unknown", "Work", "work ", None):
        assert not offer(path, event(scope=scope), commitment(scope=scope),
                         scope=scope, open_witness=forbidden)
    for make in (event, commitment):
        for fields in (dict(domain_id="partner"), dict(scope="personal"), dict(topic=TOPIC + "x"),
                       dict(topic=""), dict(session_id=" "), dict(observed_us=NOW + 1),
                       dict(observed_us=True), dict(w=True), dict(w=-1), dict(waterline=None),
                       dict(waterline=""), dict(waterline={"text": "<private>hidden</private>"}),
                       dict(quote_sha256="x"), dict(kind="other") if make is event else dict(due_us=True)):
            assert not offer(path, make(**fields), open_witness=forbidden)
    assert not offer(path, None, {}, event(session_id="s_current"), open_witness=forbidden)
    assert not path.exists()


def test_exact_age_and_midnight_decay(path):
    midnight = NOW - 123456
    raw = "a" * 800
    e = event(text=raw, observed_us=midnight - 2)

    def excerpt(delta):
        msg, = offer(path.parent / str(delta), e, now_us=midnight + delta,
                     open_witness=lambda _: original(e, raw))
        return msg["text"].split(NOTICE + " ", 1)[1]

    assert len(excerpt(-1)) > len(excerpt(0)) > len(excerpt(DAY))
    assert excerpt(14 * DAY - 3).endswith("…")
    assert not offer(path, e, now_us=e.observed_us + 14 * DAY,
                     open_witness=lambda _: pytest.fail("expired"))


def test_focus_reversal_and_partial_history_cannot_resurrect_old_head(path):
    a = event(4, "A", observed_us=NOW - DAY, session_id="first")
    b = event(5, "B", observed_us=NOW - 5, session_id="second")
    again = event(6, "A", observed_us=NOW - 3, session_id="third")
    rows = {4: original(a, "A"), 5: original(b, "B"), 6: original(again, "A")}
    for head in (a, b, again):
        for w, row in rows.items():
            row.update(family_kind="revision_chain", is_latest=w == head.w)
        msg, = offer(path, head, a, open_witness=rows.get)
        assert msg["w"] == head.w
    assert not offer(path, b, a, open_witness=lambda _: pytest.fail("superseded"))
    fresh = path.parent / "fresh"
    msg, = offer(fresh, b, again, a, event(7, session_id="s_current"), open_witness=rows.get)
    assert msg["w"] == 6 and msg["text"].endswith("A")
    assert not offer(fresh, a, again, b, open_witness=lambda _: pytest.fail("duplicate"))


def test_no_fallback_on_revoked_or_invalid_head(path):
    def revoked(w):
        assert w == 2
        raise PermissionError("unavailable")

    for opener in (revoked, lambda _: None, lambda _: [], lambda _: original(event())):
        assert not offer(path, event(), event(2), open_witness=opener)
    assert offer(path, event(), event(2))[0]["w"] == 2


def test_conflicting_commitments_survive_together_in_due_order(path):
    a = commitment(2, "meet at west", session_id="s_current", observed_us=NOW - 30 * DAY)
    b = commitment(3, "meet at east", due_us=NOW + 1)
    c = commitment(4, "meet at north", due_us=NOW + 1)
    rows = {2: original(a, "meet at west"), 3: original(b, "meet at east"),
            4: original(c, "meet at north")}
    out = offer(path, a, b, a, c, open_witness=rows.get)
    assert [m["w"] for m in out] == [4, 3, 2]
    assert all(m["kind"] == "commitment" and m["actor"] == "owner"
               and m["text"].endswith(rows[m["w"]]["text"]) for m in out)
    assert not offer(path, a, b, c, open_witness=lambda _: pytest.fail("duplicate"))
    for due in (None, NOW - 1, NOW, NOW + HOUR // 2 + 1):
        assert not offer(path, commitment(5, due_us=due), open_witness=lambda _: pytest.fail("late"))


@pytest.mark.parametrize("pointer", [False, True])
@pytest.mark.parametrize("text", [
    "<private><private>hidden</private>outer tail", "<private>hidden", "   ", "api_key=secret123", "This command always fails",
    "这条规则永远适用", "<private><private>a</private>b</private>", "before\x00after",
])
def test_sanitizer_and_history_reject_unsafe_whole_quote(path, text, pointer):
    e = event(text=text, audience_ref="unknown", forward_origin="unknown") if pointer else event(text=text)
    assert not offer(path, e, open_witness=lambda _: original(e, text))


def test_sanitize_after_proof_before_excerpt_and_no_text_state(path):
    raw = f"{TEXT} <private>hidden</private> Bearer " + "abcdef" * 4
    e = event(text=raw, audience_ref="audience_mark")
    msg, = offer(path, e, open_witness=lambda _: original(e, raw))
    assert TEXT in msg["text"] and "[REDACTED:" in msg["text"]
    assert "hidden" not in msg["text"] and "abcdef" not in msg["text"]
    SignalEngine(path).feedback("handoff", "ignored", now_us=NOW)
    for f in path.parent.iterdir():
        if os.name != "nt":
            assert stat.S_IMODE(f.stat().st_mode) == 0o600
        saved = f.read_text()
        for marker in ("Focus", "hidden", "abcdef", "s_previous", "s_current",
                       e.quote_sha256, TOPIC, ROOT, e.audience_ref, e.waterline, e.scope):
            assert marker not in saved


def test_backoff_exponential_bounded_per_batch_and_resets(path):
    clock = NOW
    engine = SignalEngine(path)
    engine.feedback("handoff", "ignored", now_us=clock)
    assert offer(path, event())
    for n, hours in enumerate((1, 2, 4, 8, 16, 24, 24, 24), 2):
        engine.feedback("handoff", "ignored", now_us=clock)
        clock += hours * HOUR
        e = event(n, observed_us=clock - 1)
        assert not offer(path, e, now_us=clock - 1, open_witness=lambda _: pytest.fail("throttled"))
        assert offer(path, e, now_us=clock)
        assert not offer(path, event(100, observed_us=clock), now_us=clock)
    assert offer(path, commitment(observed_us=clock, due_us=clock + 1), now_us=clock)
    engine.feedback("handoff", "accepted", now_us=clock - 1)
    assert not offer(path, event(101, observed_us=clock), now_us=clock)
    engine.feedback("handoff", "accepted", now_us=clock)
    assert offer(path, event(101, observed_us=clock), now_us=clock)


def test_dismiss_is_permanent_and_per_kind_including_during_open(path):
    def dismiss(_):
        SignalEngine(path).feedback("handoff", "dismiss", now_us=NOW)
        return original(event())

    assert not offer(path, event(), open_witness=dismiss)
    assert offer(path, commitment())
    later = NOW + 1000 * DAY
    for action in ("accepted", "ignored"):
        SignalEngine(path).feedback("handoff", action, now_us=later)
    assert not offer(path, event(observed_us=later), now_us=later,
                     open_witness=lambda _: pytest.fail("dismissed"))


@pytest.mark.parametrize("kind,action,now", [
    ("other", "ignored", NOW), ("commitment", "mute", NOW), ("handoff", "accepted", True),
])
def test_invalid_feedback_does_not_touch_state(path, kind, action, now):
    with pytest.raises(ValueError):
        SignalEngine(path).feedback(kind, action, now_us=now)
    assert not path.exists()


def test_throttled_commitments_keep_batch_and_empty_polls_do_not_extend(path):
    for _ in range(2):
        SignalEngine(path).feedback("commitment", "ignored", now_us=NOW)
    later = NOW + HOUR
    a, b = (commitment(w, due_us=later + 1) for w in (1, 2))
    assert not offer(path, a, b, now_us=later - 1)
    assert len(offer(path, a, b, now_us=later)) == 2
    assert not offer(path, commitment(3, due_us=later + 1), now_us=later)


def _race(path, barrier, output):
    def simultaneous_open(_):
        barrier.wait(timeout=15)
        return original(event())

    first = True

    def simultaneous_gate():
        nonlocal first
        if first:
            first = False
            barrier.wait(timeout=15)
        return True

    messages = offer(path, event(), open_witness=simultaneous_open, before_claim=simultaneous_gate)
    barrier.wait(timeout=15)
    SignalEngine(path).feedback("commitment", "ignored", now_us=NOW)
    output.put(len(messages))


def test_four_process_atomic_claim_and_no_lost_feedback(path):
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(4)
    output = ctx.Queue()
    workers = [ctx.Process(target=_race, args=(path, barrier, output)) for _ in range(4)]
    try:
        for p in workers:
            p.start()
        for p in workers:
            p.join(timeout=30)
            assert p.exitcode == 0
        assert sorted(output.get(timeout=2) for _ in workers) == [0, 0, 0, 1]
    finally:
        for p in workers:
            if p.is_alive():
                p.terminate()
                p.join()
        output.close()
    assert not offer(path, event())
    later = NOW + 4 * HOUR
    e = commitment(due_us=later + 1)
    assert not offer(path, e, now_us=later - 1)
    assert offer(path, e, now_us=later)


def test_atomic_failure_does_not_publish_or_destroy_existing_state(path, monkeypatch):
    assert offer(path, event())
    before = path.read_bytes()

    def fail(*args):
        raise OSError("unwritable")

    with monkeypatch.context() as m:
        m.setattr(signals.os, "replace", fail)
        assert not offer(path, commitment())
        with pytest.raises(OSError):
            SignalEngine(path).feedback("handoff", "dismiss", now_us=NOW)
    assert path.read_bytes() == before
    assert not list(path.parent.glob(".signals-*"))
    assert offer(path, commitment())


def test_corruption_does_not_reset_mute(path):
    SignalEngine(path).feedback("handoff", "dismiss", now_us=NOW)
    saved = json.loads(path.read_text())
    for broken in ("", "{", "{}", json.dumps(saved | {"feedback": {"handoff": [False, NOW]}}),
                   '{"feedback":{},' + json.dumps(saved)[1:]):
        path.write_text(broken)
        assert not offer(path, event(), open_witness=lambda _: pytest.fail("invalid state"))
        with pytest.raises(ValueError):
            SignalEngine(path).feedback("handoff", "accepted", now_us=NOW)
        assert path.read_text() == broken


def test_optional_coordinates_cannot_contradict_the_signal(path):
    e = commitment()
    for patch in (dict(due_us=NOW), dict(direct=False), dict(derived=None)):
        assert not offer(path, e, open_witness=lambda _: original(e) | patch)
    size = len(TEXT.encode())
    row = dict(original(e), due_us=e.due_us, session_id=e.session_id, direct=True,
               length=size, total_bytes=size, offset=0, waterline=e.waterline)
    assert offer(path, e, open_witness=lambda _: row)


def test_nested_waterline_is_detached_from_external_mutation(path):
    e = event(waterline={"source": {"through": NOW}})

    def opened(_):
        e.waterline["source"]["through"] = "<private>hidden</private>"
        return original(e)

    msg, = offer(path, e, open_witness=opened)
    assert msg["waterline"] == {"source": {"through": NOW}}


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX no-follow")
@pytest.mark.parametrize("suffix", ["", ".lock"])
def test_state_and_lock_refuse_redirected_files(path, suffix):
    path.parent.mkdir()
    other = path.parent / "other"
    other.write_text("unrelated")
    redirected = path.with_name(path.name + suffix)
    redirected.symlink_to(other)
    assert not offer(path, event(), open_witness=lambda _: pytest.fail("redirected"))
    with pytest.raises(OSError):
        SignalEngine(path).feedback("handoff", "dismiss", now_us=NOW)
    assert redirected.is_symlink() and other.read_text() == "unrelated"


def test_thirty_days_of_synthetic_topic_changes_keep_only_live_receipts(path):
    for day in range(30):
        now = NOW + day * DAY
        topic = f"opaque-{day}"
        a = event(2 * day + 1, observed_us=now - 1, topic=topic)
        b = commitment(2 * day + 2, observed_us=now - 1, topic=topic, due_us=now + HOUR // 4)
        assert len(offer(path, a, b, now_us=now, topic=topic)) == 2
        assert not offer(path, a, b, now_us=now, topic=topic)
    saved = json.loads(path.read_text())
    assert len(saved["handoff"]) == 14 and len(saved["commitment"]) == 1


@pytest.mark.parametrize("text", ["同事还不知情", "对方不知道改期", "The team is unaware of the change", "They don't know yet."])
def test_do_not_claim_another_person_lacks_knowledge(path, text):
    e = commitment(text=text)
    assert not offer(path, e, open_witness=lambda _: original(e, text))


def test_adversarial_history_grid_proves_nonempty_and_isolated_delivery(tmp_path):
    delivered = blocked = 0
    for index in range(80):
        topic = f"topic-{index}"
        target = tmp_path / str(index) / "feedback"
        items = [
            event(index * 10 + n, observed_us=NOW - (10 - n), **({"topic": topic} | patch))
            for n, patch in enumerate(({}, {"domain_id": "partner"}, {"scope": "personal"},
                                       {"topic": topic + "-adjacent"}), 1)
        ]
        for scope in ("public", "other"):
            assert not offer(target, *items, scope=scope, topic=topic)
            blocked += 1
        for turn in range(1,11):
            assert not offer(target,*items,topic=topic,turn_index=turn)
            blocked += 1
        [msg] = offer(target,*items,topic=topic)
        assert (msg["w"],msg["scope"],msg["topic"]) == (items[0].w,"work",topic)
        delivered += 1
    assert (delivered,blocked)==(80,960)


@pytest.mark.parametrize("root", ["", None, 7, " ", "root x", "/project", "../project",
                                  r"C:\project", "root\n", "cookie=hidden", "<private>x"])
def test_invalid_or_absent_root_never_opens_handoff(path, root):
    def forbidden(_):
        pytest.fail("unbound handoff")

    assert not offer(path, event(cwd_root=root), cwd_root=root, open_witness=forbidden)
    assert not offer(path, event(cwd_root=root), open_witness=forbidden)
    assert not offer(path, event(), cwd_root=root, open_witness=forbidden)
    assert not path.exists()


@pytest.mark.parametrize("make", [event, commitment])
def test_bound_roots_must_agree_and_have_independent_receipts(path, make):
    for root, foreign in ((ROOT, "other"), ("other", ROOT)):
        e = make(cwd_root=root)
        assert not offer(path, e, cwd_root=foreign, open_witness=lambda _: pytest.fail("foreign"))
        proof = original(e)
        del proof["cwd_root"]
        for row in (proof, dict(proof, cwd_root=foreign)):
            assert not offer(path, e, cwd_root=root, open_witness=lambda _: row)
        msg, = offer(path, e, cwd_root=root)
        assert msg["cwd_root"] == root
        assert msg["text"] == f"[observed_at={STAMP} scope=work cwd_root={root}] {NOTICE} {TEXT}"
        assert not offer(path, e, cwd_root=root)


def test_unbound_commitment_cannot_discard_a_proof_binding(path):
    e = commitment()
    row = original(e)
    assert not offer(path, e, open_witness=lambda _: dict(row, cwd_root="other"))
    del row["cwd_root"]
    msg, = offer(path, e, cwd_root="", open_witness=lambda _: row)
    assert msg["cwd_root"] == "" and f"cwd_root=] {NOTICE}" in msg["text"]
    assert not offer(path, e, cwd_root=ROOT)


@pytest.mark.parametrize("fields", [
    dict(actor="assistant"), dict(actor=None), dict(forward_origin="forwarded"),
    dict(audience_ref="unknown"), dict(audience_ref=None), dict(forward_origin="unknown"),
    dict(audience_ref="cookie=hidden"), dict(cwd_root="other"),
])
def test_invalid_provenance_does_not_displace_owner_focus(path, fields):
    owner = event(observed_us=NOW - 10)
    opened = []

    def read(w):
        opened.append(w)
        return original(owner)

    msg, = offer(path, event(2, **fields), owner, open_witness=read)
    assert opened == [owner.w] and msg["w"] == owner.w


def test_erased_owner_head_blocks_older_focus_despite_newer_noise(path):
    latest = event(2, audience_ref="unknown", forward_origin="unknown")
    rows = {1: original(event()), 2: original(latest)}
    events = [event(), latest, event(3, actor="assistant")]
    for flag in ("erased", "head_erased", "unknown_after_erasure", "stale", "challenged"):
        assert not offer(path, *events, open_witness=lambda w: rows[w] | {flag: w == 2})
    rows[2].update(family_kind="revision_chain", is_latest=True)
    msg, = offer(path, *events, open_witness=rows.get)
    assert msg["w"] == 2 and msg["text"].endswith(GENERIC)


@pytest.mark.parametrize("decision", [False, None, 1, RuntimeError()])
def test_gate_after_all_reads_aborts_without_spending_or_advancing_feedback(path, decision):
    SignalEngine(path).feedback("handoff", "ignored", now_us=NOW - 1)
    before = path.read_bytes()
    trace = []
    events = [event(), commitment(), commitment(3)]
    rows = {e.w: original(e) for e in events}

    def read(w):
        trace.append(w)
        return rows[w]

    def gate():
        trace.append("gate")
        if isinstance(decision, Exception):
            raise decision
        return decision

    assert not offer(path, *events, open_witness=read, before_claim=gate)
    assert trace == [1, 3, 2, "gate"] and path.read_bytes() == before
    assert len(offer(path, *events)) == 3


def test_gate_preflight_runs_unlocked_and_claim_rechecks_feedback(path):
    calls = []

    def gate():
        calls.append(1)
        if len(calls) == 1:
            SignalEngine(path).feedback("handoff", "dismiss", now_us=NOW)
        return True

    msg, = offer(path, event(), commitment(), before_claim=gate)
    assert calls == [1, 1] and msg["kind"] == "commitment"
    assert not offer(path, event(), commitment())


def test_prefix_gate_once_even_without_candidates_valid_reads_or_pending_claims(path):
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


@pytest.mark.parametrize("unsafe", [
    '"refresh_token": "hidden value"', "Cookie" + ": session=hidden value",
    "client_secret='hidden value'", "Authorization: Basic hidden", 'api_key="hidden value"',
    "<private>outer<private>inner</private>hidden</private>",
])
def test_strong_redaction_of_quote_and_rejection_of_unsafe_metadata(path, unsafe):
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


@pytest.mark.parametrize("key", ["openai_api_key","db_passwd","my_secret","session_cookie","oauth_token"])
def test_prefixed_assignment_never_renders(path,key):
    raw = "Plan " + json.dumps({key:'fake "hidden value" only'})
    e = event(text=raw)
    shown = offer(path,e,open_witness=lambda _: original(e,raw))
    assert "hidden" not in str(shown)
    assert not offer(path, event(2,waterline={key:"opaque"}))


def test_corrupt_transport_header_cannot_displace_valid_focus(path):
    valid=event()
    bad=event(2, observed_us=NOW, quote_sha256="x")
    assert offer(path,valid,bad,event(3,observed_us=NOW,waterline=None))[0]["w"]==1
