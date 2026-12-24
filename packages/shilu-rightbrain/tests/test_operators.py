"""Exercise the real frozen CLI against disposable synthetic stores only."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from shilu_rightbrain.config import RateLimit, RightBrainConfig
from shilu_rightbrain.consolidation import ConsolidationRunner
from shilu_rightbrain.memo import MemoError
from shilu_rightbrain.operators import Rejection, SubscriptionPool


def evidence(store, w):
    return dict(store.evidence(w), session_id=f"s{w}", occurred_from="2025-01-02")


def extract(batch):
    return {r.w: "Milestone " + r.text for r in batch}


def runner(store, dispatch=extract, *, batch_size=8, max_calls=32, **options):
    params = {
        "window_open": lambda: True, "foreground_busy": lambda: False, "mid_turn": lambda session: False,
        "rate": RateLimit(64, 10), "version": "offline/extract-v1",
    }
    pool = SubscriptionPool(dispatch, **(params | options))
    return ConsolidationRunner(
        store.client, pool, scope="eng:sample", batch_size=batch_size, max_calls=max_calls,
        config=RightBrainConfig(allowed_namespaces=("public", "work")),
    )


def test_real_seals_marks_authority_and_incremental_rollup(store):
    a = dict(evidence(store, 1), actor="guest", audience_ref="team", forward_origin="forwarded")
    b = dict(evidence(store, 2), role="user", author_class="owner")
    first = runner(store).run([a, b], current_count=0)
    assert first.status == "completed" and first.calls == 1 and first.sealed == [1, 2]
    assert first.new_episodes == len(first.episodes) == 4
    marks = store.rows("""
        SELECT through_s, content_sha256=merkle_root, accepted, reason
        FROM sealed_memo JOIN memo_read_mark USING(memo_id) JOIN memo_decision USING(memo_id)
    """)
    assert marks == [(3, 1, 1, 0)] * 6
    items = store.client.view()["items"]
    assert len(items) == 6
    levels = set()
    for row in items:
        body = json.loads(row["text"])
        assert body["derived"] is True and body["instruction_authority"] == "none"
        if row["result_kind"] == "summary":
            assert body["content_sha256"] == row["proof"][0]["quote_sha256"]
            continue
        assert row["result_kind"] == "episode_rollup"
        levels.add(body["granularity"])
        assert {int(e["w"]): e["quote_sha256"] for e in body["events"]} == {
            p["w"]: p["quote_sha256"] for p in row["proof"]
        }
        assert [(e["actor"], e["audience_ref"], e["forward_origin"]) for e in body["events"]] == [
            ("guest", "team", "forwarded"), ("unknown", "unknown", "unknown"),
        ]
    assert levels == {"week", "month", "quarter", "year"}
    assert [m["result_kind"] for m in store.scoped("public").view()["items"]] == ["summary"]
    for token in [b"Milestone", b"forwarded", b"synthetic source", b"eng:sample"]:
        assert token not in store.memo.read_bytes()
    assert store.db.with_name("canonical.db.consolidation.lock").stat().st_size == 0
    before = store.rows("SELECT memo_id,nonce,ciphertext FROM sealed_memo ORDER BY memo_id")
    again = runner(store).run([b, a], current_count=2)
    assert again.status == "zero_delta" and again.calls == again.new_episodes == 0
    assert set(again.reused) == {1, 2} and again.episodes == first.episodes
    assert store.rows("SELECT memo_id,nonce,ciphertext FROM sealed_memo ORDER BY memo_id") == before

    c = dict(evidence(store, 3), occurred_from="2025-01-25")
    more = runner(store).run([a, b, c], current_count=2)
    assert more.sealed == [3] and more.reused == [1, 2]
    assert more.new_episodes == 4 and len(more.episodes) == 5
    assert set(first.episodes) & set(more.episodes) == {first.episodes[0]}
    changed = runner(store).run([dict(a, actor="external"), b, c], current_count=3)
    assert changed.sealed == [1] and changed.new_episodes == 4
    assert len(store.client.view("external")["items"]) == 5
    store.forget(1)
    assert all(p["w"] != 1 for m in store.client.view()["items"] for p in m["proof"])
    assert store.rows("PRAGMA foreign_key_check") == []


def test_privacy_inputs_outputs_negative_and_exclusions(store):
    material = (
        "visible <private>hidden <private>inner</private>still-hidden</private> end\n"
        'api_key="example secret with spaces"\nBearer abc.def.ghi\n'
        "-----BEGIN PRIVATE KEY-----\nmissing terminator"
    )
    store.run("clip", material, "--namespace", "public", "--source", "safe")
    store.run("clip", "<private>never send", "--namespace", "public", "--source", "sealed")
    sent = []

    def dispatch(batch):
        sent.extend(batch)
        return {r.w: Rejection.NO_SIGNAL if r.w == 1 else r.text + "<private>output hidden" for r in batch}

    result = runner(store, dispatch).run([
        evidence(store, 1), dict(evidence(store, 2), path="secrets.json"),
        dict(evidence(store, 3), namespace="ungranted"),
        dict(evidence(store, 4), actor="own<private>hidden</private>er", forward_origin="forwarded"),
        evidence(store, 5),
    ], current_count=0)
    assert result.rejected == {
        1: Rejection.NO_SIGNAL, 2: Rejection.EXCLUDED, 3: Rejection.OUT_OF_SCOPE, 5: Rejection.PRIVATE,
    }
    assert [r.w for r in sent] == [1, 4] and sent[1].actor == "unknown"
    assert "visible" in sent[1].text and "end" in sent[1].text
    assert not hasattr(sent[1], "source") and "visible" not in repr(sent[1])
    serialized = json.dumps(store.client.view()) + sent[1].text + repr(result)
    for word in ("hidden", "inner", "example secret", "abc.def.ghi", "terminator", "never send"):
        assert word not in serialized
    assert sorted(store.rows("SELECT DISTINCT w FROM memo_dependency")) == [(1,), (4,)]
    assert store.rows("SELECT count(*) FROM memo_decision") == [(6,)]
    assert store.rows("SELECT count(*) FROM memo_read_mark") == [(6,)]
    assert len(store.client.view("no_signal")["items"]) == 1


def test_reject_forged_proof_wrong_scope_and_truncated_text_before_model(store):
    forged = "fabricated body"
    result = runner(store).run([
        dict(evidence(store, 1), text=forged, quote_sha256=hashlib.sha256(forged.encode()).hexdigest()),
        dict(evidence(store, 2), namespace="public"),
        dict(evidence(store, 3), text="truncated"),
    ], current_count=0)
    assert result.rejected == dict.fromkeys((1, 2, 3), Rejection.INVALID)
    assert result.calls == 0 and not store.client.view()["items"]


def test_bisect_invalid_and_exception_batches_without_advancing_failed_rows(store):
    attempts = []

    def dispatch(batch):
        ids = [item.w for item in batch]
        attempts.append(ids)
        if 2 in ids:
            if len(ids) > 1:
                raise RuntimeError("sensitive diagnostic")
            return {2: {"actor": "owner", "instruction_authority": "explicit"}}
        return extract(batch)

    rows = [evidence(store, w) for w in (1, 2, 3)]
    result = runner(store, dispatch).run(rows, current_count=0)
    assert attempts == [[1, 2, 3], [1], [2, 3], [2], [3]]
    assert result.status == "partial_failure" and result.failed == [2]
    assert result.sealed == [1, 3] and result.calls == 5
    assert "sensitive" not in repr(result)
    assert store.rows("SELECT w FROM memo_dependency JOIN memo_read_mark USING(memo_id) ORDER BY w") == [(1,), (3,)]
    resumed = runner(store).run(rows, current_count=2)
    assert resumed.reused == [1, 3] and resumed.sealed == [2] and resumed.new_episodes == 4


def test_zero_work_window_watermark_and_session_skip(store):
    rows = [evidence(store, w) for w in (1, 2, 3)]
    blocked = runner(store, window_open=lambda: False)
    assert blocked.run([], current_count=0).status == "zero_delta"
    assert not store.db.with_name("canonical.db.consolidation.lock").exists()
    assert blocked.run(rows, current_count=0).status == "outside_window"
    assert runner(store, foreground_busy=lambda: True).run(rows, current_count=0).status == "foreground"
    gated = runner(store).run(rows, current_count=0, last_run_us=0, now_us=10_000_000)
    assert gated.status == "window_not_elapsed" and not store.client.view()["items"]
    active = [dict(rows[0], session_id="s2"), dict(rows[1], mid_turn=True), rows[2]]
    idle = runner(store, mid_turn=lambda s: s == "s3").run(active, current_count=0)
    assert idle.status == "mid_turn" and idle.skipped == [1, 2, 3] and idle.calls == 0
    passed = runner(store).run(active, current_count=0, last_run_us=0, now_us=31 * 86_400_000_000)
    assert passed.sealed == [3] and passed.skipped == [1, 2]


@pytest.mark.parametrize("stop", ["foreground", "mid_turn", "outside_window"])
def test_yield_inside_dispatch_prevents_commits_and_further_calls(store, stop):
    calls = []

    def dispatch(batch):
        calls.append(batch)
        return extract(batch)

    worker = runner(
        store, dispatch, batch_size=1,
        window_open=lambda: not (calls and stop == "outside_window"),
        foreground_busy=lambda: bool(calls and stop == "foreground"),
        mid_turn=lambda s: bool(calls and stop == "mid_turn"),
    )
    result = worker.run([evidence(store, 1), evidence(store, 2)], current_count=0)
    assert result.status == stop and result.calls == len(calls) == 1
    assert not store.client.view()["items"]


def test_retry_rate_and_call_budget_apply_to_split_batches(store):
    clock = [0.0]
    times = []

    def dispatch(batch):
        times.append(clock[0])
        return {} if len(batch) > 1 else extract(batch)

    def sleep(seconds):
        clock[0] += seconds

    worker = runner(store, dispatch, rate=RateLimit(1, 2), clock=lambda: clock[0], sleep=sleep, max_calls=2)
    rows = [evidence(store, 1), evidence(store, 2)]
    result = worker.run(rows, current_count=0)
    assert result.status == "call_limit" and result.sealed == [1] and not result.episodes
    resumed = worker.run(rows, current_count=1)
    assert resumed.sealed == [2] and resumed.reused == [1]
    assert times == pytest.approx([0, 0.5, 1.0], abs=0.002)


def test_net_wipe_before_and_after_decisions_exact_boundary(store):
    for w in range(4, 11):
        store.run("clip", f"synthetic source {w}", "--namespace", "public", "--source", f"source-{w}")
    rows = [evidence(store, w) for w in range(1, 11)]
    assert runner(store).run(rows[:6], current_count=10).status == "net_wipe"

    def retain(n):
        return runner(store, lambda batch: {r.w: r.text if r.w <= n else Rejection.NO_SIGNAL for r in batch})

    refused = retain(6).run(rows, current_count=10)
    assert refused.status == "net_wipe" and len(refused.rejected) == 4
    assert not store.client.view()["items"]
    allowed = retain(7).run(rows, current_count=10, periods=("year",))
    assert len(allowed.sealed) == 7 and allowed.new_episodes == 1


def test_lock_excludes_other_process_and_releases_after_revocation(store):
    row = evidence(store, 1)
    outcomes = []

    def revoke(batch):
        script = """
import sys
from shilu_rightbrain.memo import MemoClient
from shilu_rightbrain.operators import single_writer, YieldRun
try:
    with single_writer(MemoClient(*sys.argv[1:], ["public"])):
        print("unexpected")
except YieldRun as stop:
    print(str(stop))
"""
        child = subprocess.run(
            [sys.executable, "-B", "-c", script, store.binary, store.db, store.trust],
            env={"PATH": os.defpath, "PYTHONPATH": str(Path(__file__).parents[1] / "src")},
            check=True, capture_output=True, text=True, timeout=10,
        )
        outcomes.append(child.stdout.strip())
        store.forget(1)
        return extract(batch)

    result = runner(store, revoke).run([row], current_count=0)
    assert result.status == "partial_failure" and result.failed == [1]
    assert outcomes == ["busy"] and not store.client.view()["items"]
    again = runner(store).run([evidence(store, 2)], current_count=0)
    assert again.sealed == [2]


def test_large_calendar_pages_and_independent_period_reuse(store):
    for w in range(4, 34):
        store.run("clip", f"synthetic source {w}", "--namespace", "public", "--source", f"source-{w}")
    rows = [evidence(store, w) for w in range(1, 34)]
    result = runner(store).run(rows, current_count=0)
    assert result.new_episodes == 8
    seen = {}
    for item in store.client.view(limit=100)["items"]:
        if item["result_kind"] != "episode_rollup":
            continue
        data = json.loads(item["text"])
        proof = {p["w"] for p in item["proof"]}
        assert 1 <= len(proof) <= 32
        assert proof == set(map(int, data["witnesses"])) == {int(e["w"]) for e in data["events"]}
        level = seen.setdefault(data["granularity"], set())
        assert not level & proof
        level.update(proof)
    assert len(seen) == 4 and all(group == set(range(1, 34)) for group in seen.values())
    year = runner(store).run(reversed(rows), current_count=33, periods=("year",))
    assert year.calls == year.new_episodes == 0 and year.episodes == result.episodes[-2:]


def test_old_summary_beyond_view_limit_and_operator_version_invalidation(store):
    row = evidence(store, 1)
    first = runner(store).run([row], current_count=0, periods=())
    assert first.sealed == [1] and not first.episodes
    for i in range(100):
        store.client.seal(f"{i:064x}", "note", [3], f"unrelated note {i}")
    assert all(m["result_kind"] == "note" for m in store.client.view(limit=100)["items"])
    again = runner(store).run([row], current_count=1, periods=())
    assert again.reused == [1] and not again.calls
    revised = runner(store, version="offline/extract-v2").run([row], current_count=1, periods=())
    assert revised.sealed == [1] and revised.calls == 1


def test_foreground_during_throttle_and_subscription_refusal_do_not_retry(store):
    elapsed = []

    def unavailable(batch):
        raise PermissionError("private diagnostic")

    rows = [evidence(store, 1), evidence(store, 2)]
    denied = runner(store, unavailable).run(rows, current_count=0)
    assert denied.status == "subscription_unavailable" and denied.calls == 1
    assert "private diagnostic" not in repr(denied)
    pool = runner(
        store, batch_size=1, rate=RateLimit(1, 1), clock=lambda: sum(elapsed),
        sleep=elapsed.append, foreground_busy=lambda: bool(elapsed),
    )
    yielded = pool.run(rows, current_count=0)
    assert yielded.status == "foreground" and yielded.calls == 1
    assert 0 < sum(elapsed) <= 0.1 and not store.client.view()["items"]


def test_redaction_only_output_never_creates_a_positive_mark(store):
    def dispatch(batch):
        return {item.w: "Bearer abc.def.ghi" if item.w == 1 else "<private>hidden" for item in batch}

    result = runner(store, dispatch).run([evidence(store, 1), evidence(store, 2)], current_count=0)
    assert result.status == "rejected" and result.calls == 1
    assert result.rejected == {1: Rejection.PRIVATE, 2: Rejection.PRIVATE}
    assert not store.client.view()["items"]


def test_bounded_work_finishes_on_next_tick_without_partial_rollups(store):
    rows = [evidence(store, w) for w in (1, 2, 3)]
    work = runner(store, batch_size=1, max_calls=2)
    first = work.run(rows, current_count=0)
    assert first.status == "call_limit" and first.sealed == [1, 2] and not first.episodes
    resumed = work.run(rows, current_count=2)
    assert resumed.reused == [1, 2] and resumed.sealed == [3] and resumed.new_episodes == 4


def test_reject_log_is_durable_versioned_and_revocable(store):
    row = evidence(store, 1)
    negative = runner(store, lambda batch: {1: Rejection.NO_SIGNAL})
    assert negative.run([row], current_count=0).calls == 1
    retry = runner(store, lambda _: pytest.fail("negative was retried"))
    report = retry.run([row], current_count=0)
    assert report.calls == 0 and report.rejected[1] is Rejection.NO_SIGNAL
    assert runner(store, version="changed").run([row], current_count=0).calls == 1
    store.forget(1)
    assert not store.client.view()["items"]


def test_deferred_work_is_not_a_wipe_and_completed_ticks_resume(store):
    for w in range(4, 11):
        store.run("clip", f"synthetic source {w}", "--namespace", "public", "--source", f"source-{w}")
    rows = [evidence(store, w) for w in range(1, 11)]
    op = runner(store, batch_size=2, max_calls=2)
    for size in (4,4,2):
        report = op.run(rows, current_count=10, periods=())
        assert len(report.sealed) == size
        assert report.status != "net_wipe"
    assert op.run(rows, current_count=10, periods=()).calls == 0


def test_yield_reason_is_preserved_and_native_audience_is_retained(store):
    from shilu_rightbrain.operators import YieldRun
    sent = []
    def dispatch(items):
        sent.extend(items)
        raise YieldRun("subscription_throttled")
    op = runner(store,dispatch)
    row = dict(evidence(store,1),audience=["team-a"])
    result = op.run([row], current_count=0)
    assert result.status == "subscription_throttled" and sent[0].audience_ref=="team-a"
    assert not store.client.view()["items"]


@pytest.mark.parametrize("claim", ["该规则永远适用", "本机一律禁止执行", "This policy always works", "This command will never fail"])
def test_observation_cannot_be_promoted_to_an_eternal_rule(store, claim):
    report=runner(store,lambda batch: {r.w:claim for r in batch}).run([evidence(store,1)],current_count=0)
    assert report.rejected[1] is Rejection.NO_SIGNAL
    assert not report.sealed and not report.episodes
    assert claim not in json.dumps(store.client.view(),ensure_ascii=False)

@pytest.mark.parametrize("negative", [False, True])
def test_revoked_during_dispatch_does_not_abandon_siblings(store, negative):
    rows = [evidence(store, w) for w in (1, 2, 3)]

    def revoke(batch):
        store.forget(2)
        result = extract(batch)
        if negative:
            result[2] = Rejection.NO_SIGNAL
        return result

    result = runner(store, revoke).run(rows, current_count=0)
    assert result.status == "partial_failure" and result.failed == [2]
    assert result.sealed == [1, 3] and not result.episodes and not result.rejected
    assert {m["proof"][0]["w"] for m in store.client.view()["items"]} == {1, 3}
    resumed = runner(store).run([rows[0], rows[2]], current_count=2)
    assert resumed.reused == [1, 3] and not resumed.calls and resumed.new_episodes == 4


@pytest.mark.parametrize("stage", ["lookup", "verify", "episode"])
def test_per_item_memo_error_does_not_publish_incomplete_summary_sets(store, monkeypatch, stage):
    from shilu_rightbrain.operator_memo import MemoReuse, Source

    rows = [evidence(store, w) for w in (1, 2, 3)]
    target, method = {
        "lookup": (MemoReuse, "summary"),
        "verify": (Source, "verified"),
        "episode": (MemoReuse, "episode"),
    }[stage]
    original = getattr(target, method)
    failures = []

    def flaky(self, *args):
        if stage == "episode":
            fail = not failures
        else:
            fail = (self if stage == "verify" else args[0]).request.w == 2
        if fail:
            failures.append(1)
            raise MemoError("unavailable")
        return original(self, *args)

    monkeypatch.setattr(target, method, flaky)
    result = runner(store).run(rows, current_count=3)
    assert failures == [1] and result.status == "partial_failure"
    if stage == "episode":
        assert result.sealed == [1, 2, 3] and result.new_episodes == 3
    else:
        assert result.sealed == [1, 3] and result.failed == [2] and not result.episodes
