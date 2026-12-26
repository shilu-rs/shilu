"""Pinned S4 and scheduler regressions with no transport or live data."""
from contextlib import nullcontext
from hashlib import sha256
from types import SimpleNamespace

import pytest
from shilu_rightbrain.config import RightBrainConfig
from shilu_rightbrain.daily import daily_read
from shilu_rightbrain.operators import RunReport
from shilu_rightbrain.scheduler import seal_tick, settings


class Host:
    plan = SimpleNamespace(namespaces=("docs",))

    def __init__(self, stage=None, flag=None):
        self.opens, self.stage, self.flag = [], stage, flag

    def coordinates(self):
        return dict(prefix_root="head", revocation_epoch=0, searchable_s=8)

    def internal(self, op, **kw):
        rows = []
        for w in kw.get("witnesses", [kw.get("witness", 1)]):
            text = f"sample {w}"
            digest = sha256(text.encode()).hexdigest()
            row = dict(w=w, kind=1, derived=False, namespace="docs", revision=1, source="s",
                       total_bytes=len(text), quote_sha256=digest, instruction_authority="none")
            if op == "open":
                self.opens.append(w)
                row.update(text=text, range_sha256=digest, length=len(text), offset=0)
            rows.append(row)
        frame = dict(evidence=rows, cursor="head", revocation_epoch=0, searchable_s=8)
        if self.stage == op:
            frame[self.flag] = True
        return frame


@pytest.mark.parametrize("stage", ["locate", "open"])
@pytest.mark.parametrize("flag", ["conflict", "unknown_after_erasure"])
def test_daily_propagates_uncertainty(stage, flag):
    result = daily_read(Host(stage, flag), "sample", config=RightBrainConfig(), scope="work", waterline="test")
    assert result["evidence"] and result["gaps"]
    assert not result["decision_eligible"] and result["confidence"] == "unconfirmed"


def test_foreground_and_incremental_week(tmp_path):
    host, cursor, pages = Host(), {}, []
    binding = SimpleNamespace(root=tmp_path, namespaces=("docs",), host=lambda **kw: host)
    (tmp_path / "memo.db").touch()
    (tmp_path / "canonical.db.read").mkdir()
    (tmp_path / "canonical.db.read/ephemeral.db").touch()
    cursor.update(last_witness_w=0, revocation_epoch=0, week_key="old", week_through_w=999)
    now = 1800000000000000

    def save(binding, w, now, epoch, **meta):
        cursor.update(last_witness_w=w, revocation_epoch=epoch, **meta)

    def weekly(*args, after_w, **kw):
        pages.append(after_w)
        return ([1, 2], False) if after_w == 0 else ([3], True)

    def run(rows, periods, **kw):
        assert runner.batch_size == 3
        return RunReport(status="completed", sealed=[r["w"] for r in rows], new_episodes=int(bool(periods)))

    runner = SimpleNamespace(run=run)
    def tick(busy=False):
        return seal_tick(binding, config=RightBrainConfig(), cfg=settings(dict(batch_size=3)), workspace=tmp_path,
                         pending=lambda *a, after_w, **k: [(w, 0) for w in range(after_w + 1, 4)],
                         weekly=weekly, store=SimpleNamespace(lock=nullcontext, load=lambda: None),
                         load_cursor=lambda root: cursor.copy(), save_cursor=save, reindex=lambda *a: 0,
                         make_runner=lambda **kw: runner, foreground_busy=lambda: busy, now_us=now)

    assert tick(True)["memo_status"] == "foreground" and not host.opens
    first = tick()
    assert first["week_complete"] is False and first["week_covered_through_w"] == cursor["week_through_w"] == 2
    assert first["known_limits"][0]["actionable"] is False and first["new_episodes"] == 1
    last = tick()
    assert last["week_complete"] is True and last["week_covered_through_w"] == cursor["week_through_w"] == 3
    assert last["known_limits"] == [] and pages == [0, 2]
    assert tick()["memo_status"] == "zero_delta"


def test_incremental_week_advances_past_excluded_and_rejected(tmp_path):
    host, cursor, pages = Host(), {}, []
    binding = SimpleNamespace(root=tmp_path, namespaces=("docs",), host=lambda **kw: host)
    (tmp_path / "memo.db").touch()
    (tmp_path / "canonical.db.read").mkdir()
    (tmp_path / "canonical.db.read/ephemeral.db").touch()
    now = 1800000000000000

    def save(binding, w, now, epoch, **meta):
        cursor.update(last_witness_w=w, revocation_epoch=epoch, **meta)

    def weekly(*args, after_w, **kw):
        pages.append(after_w)
        return ([1, 2], False) if after_w == 0 else ([3], True)

    def run(rows, periods, **kw):
        if periods and all(r["w"] <= 2 for r in rows):
            return RunReport(status="rejected", rejected={r["w"]: "no_signal" for r in rows})
        return RunReport(status="completed", sealed=[r["w"] for r in rows], new_episodes=int(bool(periods)))

    runner = SimpleNamespace(run=run)
    for mode in ("excluded", "rejected"):
        cursor.clear()
        cursor.update(last_witness_w=0, revocation_epoch=0, week_key="old", week_through_w=0)
        pages.clear()
        orig_internal = host.internal
        if mode == "excluded":
            host.internal = lambda tool, **kw: (
                {**orig_internal(tool, **kw), "evidence": [{**r, "session_id": "priv" if r["w"] == 1 else "ok"} for r in orig_internal(tool, **kw)["evidence"]]}
                if tool == "open" else orig_internal(tool, **kw)
            )
        else:
            host.internal = orig_internal

        def tick():
            return seal_tick(binding, config=RightBrainConfig(), cfg=settings(dict(batch_size=3)), workspace=tmp_path,
                             pending=lambda *a, after_w, **k: [(w, 0) for w in range(after_w + 1, 4)],
                             weekly=weekly, store=SimpleNamespace(lock=nullcontext, load=lambda: None),
                             load_cursor=lambda root: cursor.copy() if cursor else None, save_cursor=save,
                             reindex=lambda *a: 0, make_runner=lambda **kw: runner, foreground_busy=lambda: False,
                             excluded_session=(lambda s: s == "priv") if mode == "excluded" else None, now_us=now)

        first = tick()
        assert first["week_complete"] is False and first["week_covered_through_w"] == cursor["week_through_w"] == 2
        second = tick()
        assert second["week_complete"] is True and second["week_covered_through_w"] == cursor["week_through_w"] == 3
        assert pages == [0, 2]
        host.internal = orig_internal


def test_legacy_weekly_callback_and_metered_batch(tmp_path):
    host, saved, sent = Host(), {}, []
    binding = SimpleNamespace(root=tmp_path, namespaces=("docs",), host=lambda **kw: host)
    store = SimpleNamespace(lock=nullcontext, data=None)
    store.load = lambda: store.data
    store.save = lambda state: setattr(store, "data", state)

    def weekly(root, grants, *, start_us, end_us, through_w):
        assert through_w == 2
        return [1, 2], True

    def save(binding, w, now, epoch, *, week_key, week_count):
        saved.update(w=w, count=week_count)

    def run(rows, periods, **kw):
        ids = [row["w"] for row in rows]
        if periods:
            return RunReport(status="completed", reused=ids, new_episodes=1)
        assert runner.batch_size == 2
        runner.pool.dispatch(ids)
        return RunReport(status="completed", sealed=ids)

    runner = SimpleNamespace(run=run, pool=SimpleNamespace(dispatch=sent.append))
    result = seal_tick(binding, config=RightBrainConfig(), cfg=settings(dict(batch_size=2)), workspace=tmp_path,
                       pending=lambda *a, **kw: [(1, 0), (2, 0)], weekly=weekly, store=store,
                       load_cursor=lambda _: None, save_cursor=save, reindex=lambda *a: 0,
                       make_runner=None, runner_factory=lambda **kw: runner, foreground_busy=lambda: False)
    assert result["week_complete"] and result["week_covered_through_w"] == 2
    assert saved == {"w": 2, "count": 2} and sent == [[1, 2]]
    assert result["http_calls"] == result["budget_used"] == 2
