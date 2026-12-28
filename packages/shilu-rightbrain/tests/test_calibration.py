"""End-to-end calibration against native originals, grants and hard erasure."""
import json
import shutil
import sqlite3
from contextlib import closing
from hashlib import sha256

import pytest

from shilu_rightbrain.calibration import CalibrationLedger
from shilu_rightbrain.dependency_graph import _Live
from shilu_rightbrain.receipt_runtime import _hash
from test_receipt_runtime import A, args, issue, remember

ALL = ["public", "work"]


@pytest.fixture
def ledger(store):
    return CalibrationLedger(*args(store))


def forecast(ledger, w=1, **overrides):
    fields = dict(decision_witness_id=w, forecast_prob=0.9, predicted_days=10,
                  falsification_conditions=["No delivery by review"])
    return ledger.record_decision("delivery", **dict(fields, **overrides))


def resolve(ledger, decision, w=3, **overrides):
    fields = dict(outcome_witness_id=w, succeeded=False, actual_days=13)
    return ledger.record_outcome(decision["decision_id"], **dict(fields, **overrides))


def six(store, ledger):
    records = []
    for i in range(6):
        for role in ("forecast", "outcome"):
            name = f"{role}-{i}"
            store.run("clip", name, "--namespace", "public", "--source", name)
        decision = forecast(ledger, 4 + 2 * i)
        missed = [1, 2] if i < 2 else [1] if i < 4 else []
        outcome = resolve(ledger, decision, 5 + 2 * i, succeeded=i >= 3, actual_days=10 + i,
                          missed_premise_witness_ids=missed)
        records.extend([decision, outcome])
    return records


def test_metrics_at_one_root_and_rebuild(store, ledger, monkeypatch):
    records = six(store, ledger)
    pipes = set()
    original = _Live._pipe

    def observe(self):
        proc = original(self)
        pipes.add(proc)
        return proc

    monkeypatch.setattr(_Live, "_pipe", observe)
    report = ledger.calibrate("delivery", grants=ALL)
    assert len(pipes) == 1 and next(iter(pipes)).poll() == 0
    assert report["status"] == "OK" and report["sufficient_sample"]
    assert (report["resolved_count"], report["pending_count"], report["erased_count"]) == (6, 0, 0)
    assert report["brier_score"] == pytest.approx(0.41)
    assert report["mean_forecast_prob"] == 0.9 and report["actual_success_rate"] == 0.5
    assert report["overconfidence_bias"] == pytest.approx(0.4)
    assert report["schedule_drift"] == dict(sample_count=6, mean_ratio=1.25, median_overrun_days=2.5)
    spots = report["recurring_blind_spots"]
    assert [(s["witness_id"], s["occurred_count"]) for s in spots] == [(1, 4), (2, 2)]
    for spot in spots:
        assert spot["text"] == f'synthetic source {spot["witness_id"]}'
        assert sha256(spot["text"].encode()).hexdigest() == spot["quote_sha256"]
    assert ledger.calibrate("other", grants=ALL)["resolved_count"] == 0
    assert "synthetic source" not in json.dumps(records)
    assert b"synthetic source" not in ledger.path.read_bytes()
    ledger.path.unlink()
    assert ledger.rebuild(reversed(records), grants=ALL)["registered"] == 12
    assert ledger.calibrate(grants=ALL) == report


def test_gate_and_receipt(store, ledger):
    remember(store, A, 1)
    receipt = issue(store, A)
    decision = forecast(ledger, receipt_id=receipt["receipt_sha256"])
    assert decision["receipt_id"] == receipt["receipt_sha256"]
    assert ledger.calibrate(grants=ALL)["pending_count"] == 1
    resolve(ledger, decision, actual_days=None)
    forecast(ledger, 2)
    report = ledger.calibrate(grants=ALL)
    assert report["status"] == "INSUFFICIENT_SAMPLE" and not report["sufficient_sample"]
    assert report["resolved_count"] == report["pending_count"] == 1
    assert report["schedule_drift"] == dict(sample_count=0, mean_ratio=None, median_overrun_days=None)
    assert report["recurring_blind_spots"] == []
    with pytest.raises(ValueError, match="duplicate outcome"):
        resolve(ledger, decision, succeeded=True)
    assert ledger.calibrate(grants=ALL) == report


@pytest.mark.parametrize("erased", [1, 2, 3])
def test_forget_and_restore(store, ledger, tmp_path, erased):
    decision = forecast(ledger)
    outcome = resolve(ledger, decision, missed_premise_witness_ids=[2])
    backup = tmp_path / "backup"
    shutil.copy2(store.db, backup)
    shutil.copytree(store.trust, tmp_path / "trust-backup")
    store.forget(erased)
    native = json.loads(store.run("open", str(erased)))
    assert not native["evidence"] and native["body_bytes_decrypted"] == 0
    report = ledger.calibrate(grants=ALL)
    assert report["erased_count"] == 1 and report["unknown_after_erasure"] and report["erased_excluded"]
    assert report["body_bytes_decrypted"] == 0 and report["resolved_count"] == report["pending_count"] == 0
    assert report["brier_score"] is None and "synthetic" not in json.dumps(report)
    ledger.path.unlink()
    ledger.rebuild([decision, outcome], grants=ALL)
    assert ledger.calibrate(grants=ALL) == report
    shutil.copy2(backup, store.db)
    store.trust.rename(tmp_path / "trust-new")
    (tmp_path / "trust-backup").rename(store.trust)
    refused = ledger.calibrate(grants=ALL)
    assert refused["status"] == "UNVERIFIABLE" and refused["reason"] == "waterline_rollback"
    assert "synthetic" not in json.dumps(refused)
    with pytest.raises(ValueError, match="waterline_rollback"):
        ledger.rebuild([decision, outcome], grants=ALL)


def test_live_quote_disappears_after_forget(store, ledger):
    six(store, ledger)
    assert "synthetic source 2" in json.dumps(ledger.calibrate(grants=ALL))
    store.forget(2)
    report = ledger.calibrate(grants=ALL, min_samples=4)
    assert report["erased_count"] == 2 and report["resolved_count"] == 4
    assert "synthetic source 2" not in json.dumps(report)
    assert report["recurring_blind_spots"][0]["occurred_count"] == 2


def test_narrow_grants_hide_whole_pairs(store, ledger):
    narrow = CalibrationLedger(*args(store)[:3], ["public"])
    public = forecast(ledger, grants=["public"])
    with pytest.raises(ValueError):
        resolve(narrow, public, missed_premise_witness_ids=[2])
    with pytest.raises(ValueError):
        resolve(narrow, public, 2)
    with pytest.raises(ValueError):
        forecast(narrow, 2)
    resolve(ledger, public, missed_premise_witness_ids=[2])
    private = forecast(ledger, 2, grants=["work"], falsification_conditions=["restricted"])
    with pytest.raises(ValueError):
        resolve(narrow, private)
    report = narrow.calibrate(grants=["public"])
    assert report["resolved_count"] == report["pending_count"] == report["erased_count"] == 0
    assert not any(s in json.dumps(report) for s in ("restricted", "delivery", "synthetic"))
    assert narrow.calibrate(grants=ALL)["status"] == "UNVERIFIABLE"
    with pytest.raises(ValueError):
        narrow.rebuild([public], grants=["public"])
    assert ledger.calibrate(grants=ALL)["resolved_count"] == 1
    store.forget(2)
    assert narrow.calibrate(grants=["public"])["erased_count"] == 0


def test_rebuild_validates_and_rolls_back(ledger):
    decision = forecast(ledger)
    outcome = resolve(ledger, decision)
    before = ledger.calibrate(grants=ALL)
    forged = dict(outcome, succeeded=True)
    with pytest.raises(ValueError, match="receipt_hash"):
        ledger.rebuild([decision, forged], grants=ALL)
    forged["witnesses"] = [dict(outcome["witnesses"][0], quote_sha256="0" * 64)]
    del forged["outcome_id"]
    forged["outcome_id"] = _hash(forged)
    for records in ([outcome], [decision, outcome, outcome], [decision, forged]):
        with pytest.raises(ValueError):
            ledger.rebuild(records, grants=ALL)
    assert ledger.calibrate(grants=ALL) == before


def test_inputs_and_paths(store, ledger, tmp_path):
    for path in (store.db, store.memo, store.trust / "test", ledger.watermark):
        with pytest.raises(ValueError):
            CalibrationLedger(*args(store), cal_db=path)
    for fields in (dict(forecast_prob=float("nan")), dict(forecast_prob=-1), dict(forecast_prob=1.01),
                   dict(forecast_prob=True), dict(predicted_days=0), dict(falsification_conditions=[]),
                   dict(falsification_conditions=[" "]), dict(decision_witness_id=999)):
        with pytest.raises(ValueError):
            forecast(ledger, **fields)
    foreign = tmp_path / "foreign.db"
    with closing(sqlite3.connect(foreign)) as db:
        db.execute("CREATE TABLE other(id INTEGER)")
    with pytest.raises(ValueError, match="foreign database"):
        forecast(CalibrationLedger(*args(store), cal_db=foreign))
    decision = forecast(ledger)
    for fields in (dict(actual_days=-1), dict(succeeded=1), dict(missed_premise_witness_ids=[2, 2])):
        with pytest.raises(ValueError):
            resolve(ledger, decision, **fields)
    ledger.watermark.unlink()
    assert ledger.calibrate(grants=ALL)["status"] == "UNVERIFIABLE"


def test_failed_write_still_pins_erasure(store, ledger, tmp_path):
    decision = forecast(ledger)
    backup = tmp_path / "copy"
    shutil.copy2(store.db, backup)
    shutil.copytree(store.trust, tmp_path / "trust-copy")
    store.forget(1)
    with pytest.raises(ValueError, match="unavailable decision"):
        resolve(ledger, decision)
    shutil.copy2(backup, store.db)
    store.trust.rename(tmp_path / "post-forget")
    (tmp_path / "trust-copy").rename(store.trust)
    assert ledger.calibrate(grants=ALL)["reason"] == "waterline_rollback"


def test_unsafe_erasure_response_fails_closed(store, ledger, monkeypatch):
    decision = forecast(ledger)
    resolve(ledger, decision)
    store.forget(1)
    native = _Live._call

    def corrupt(self, op, request):
        frame = native(self, op, request)
        if op == "open" and request["witness"] == 1:
            frame["body_bytes_decrypted"] = 1
        return frame

    monkeypatch.setattr(_Live, "_call", corrupt)
    report = ledger.calibrate(grants=ALL)
    assert report["status"] == "UNVERIFIABLE" and not report["recurring_blind_spots"]


def test_full_quote_across_pages(store, ledger):
    text = "original " * 400
    store.run("clip", text, "--namespace", "public", "--source", "long")
    for w in (1, 2):
        resolve(ledger, forecast(ledger, w), missed_premise_witness_ids=[4])
    report = ledger.calibrate(grants=ALL, min_samples=2)
    spot, = report["recurring_blind_spots"]
    assert spot["text"] == text and spot["quote_sha256"] == sha256(text.encode()).hexdigest()


def test_long_import_across_graph_and_ledger(store, tmp_path):
    from shilu_rightbrain.dependency_graph import DependencyGraph

    graph = DependencyGraph(*args(store), dep_db=tmp_path / "计划 依赖.db")
    ledger = CalibrationLedger(*args(store), cal_db=tmp_path / "计划 校准.db")
    assert graph.affected(grants=ALL)["status"] == ledger.calibrate(grants=ALL)["status"] == "UNVERIFIABLE"
    path = tmp_path / "交付 记录.jsonl"
    text = "交付记录📄" * 430
    row = {"namespace": "public", "source": path.name, "text": text, "observed_us": 10}
    path.write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")
    ids = json.loads(store.run("import", "--jsonl", path))["witness_ids"]
    assert len(ids) > 1
    slices = []
    for w in ids:
        slot = dict(A, key=f"记录{w}")
        remember(store, slot, w)
        item = graph.register(issue(store, slot))
        part, = graph.reopen(item, grants=ALL)["reopen_slices"]
        slices.append(part["current_text"])
    assert "".join(slices) == text
    assert not graph.affected(grants=ALL)["affected"]
    for w in (1, 2):
        resolve(ledger, forecast(ledger, w), missed_premise_witness_ids=ids)
    report = ledger.calibrate(grants=ALL, min_samples=2)
    assert "".join(s["text"] for s in report["recurring_blind_spots"]) == text


def test_missing_read_grants_do_not_fall_back_to_writer_grants(ledger):
    item = forecast(ledger)
    assert ledger.calibrate(grants=None)["status"] == "UNVERIFIABLE"
    with pytest.raises((TypeError, ValueError)):
        ledger.rebuild([item], grants=None)
    assert ledger.calibrate(grants=ALL)["pending_count"] == 1
