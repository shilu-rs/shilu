"""Native hard erasure, sealed generations, legacy migration and rollback."""
import json
import secrets
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from shilu_rightbrain._projection import anchor
from shilu_rightbrain.calibration import CalibrationLedger
from shilu_rightbrain.dependency_graph import DependencyGraph
from shilu_rightbrain.receipt_runtime import issue_premise_receipt
from test_receipt_runtime import A, B, args, remember

ALL = ["public", "work"]


def inspect(path, markers):
    for file in path.parent.glob(path.name + "*"):
        assert all(m.encode() not in file.read_bytes() for m in markers), file
    if path.suffix == ".json":
        generations = json.loads(path.read_bytes())
        assert 1 <= len(generations) <= 2
        return list(generations.values())[-1]
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("PRAGMA freelist_count").fetchone() == (0,)
        table = "records" if "calibration" in path.name else "nodes"
        return [json.loads(raw) for raw, in db.execute(f"SELECT envelope FROM {table}")]


def setup(store):
    remember(store, A, 1)
    remember(store, B, 2)
    graph = DependencyGraph(*args(store))
    records, markers = [], [secrets.token_hex(24) for _ in range(6)]
    for i, slot in enumerate([A, B, B]):
        parent = [records[-1]["receipt_id"]] if records else []
        receipt = issue_premise_receipt(*args(store), conclusion=markers[i], premises=[slot])
        records.append(graph.register(receipt, depends_on=parent, action_kind=markers[i]))
    ledger = CalibrationLedger(*args(store))
    decision = ledger.record_decision(markers[3], decision_witness_id=1, forecast_prob=.7,
                                      falsification_conditions=[markers[4]], receipt_id=markers[5])
    outcome = ledger.record_outcome(decision["decision_id"], outcome_witness_id=2, succeeded=True,
                                    missed_premise_witness_ids=[3])
    assert graph.validate(records[-1], grants=ALL)["conclusion"] == markers[2]
    assert ledger.calibrate(markers[3], grants=ALL, min_samples=1)["resolved_count"] == 1
    return graph, records, ledger, [decision, outcome], markers


@pytest.mark.parametrize("reissue", [False, True])
def test_native_forget_covers_old_support_after_parent_reissue(store, reissue):
    graph, records, ledger, pair, markers = setup(store)
    root, mid, leaf = records
    if reissue:
        remember(store, A, 3, op="SUPERSEDE", target=1)
        new = issue_premise_receipt(*args(store), conclusion="fresh", premises=[A])
        records[0] = graph.reissue(root["receipt_id"], new, action_kind="fresh")
    original = next(n for n in inspect(graph.path, markers) if n["receipt_id"] == leaf["receipt_id"])
    # Recovering the old encrypted payload requires the old parent's unit.
    assert original["support"] == [1, 2]
    wire = [original["dependency_sha256"], original["support"], original["sealed"]]

    def unseal():
        return subprocess.run([store.binary, "--db", store.db, "--trust", store.trust, "--allow=public,work",
                               "memo", "unseal", "--detached"], input=json.dumps(wire) + "\n", text=True,
                              capture_output=True, timeout=30)

    assert markers[2] in unseal().stdout
    old = [p.read_bytes() for p in (graph.path, ledger.path)]
    store.forget(1)
    # No Python graph operation between the native commit and these checks.
    for path in (graph.path, ledger.path):
        inspect(path, markers)
    failed = unseal()
    assert failed.returncode and not failed.stdout
    for operation in (graph.validate, graph.reopen):
        result = operation(leaf, grants=ALL)
        assert result["status"] == "INVALIDATED" and result["conclusion"] is None
        assert any(r["kind"] == "premise_erased" for r in result["reasons"])
    erased = [s for s in result["reopen_slices"] if s["status"] == "ERASED"]
    assert erased and all(s["current_text"] is None and s["current_witness"] is None
                          and s["body_bytes_decrypted"] == 0 for s in erased)
    if reissue:
        assert erased[0]["historical_support"]
    assert mid["receipt_id"] in {r["receipt_id"] for r in graph.affected(grants=ALL)["affected"]}
    assert graph.validate(leaf, grants=["work"])["status"] == "UNVERIFIABLE"
    assert ledger.calibrate("other", grants=ALL)["erased_count"] == 0
    assert ledger.calibrate(markers[3], grants=ALL)["erased_count"] == 1
    assert len(inspect(graph.path, markers)) == 3
    assert sum(any(c["kind"]=="premise_erased" for c in r["reasons"])
               for r in graph.affected(grants=ALL)["affected"]) == 3 - reissue
    assert inspect(ledger.path, markers)[0]["kind"] == "erased"
    for path, backup, read in zip((graph.path, ledger.path), old,
                                   (lambda: graph.validate(leaf, grants=ALL),
                                    lambda: ledger.calibrate(grants=ALL)), strict=True):
        path.write_bytes(backup)
        # A pre-erasure sealed set has no live key. Checking it again must
        # remain invalid even though its non-content version did not change.
        assert read()["status"] == ("INVALIDATED" if path == graph.path else "UNVERIFIABLE")
        path.unlink()
    graph.rebuild(records, grants=ALL)
    ledger.rebuild(pair, grants=ALL)
    result = graph.validate(leaf, grants=ALL)
    assert result["status"] == "INVALIDATED"
    assert any(r["kind"] == "premise_erased" for r in result["reasons"])
    assert ledger.calibrate(markers[3], grants=ALL)["erased_count"] == 1
    for path in (graph.path, ledger.path):
        inspect(path, markers)


def test_legacy_pages_are_replaced_and_tamper_is_closed(store):
    graph, records, ledger, pair, markers = setup(store)
    before = graph.path.read_bytes()
    generations = json.loads(before)
    pin = json.loads(graph.watermark.read_bytes())["collection_sha256"]
    generations[pin][0]["support"] = [3]
    graph.path.write_text(json.dumps(generations))
    assert graph.affected(grants=ALL)["status"] == "UNVERIFIABLE"
    graph.path.write_bytes(before)
    anchor(ledger.path, ledger.watermark).unlink()
    with closing(sqlite3.connect(ledger.path)) as db, db:
        db.execute("PRAGMA user_version=0")
        db.execute("PRAGMA secure_delete=OFF")
        db.execute("DELETE FROM records")
        for item in pair:
            db.execute("INSERT INTO records VALUES (?,?,?)",
                       (item["decision_id"], item["kind"], json.dumps(item)))
    assert any(m.encode() in ledger.path.read_bytes() for m in markers)
    assert ledger.calibrate(markers[3], grants=ALL)["status"] == "UNVERIFIABLE"
    ledger = CalibrationLedger(*args(store), migrate_legacy=True)
    store.forget(1)
    assert graph.reopen(records[-1], grants=ALL)["reopen_slices"][0]["status"] == "ERASED"
    assert ledger.calibrate(markers[3], grants=ALL)["erased_count"] == 1
    inspect(graph.path, markers)
    inspect(ledger.path, markers)
    graph.path.write_text("{}")
    with closing(sqlite3.connect(ledger.path)) as db, db:
        db.execute("DELETE FROM records")
    assert graph.affected(grants=ALL)["status"] == ledger.calibrate(markers[3], grants=ALL)["status"] == "UNVERIFIABLE"


def test_atomic_writer_lock_survives_projection_replacements(store):
    graph, _, ledger, _, markers = setup(store)
    def add(i):
        receipt = issue_premise_receipt(*args(store), conclusion=f"safe{i}", premises=[B])
        return graph.register(receipt)
    with ThreadPoolExecutor(4) as pool:
        created = list(pool.map(add, range(6)))
    assert len(inspect(graph.path, markers)) == 9
    assert all(graph.validate(r, grants=ALL)["reusable"] for r in created)
    store.forget(3)
    assert ledger.calibrate(grants=ALL)["erased_count"] == 1
    assert all(not n.get("erased") for n in inspect(graph.path, markers))


def test_erasure_before_reissue_never_revives_old_support(store):
    graph, records, _, _, markers = setup(store)
    store.forget(1)
    remember(store, A, 3)
    new = issue_premise_receipt(*args(store), conclusion="new", premises=[A])
    records[0] = graph.reissue(records[0]["receipt_id"], new)
    assert graph.validate(records[0], grants=ALL)["reusable"]
    for r in records[1:]:
        result = graph.reopen(r, grants=ALL)
        assert result["status"] == "INVALIDATED" and result["conclusion"] is None
        assert "premise_erased" in {c["kind"] for c in result["root_causes"]}
        assert result["reopen_slices"][0]["historical_support"]
        assert result["reopen_slices"][0]["body_bytes_decrypted"] == 0
    inspect(graph.path, markers)
