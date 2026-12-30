"""Use native authority actions and disposable stores, including a restored backup."""
import json
import shutil
from hashlib import sha256

import pytest

from shilu_rightbrain import dependency_graph as runtime

A = dict(scope="team", subject="orchid", key="release")
B = dict(A, key="budget")


def remember(store, slot, w, **fields):
    action = dict(slot, witness=w, **fields)
    return json.loads(store.run("remember", "--json", json.dumps(action)))["action"]


def args(store):
    return store.binary, store.db, store.trust, ["public", "work"]


def issue(store, *slots, **fields):
    return runtime.issue_premise_receipt(*args(store), conclusion="Ship", premises=slots, **fields)


def check(store, receipt, **fields):
    return runtime.check_premise_receipt(*args(store), receipt, **fields)


def test_native_supersession_all_dependants(store):
    first = remember(store, A, 1)
    remember(store, B, 2)
    one, both, unaffected = issue(store, A), issue(store, A, B), issue(store, B)
    assert one["premises"][0]["action_id"] == first
    valid = dict(status="VALID", reusable=True, conclusion="Ship", reasons=[])
    assert check(store, json.loads(json.dumps(one))) == valid
    remember(store, A, 3, op="SUPERSEDE", target=first)
    for receipt in (one, both):
        assert check(store, receipt) == dict(status="INVALIDATED", reusable=False, conclusion=None, reasons=[
            dict(kind="premise_superseded", key="release", old_w=1, new_w=3,
                 new_text="synthetic source 3", new_quote_sha256=sha256(b"synthetic source 3").hexdigest())])
    assert check(store, unaffected) == valid


@pytest.mark.parametrize("op,kind", [
    ("erase", "premise_erased"), ("ASSERT", "premise_conflict"),
    ("CHALLENGE", "premise_conflict"), ("RETIRE", "premise_retired"),
])
def test_no_reuse_after_withdrawal(store, op, kind):
    first = remember(store, A, 1)
    receipt = issue(store, A)
    if op == "erase":
        store.forget(1)
    elif op == "ASSERT":
        remember(store, A, 3)
    else:
        remember(store, A, 3, op=op, target=first)
    result = check(store, receipt)
    assert result["status"] == "INVALIDATED" and result["conclusion"] is None and not result["reusable"]
    reason, = result["reasons"]
    assert reason["kind"] == kind and reason["old_w"] == 1
    if op == "erase":
        assert reason["revocation_epoch"] == 1
    with pytest.raises(ValueError):
        issue(store, A)


def test_tamper_and_denial(store):
    remember(store, A, 1)
    receipt = issue(store, A)
    for result in (check(store, dict(receipt, conclusion="Forged")),
                   check(store, dict(receipt, receipt_sha256="0" * 64)),
                   runtime.check_premise_receipt(*args(store)[:3], ["work"], receipt)):
        assert result["status"] == "UNVERIFIABLE" and not result["reusable"]
        assert result["conclusion"] is None
    with pytest.raises(ValueError):
        issue(store, dict(A, scope=""))


def test_external_floor_survives_restoring_store_and_trust(store, tmp_path):
    first = remember(store, A, 1)
    path = tmp_path / "external" / "floor"
    receipt = issue(store, A, watermark_path=path)
    backup = tmp_path / "old"
    backup.mkdir()
    shutil.copy2(store.db, backup / "db")
    shutil.copytree(store.trust, backup / "trust")
    remember(store, A, 3, op="SUPERSEDE", target=first)
    assert check(store, receipt, watermark_path=path)["status"] == "INVALIDATED"
    floor = path.read_bytes()
    restored = store.binary, backup / "db", backup / "trust", args(store)[-1]
    assert runtime.check_premise_receipt(*restored, receipt)["reusable"]
    assert runtime.check_premise_receipt(*restored, receipt, watermark_path=path) == dict(
        status="UNVERIFIABLE", reusable=False, conclusion=None, reasons=[dict(kind="waterline_rollback")])
    with pytest.raises(ValueError, match="waterline_rollback"):
        runtime.issue_premise_receipt(*restored, conclusion="Ship", premises=[A], watermark_path=path)
    assert path.read_bytes() == floor


def test_revocation_epoch_cannot_be_refreshed_by_unrelated_reread(store):
    remember(store, A, 1)
    receipt = issue(store, A)
    store.forget(2)
    assert check(store, receipt) == dict(status="INVALIDATED", reusable=False, conclusion=None,
                                        reasons=[dict(kind="revocation_epoch_changed", revocation_epoch=1)])
    assert check(store, issue(store, A))["reusable"]
