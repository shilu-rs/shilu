"""Exercise the native dependency boundary on disposable, signed stores."""
import hashlib
import json
import sqlite3
import subprocess
from contextlib import closing

import pytest

from test_receipt_runtime import A, issue, remember


def native(store, op="prefix", code=0, **fields):
    run = subprocess.run(
        [store.binary, "--db", store.db, "--trust", store.trust, "--allow=public,work",
         "verify", "--dependencies"],
        input=json.dumps(dict(protocol=1, op=op, **fields)), text=True,
        capture_output=True, timeout=15,
    )
    value = json.loads(run.stdout)
    assert run.returncode == code, value
    if code:
        row = value["result"]
        assert row["status"] == ("UNVERIFIABLE" if code == 3 else "INVALIDATED")
        assert row["conclusion"] is None and not row["reusable"]
    return value


@pytest.mark.parametrize("fault", ["checkpoint", "waterline", "historical_pin", "append", "intent"])
def test_authenticate_head_and_floor(store, fault):
    floor = native(store)["head"]
    checkpoint = (store.trust / "checkpoint").read_bytes()
    remember(store, A, 1)
    native(store, floor=floor)
    if fault == "historical_pin":
        path = store.trust / "waterline"
        pins = bytearray(path.read_bytes())
        pins[32 * floor["head_seq"]] ^= 1
        path.write_bytes(pins)
    elif fault == "waterline":
        path = store.trust / fault
        path.write_bytes(path.read_bytes()[:-1])
    else:
        (store.trust / fault).write_bytes(checkpoint)
    native(store, floor=floor, code=3)


def test_external_floor_rejects_rollback_and_forged_receipts(store):
    remember(store, A, 1)
    receipt = issue(store, A)
    floor = native(store)["head"]
    future = dict(floor, head_seq=floor["head_seq"] + 1)
    assert native(store, floor=future, code=3)["error"] == "waterline_rollback"
    native(store, "check", 3, records=[dict(receipt, conclusion="Forged")])
    store.forget(1)
    row = native(store, "check", 1, floor=floor, records=[receipt])["result"]
    assert row["reasons"][0]["kind"] == "premise_erased"


@pytest.mark.parametrize("fault", ["truncated", "middle", "signer", "plan", "effect", "revived", "boundary"])
def test_signed_denials_even_with_intact_tip(store, fault):
    floor = native(store)["head"]
    store.forget(1)
    store.forget(2)
    top = native(store, floor=floor)["head"]
    native(store, floor=top)
    if fault in ("truncated", "middle"):
        path = store.trust / "journal"
        data = bytearray(path.read_bytes())
        data[0] ^= 1
        path.write_bytes(data[:-1] if fault == "truncated" else data)
    else:
        with closing(sqlite3.connect(store.db)) as db, db:
            if fault == "plan":
                # A self-consistent SQLite plan still needs the signed commitment.
                def blob(value):
                    return len(value).to_bytes(8, "big") + value

                base, root = db.execute("SELECT base_s,base_root FROM revocation WHERE v=1").fetchone()
                targets = b"".join(row[0] for row in db.execute(
                    "SELECT target FROM erasure_effect WHERE v=1 AND stage=1 ORDER BY ordinal"))
                digest = hashlib.sha256(blob(b"shilu/7/erase") + base.to_bytes(8, "big")
                                        + blob(root) + bytes(8) + blob(bytes(32)) + targets).digest()
                db.execute("UPDATE revocation SET selector=zeroblob(32),plan_hash=? WHERE v=1", (digest,))
            elif fault == "effect":
                db.execute("UPDATE erasure_effect SET proof_hash=zeroblob(32) WHERE v=1 AND stage=6")
            elif fault == "revived":
                db.execute("UPDATE unit_key SET status=0,key_bytes=zeroblob(32),destroyed_s=NULL "
                           "WHERE destroyed_s=(SELECT s FROM revocation WHERE v=1)")
            else:
                db.execute("UPDATE revocation SET signer=zeroblob(32) WHERE v=?",
                           (2 if fault == "boundary" else 1,))
    native(store, code=3)
    native(store, floor=top if fault == "boundary" else floor, code=3)


@pytest.mark.parametrize("fault", ["ciphertext", "delta_root"])
def test_unrelated_units_and_batches_are_offline_audit_only(store, tmp_path, fault):
    remember(store, A, 1)
    receipt = issue(store, A)
    floor = native(store)["head"]
    data = tmp_path / "unrelated.jsonl"
    data.write_text("".join(json.dumps(dict(namespace="public", source=f"extra-{i}", text="noise"))
                            + "\n" for i in range(1024)))
    store.run("import", "--jsonl", str(data))
    # Deterministic work guard, independent of runner speed or page cache.
    with closing(sqlite3.connect(store.db)) as db, db:
        if fault == "ciphertext":
            db.execute("UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) "
                       "WHERE u=(SELECT max(u) FROM piece)")
        else:
            db.execute("UPDATE batch SET delta_root=zeroblob(32) WHERE s=?", (floor["head_seq"] + 1,))
        assert db.total_changes > 0
    with pytest.raises(subprocess.CalledProcessError):
        store.run("verify")
    assert native(store)["head"]["head_seq"] == floor["head_seq"] + 1024
    native(store, "inspect", floor=dict(floor, dependency_versions={}), records=[])
    assert native(store, "check", floor=floor, records=[receipt])["result"]["reusable"]
