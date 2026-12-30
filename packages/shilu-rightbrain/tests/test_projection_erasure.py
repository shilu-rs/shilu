"""Native hard erasure, sealed generations, tamper checks and rollback."""
import json
import secrets
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from shilu_rightbrain.dependency_graph import DependencyGraph
from shilu_rightbrain.dependency_graph import issue_premise_receipt
from test_receipt_runtime import A, B, args, remember

ALL = ["public", "work"]


def inspect(path, markers):
    for file in path.parent.glob(path.name + "*"):
        assert all(m.encode() not in file.read_bytes() for m in markers), file
    generations = json.loads(path.read_bytes())
    assert 1 <= len(generations) <= 2
    return list(generations.values())[-1]


def setup(store):
    remember(store, A, 1)
    remember(store, B, 2)
    graph = DependencyGraph(*args(store))
    records, markers = [], [secrets.token_hex(24) for _ in range(3)]
    for i, slot in enumerate([A, B, B]):
        parent = [records[-1]["receipt_id"]] if records else []
        receipt = issue_premise_receipt(*args(store), conclusion=markers[i], premises=[slot])
        records.append(graph.register(receipt, depends_on=parent, action_kind=markers[i]))
    assert graph.validate(records[-1], grants=ALL)["conclusion"] == markers[2]
    return graph, records, markers


@pytest.mark.parametrize("reissue", [False, True])


def test_native_forget_covers_old_support_after_parent_reissue(store, reissue):
    graph, records, markers = setup(store)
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
    old = graph.path.read_bytes()
    store.forget(1)
    inspect(graph.path, markers)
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
    assert len(inspect(graph.path, markers)) == 3
    assert sum(any(c["kind"]=="premise_erased" for c in r["reasons"])
               for r in graph.affected(grants=ALL)["affected"]) == 3 - reissue
    graph.path.write_bytes(old)
    assert graph.validate(leaf, grants=ALL)["status"] == "INVALIDATED"
    graph.path.unlink()
    graph.rebuild(records, grants=ALL)
    result = graph.validate(leaf, grants=ALL)
    assert result["status"] == "INVALIDATED"
    assert any(r["kind"] == "premise_erased" for r in result["reasons"])


def test_tampered_or_missing_sealed_set_fails_closed(store):
    graph, records, markers = setup(store)
    before = graph.path.read_bytes()
    generations = json.loads(before)
    pin = json.loads(graph.watermark.read_bytes())["collection_sha256"]
    generations[pin][0]["support"] = [3]
    graph.path.write_text(json.dumps(generations))
    assert graph.affected(grants=ALL)["status"] == "UNVERIFIABLE"
    graph.path.write_bytes(before)
    store.forget(1)
    assert graph.reopen(records[-1], grants=ALL)["reopen_slices"][0]["status"] == "ERASED"
    inspect(graph.path, markers)
    graph.path.write_text("{}")
    assert graph.affected(grants=ALL)["status"] == "UNVERIFIABLE"


def test_atomic_writer_lock_survives_projection_replacements(store):
    graph, _, markers = setup(store)
    def add(i):
        receipt = issue_premise_receipt(*args(store), conclusion=f"safe{i}", premises=[B])
        return graph.register(receipt)
    with ThreadPoolExecutor(4) as pool:
        created = list(pool.map(add, range(6)))
    assert len(inspect(graph.path, markers)) == 9
    assert all(graph.validate(r, grants=ALL)["reusable"] for r in created)
    store.forget(3)
    assert all(not n.get("erased") for n in inspect(graph.path, markers))


def test_erasure_before_reissue_never_revives_old_support(store):
    graph, records, markers = setup(store)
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
