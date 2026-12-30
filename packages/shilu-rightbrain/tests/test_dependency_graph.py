"""Real native commits, independent hosts, disposable projections."""
import json
import random
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from shilu_rightbrain.dependency_graph import DependencyGraph
from shilu_rightbrain.dependency_graph import issue_premise_receipt
from shilu_rightbrain._primitives import sha, encode
from test_receipt_runtime import A, B, args, issue, remember


def _hash(body):
    return sha(encode(body))

ALL = ["public", "work"]


def chain(store):
    first = remember(store, A, 1)
    remember(store, B, 2)
    graph = DependencyGraph(*args(store))
    root = graph.register(issue(store, A))
    mid = graph.register(issue(store, B), depends_on=[root["receipt_id"]])
    leaf = graph.register(issue_premise_receipt(*args(store), conclusion="Execute", premises=[B]),
                          depends_on=[mid["receipt_id"]], action_kind="deploy")
    return graph, first, [root, mid, leaf]


def test_hash_cycle_reissue_and_rebuild(store):
    graph, first, records = chain(store)
    root, mid, leaf = records
    assert graph.validate(leaf, grants=ALL)["conclusion"] == "Execute"
    with pytest.raises(ValueError, match="dependency cycle"):
        graph.register(root["receipt"], depends_on=[leaf["receipt_id"]])
    with pytest.raises(ValueError, match="receipt_hash"):
        graph.register(dict(root["receipt"], conclusion="forged"))
    with pytest.raises(ValueError, match="receipt_hash"):
        graph.rebuild([root, dict(mid, depends_on=[])], grants=ALL)
    assert not graph.validate(dict(leaf, action_kind="other"), grants=ALL)["reusable"]
    remember(store, A, 3, target=first, op="SUPERSEDE")
    with pytest.raises(ValueError):
        graph.register(root["receipt"])
    before = graph.affected(grants=ALL)
    assert [r["topological_depth"] for r in before["affected"]] == [0, 1, 2]
    result = graph.validate(leaf["receipt_id"], grants=ALL)
    assert result["root_causes"][0]["new_w"] == 3 and result["conclusion"] is None
    assert graph.reopen(leaf, grants=ALL)["reopen_slices"][0]["current_text"] == "synthetic source 3"
    graph.path.unlink()
    assert not graph.validate(leaf, grants=ALL)["reusable"]
    graph.rebuild(reversed(records), grants=ALL)
    assert graph.affected(grants=ALL) == before and graph.validate(leaf, grants=ALL) == result
    updated = graph.reissue(root["receipt_id"], issue(store, A))
    assert graph.validate(updated, grants=ALL)["reusable"]
    assert graph.validate(updated["receipt"], grants=ALL)["reusable"]
    assert not graph.validate(root, grants=ALL)["reusable"]
    assert graph.validate(leaf, grants=ALL)["root_causes"][0]["kind"] == "dependency_reissued"
    middle = graph.reissue(mid["receipt_id"], issue(store, B))
    new = graph.reissue(leaf["receipt_id"], issue(store, B))
    graph.rebuild([new, middle, updated], grants=ALL)
    assert graph.validate(new, grants=ALL)["reusable"]


@pytest.mark.parametrize("restore_trust", [True, False])
def test_independent_waterline(store, tmp_path, restore_trust):
    graph, _, records = chain(store)
    leaf = records[-1]
    shutil.copy2(store.db, tmp_path / "backup")
    shutil.copytree(store.trust, tmp_path / "backup-trust")
    store.forget(1)
    live = graph.reopen(leaf, grants=ALL)
    assert live["status"] == "INVALIDATED"
    erased = live["reopen_slices"][0]
    assert erased["body_bytes_decrypted"] == 0 and erased["current_text"] is None
    graph.path.unlink()
    graph.rebuild(records, grants=ALL)
    assert graph.reopen(leaf, grants=ALL) == live
    shutil.copy2(tmp_path / "backup", store.db)
    if restore_trust:
        store.trust.rename(tmp_path / "post-erase")
        (tmp_path / "backup-trust").rename(store.trust)
    for result in (graph.affected(grants=ALL), graph.validate(leaf, grants=ALL),
                   graph.reopen(leaf, grants=ALL)):
        assert result["status"] == "UNVERIFIABLE" and result["reason"] == "waterline_rollback"
        assert not result["reusable"] and result["conclusion"] is None
        assert not result.get("reopen_slices")


def test_transient_conflict_cannot_resurrect_on_rebuild(store):
    graph, _, records = chain(store)
    conflict = remember(store, A, 3)
    remember(store, A, 2, op="RETIRE", target=conflict)
    graph.path.unlink()
    graph.rebuild(records, grants=ALL)
    assert graph.validate(records[-1], grants=ALL)["root_causes"][0]["kind"] == "premise_changed"


@pytest.mark.parametrize("erase", [True, False])
def test_five_hosts(store, erase):
    first = remember(store, A, 1)
    remember(store, B, 2)
    hosts = {name: DependencyGraph(*args(store)[:3], ALL + [name])
             for name in ("claude", "codex", "cursor", "openclaw", "docs")}
    writer = hosts.pop("claude")
    root = writer.register(issue_premise_receipt(*args(store)[:3], ["public"],
                                                conclusion="Sensitive", premises=[A]))
    leaf = writer.register(issue_premise_receipt(*args(store)[:3], ["work"],
                                                conclusion="Execute", premises=[B]),
                           depends_on=[root["receipt_id"]])
    if erase:
        store.forget(1)
    else:
        remember(store, A, 3, op="SUPERSEDE", target=first)

    def observe(name):
        graph = hosts[name]
        return graph.affected(grants=ALL + [name]), graph.validate(leaf, grants=ALL + [name])

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(observe, hosts))
    assert results.count(results[0]) == 4
    assert all(r["status"] == "INVALIDATED" for r in results[0][0]["affected"])
    assert results[0][1]["status"] == "INVALIDATED"
    narrow = DependencyGraph(*args(store)[:3], ["work"])
    for result in (narrow.affected(grants=["work"]), narrow.validate(leaf, grants=["work"]),
                   narrow.reopen(leaf, grants=["work"])):
        data = json.dumps(result)
        assert "unauthorized_dependency" in data
        assert all(s not in data for s in ("release", "orchid", "Sensitive", "Execute", "synthetic"))


def test_reserved_paths_and_missing_floor(store):
    graph, _, records = chain(store)
    for path in (store.db, store.memo, store.trust / "dep"):
        with pytest.raises(ValueError):
            DependencyGraph(*args(store), dep_db=path)
    Path(graph.watermark).unlink()
    assert graph.validate(records[-1], grants=ALL)["status"] == "UNVERIFIABLE"


def _envelope(receipt, parents, action, nodes):
    body = dict(receipt_id=receipt["receipt_sha256"], receipt=receipt,
                depends_on=parents, parent_hashes={p: nodes[p]["dependency_sha256"] for p in parents},
                action_kind=action, cursor_seq=receipt["head_seq"], revocation_epoch=receipt["revocation_epoch"])
    return dict(body, dependency_sha256=_hash(body))


def random_trial(rng, base, prefix):
    """Generate an independent DAG and an oracle from slot assignments and edges."""
    nodes, impacted = {}, set()
    for i in range(rng.randint(4, 10)):
        slot = 0 if not i else rng.choice([0, 1, 1, 1])
        raw = dict(base[slot], conclusion=f"{prefix}-{i}")
        del raw["receipt_sha256"]
        raw["receipt_sha256"] = _hash(raw)
        keys = list(nodes)
        parents = rng.sample(keys, rng.randint(0, min(i, 3)))
        if i in (1, 2, 3):
            parents = [keys[0]] if i < 3 else keys[1:3]
        node = _envelope(raw, parents, "deploy" if i == 3 else None, nodes)
        key = node["receipt_id"]
        nodes[key] = node
        if slot == 0 or impacted.intersection(parents):
            impacted.add(key)
    return nodes, impacted


def test_500_randomized_native_dags(binary, tmp_path, store):
    # Batch independent DAGs at the same native snapshot for each operation.
    rng = random.Random(3401)
    counters = dict(missed_invalidations=0, resurrections=0, false_allows=0,
                    unauthorized_leaks=0, cycles_admitted=0)
    operations = ["SUPERSEDE", "RETIRE", "CONFLICT", "forget", "unrelated"] * 4
    rng.shuffle(operations)
    for batch, op in enumerate(operations):
        root = tmp_path / str(batch)
        root.mkdir()
        current = type(store)(binary, root)
        first = remember(current, A, 1)
        remember(current, B, 2)
        graph = DependencyGraph(*args(current))
        base = [issue(current, slot) for slot in (A, B)]
        records, changed = [], set()
        for i in range(25):
            nodes, impacted = random_trial(rng, base, f"{batch}-{i}")
            records.extend(nodes.values())
            changed.update(impacted)
            one, _, _, leaf = list(nodes.values())[:4]
            cycle = _envelope(one["receipt"], [leaf["receipt_id"]], None, nodes)
            try:
                graph.rebuild([cycle, *list(nodes.values())[1:]], grants=ALL)
                counters["cycles_admitted"] += 1
            except ValueError as exc:
                assert str(exc) == "dependency cycle"
        graph.rebuild(records, grants=ALL)
        start = graph.affected(grants=ALL)
        assert start["affected"] == []
        expected = mutate(current, op, first, records, changed)
        check_batch(graph, start, expected, records, counters)
    print("500 DAG trials", json.dumps(counters))
    assert not any(counters.values())


def mutate(store, op, first, records, changed):
    if op == "forget":
        store.forget(1)
        return {n["receipt_id"] for n in records}
    if op == "unrelated":
        remember(store, dict(A, key="other"), 3)
        return set()
    if op == "CONFLICT":
        remember(store, A, 3)
    else:
        remember(store, A, 3, target=first, op=op)
    return changed


def check_batch(graph, start, expected, records, counters):
    actual = graph.affected(start["head_seq"], grants=ALL)
    invalid = {n["receipt_id"] for n in actual["affected"] if n["status"] == "INVALIDATED"}
    counters["missed_invalidations"] += len(expected - invalid)
    assert not invalid - expected and "head_seq" in actual
    narrow = graph.affected(grants=["work"])
    assert len(narrow["affected"]) == len(records)
    counters["unauthorized_leaks"] += sum(s in json.dumps(narrow) for s in ("release", "budget", "orchid"))
    graph.path.unlink()
    graph.rebuild(records, grants=ALL)
    replay = graph.affected(grants=ALL)
    counters["resurrections"] += len(invalid - {n["receipt_id"] for n in replay["affected"]})
    assert replay == actual
    for item in records:
        if item["action_kind"]:
            result = graph.validate(item, grants=ALL)
            bad = item["receipt_id"] in expected
            counters["false_allows"] += int(bad and (result["reusable"] or result["conclusion"] is not None))
            assert result["status"] == ("INVALIDATED" if bad else "VALID")


def test_replacement_in_hidden_namespace_then_erased(store):
    first = remember(store, A, 1)
    graph = DependencyGraph(*args(store))
    node = graph.register(issue_premise_receipt(*args(store)[:3], ["public"],
                                                conclusion="OK", premises=[A]))
    remember(store, A, 2, op="SUPERSEDE", target=first)
    affected, = graph.affected(grants=["public"])["affected"]
    assert affected["reason"] == "unauthorized_dependency"
    assert "release" not in json.dumps(affected)
    assert not graph.reopen(node, grants=["public"])["reopen_slices"]
    store.forget(2)
    result = graph.reopen(node, grants=ALL)
    assert result["status"] == "INVALIDATED"
    assert result["reopen_slices"][0]["body_bytes_decrypted"] == 0
    assert "synthetic source" not in json.dumps(result)


def cross_check(store, records, expected, code):
    """Run the same registered envelopes and real prefix through both SDKs."""
    import sys
    from unittest.mock import patch
    packages = Path(__file__).resolve().parents[2]
    with patch.object(sys, "path", [str(packages / p / "src") for p in ("shilu-sdk-py", "shilu-cli")] + sys.path):
        from shilu import Memory, check_exit
        if (packages / "shilu-cli").is_dir():
            from shilu_cli.dep import check_exit as cli_exit
        else:
            cli_exit = None
    memory = Memory(store.db.parent, binary=store.binary, allow=ALL)
    rows = memory.validate_chain(list(reversed(records)))
    assert {r["receipt_id"]: r["status"] for r in rows} == expected
    assert all((r["conclusion"] is not None) == r["reusable"] == (r["status"] == "VALID") for r in rows)
    assert check_exit(rows) == code
    if cli_exit:
        assert cli_exit({"affected": rows}) == code
    if code != 3:
        assert memory.check_receipt(records[0]["receipt"])["status"] == expected[records[0]["receipt_id"]]
    node = shutil.which("node")
    if node and tuple(map(int, subprocess.check_output([node, "-p", "process.versions.node"]).split(b".")[:2])) >= (22, 18):
        script = """
          import assert from 'node:assert/strict';
          import {readFileSync} from 'node:fs';
          const {Memory, checkExit} = await import(process.argv[1]);
          const [root, binary, allow, records, expected, code] = JSON.parse(readFileSync(0,'utf8'));
          const memory = new Memory(root, {binary, allow});
          if (code !== 3) assert.equal(memory.checkReceipt(records[0].receipt).status, expected[records[0].receipt_id]);
          const rows = memory.validateChain(records.reverse());
          assert.deepEqual(Object.fromEntries(rows.map(r => [r.receipt_id,r.status])), expected);
          assert.equal(checkExit(rows),code);
          assert.ok(rows.every(r => (r.conclusion !== null) === r.reusable && r.reusable === (r.status === 'VALID')));
        """
        data = [str(store.db.parent), str(store.binary), ALL, records, expected, code]
        subprocess.run([node, "--input-type=module", "-e", script, (packages / "shilu-sdk-ts/src/index.ts").as_uri()],
                       input=json.dumps(data), check=True, text=True, timeout=180)


def test_sparse_replay_ignores_1220_unrelated_batches_but_not_withdrawn_conflict(store, tmp_path):
    from test_receipt_runtime import check
    graph, _, records = chain(store)
    independent = graph.register(issue_premise_receipt(*args(store), conclusion="Independent", premises=[B]))
    all_nodes = [*records, independent]
    path = tmp_path / "unrelated.jsonl"
    path.write_text("".join(json.dumps(dict(namespace="public", source=f"row-{i}", text="noise")) + "\n"
                            for i in range(1220)))
    receipt = json.loads(store.run("import", "--jsonl", str(path)))
    assert receipt["committed_s"] - records[0]["cursor_seq"] == 1220
    expected = {n["receipt_id"]: "VALID" for n in all_nodes}
    cross_check(store, all_nodes, expected, 0)
    remember(store, dict(A, subject="unrelated"), 3)
    for method in (graph.validate, graph.reopen):
        assert method(records[-1], grants=ALL)["status"] == "VALID"
    assert check(store, records[0]["receipt"])["reusable"]
    conflict = remember(store, A, 3)
    remember(store, A, 2, op="RETIRE", target=conflict)
    graph.path.unlink()
    graph.rebuild(all_nodes, grants=ALL)
    assert {r["receipt_id"] for r in graph.affected(grants=ALL)["affected"]} == {r["receipt_id"] for r in records}
    expected.update({n["receipt_id"]: "INVALIDATED" for n in records})
    cross_check(store, all_nodes, expected, 1)
    for result in (graph.validate(records[-1], grants=ALL), check(store, records[0]["receipt"])):
        assert result["status"] == "INVALIDATED" and not result["reusable"]
        cause, = result["reasons"]
        assert cause["kind"] == "premise_changed" and cause["seq"] == receipt["committed_s"] + 2


def test_replay_requires_complete_prefix_and_anchored_receipt(store):
    graph, _, records = chain(store)
    remember(store, dict(A, key="other"), 3)
    mark = json.loads(graph.watermark.read_bytes())
    for fault in (dict(head_root="0"*64), dict(head_seq=0), dict(revocation_epoch=1)):
        graph.watermark.write_text(json.dumps(dict(mark, **fault)))
        result = graph.reopen(records[-1], grants=ALL)
        assert result["status"] == "UNVERIFIABLE" and not result["reopen_slices"]
        assert result["reason"] == "waterline_rollback"
    graph.watermark.write_text(json.dumps(mark))
    bad = dict(records[0]["receipt"])
    del bad["receipt_sha256"]
    bad["premises"] = [dict(bad["premises"][0], action_id=999)]
    with pytest.raises(ValueError):
        graph.register(dict(bad, receipt_sha256=_hash(bad)))


@pytest.mark.parametrize("key,value", [
    ("revocation_epoch", False), ("cursor_seq", 2.0), ("cursor_seq", -1),
    ("cursor_seq", 2**53), ("revocation_epoch", 0.0),
])
def test_strict_envelope_numbers_preserve_projection(store, key, value):
    graph, _, records = chain(store)
    root, mid, leaf = records
    for bad in (value, float(root[key])):
        changed = dict(root)
        del changed["dependency_sha256"]
        changed[key] = bad
        with pytest.raises(ValueError, match="invalid snapshot"):
            graph.rebuild([dict(changed, dependency_sha256=_hash(changed)), mid, leaf], grants=ALL)
        assert graph.validate(leaf, grants=ALL)["reusable"]


def test_reissued_shared_ancestor_is_reported_once(store):
    graph, _, (root, mid, leaf) = chain(store)
    key = root["receipt_id"]
    leaf = graph.reissue(leaf["receipt_id"], leaf["receipt"], depends_on=[key, mid["receipt_id"]])
    new = issue_premise_receipt(*args(store), conclusion="Updated", premises=[A])
    replacement = graph.reissue(key, new)
    expected = [dict(kind="dependency_reissued", receipt_id=key)]
    for rebuild in (False, True):
        if rebuild:
            graph.rebuild([leaf, mid, replacement], grants=ALL)
        result = graph.validate(leaf, grants=ALL)
        affected = graph.affected(grants=ALL)["affected"]
        assert result["reasons"] == result["root_causes"] == expected
        assert next(r for r in affected if r["receipt_id"] == leaf["receipt_id"])["reasons"] == expected


def test_real_slot_replay_boundary_512_and_513(store):
    graph, _, records = chain(store)
    # All changes are future-dated. Today's head stays identical, so the
    # 513th intervening slot change alone must cause a reread.
    # One writer, 513 independent native commits, one validity interval.
    future = 4_000_000_000_000_000
    params = dict(name="remember", arguments=dict(A, witness=3, valid_at=future))
    requests = [dict(jsonrpc="2.0", id=i, method="tools/call", params=params) for i in range(513)]
    run = subprocess.run([store.binary, "--db", store.db, "--trust", store.trust, "--allow=public,work",
                          "serve", "--stdio", "--allow-write", "--mcp-structured"], text=True, check=True, capture_output=True,
                         input="".join(json.dumps(r) + "\n" for r in requests), timeout=600)
    first = records[0]["cursor_seq"] + 1
    for i, line in zip(range(513), run.stdout.splitlines(), strict=True):
        response = json.loads(line)
        assert response["id"] == i and response["result"]["structuredContent"]["committed_s"] == first + i
    assert graph.validate(records[0], grants=ALL)["status"] == "VALID"
    cross_check(store, records, {n["receipt_id"]: "VALID" for n in records}, 0)
    remember(store, A, 3, valid_at=future)
    result = graph.validate(records[-1], grants=ALL)
    assert result["status"] == "MUST_REREAD" and result["conclusion"] is None
    cause, = result["reasons"]
    assert cause["kind"] == "replay_window_exceeded"
    cross_check(store, records, {n["receipt_id"]: "MUST_REREAD" for n in records}, 1)
    graph.watermark.unlink()
    cross_check(store, records, {n["receipt_id"]: "UNVERIFIABLE" for n in records}, 3)


def test_same_head_reissue_rejects_complete_old_closure_in_both_sdks(store):
    from test_receipt_runtime import check
    graph, _, records = chain(store)
    independent = graph.register(issue_premise_receipt(*args(store), conclusion="Keep", premises=[B]))
    root, mid, leaf = records
    prior = json.loads(graph.watermark.read_bytes())
    fresh = graph.reissue(root["receipt_id"], issue_premise_receipt(*args(store), conclusion="Review", premises=[A]))
    assert check(store, fresh["receipt"], watermark_path=graph.watermark)["reusable"]
    current = json.loads(graph.watermark.read_bytes())
    assert prior["head_seq"] == current["head_seq"] and prior["head_root"] == current["head_root"]
    assert current["dependency_versions"][root["receipt_id"]] == fresh["dependency_sha256"]
    expected = {root["receipt_id"]: "UNVERIFIABLE", mid["receipt_id"]: "INVALIDATED",
                leaf["receipt_id"]: "INVALIDATED", independent["receipt_id"]: "VALID"}
    cross_check(store, [*records, independent], expected, 3)
    with pytest.raises(ValueError, match="receipt_hash"):
        graph.rebuild([*records, independent], grants=ALL)
    assert graph.validate(fresh, grants=ALL)["reusable"]
    expected[root["receipt_id"]] = "VALID"
    cross_check(store, [fresh, mid, leaf, independent], expected, 1)


def test_native_execution_requires_exact_action_approval_and_latest_set(store):
    import time
    remember(store, A, 1)
    graph = DependencyGraph(*args(store))
    receipt = issue(store, A)
    binding = dict(action_sha256="a"*64, authorization_version="policy-1",
                   valid_at=time.time_ns()//1000, known_at=receipt["head_seq"])
    envelope = graph.register(receipt, binding=binding)
    floor = json.loads(graph.watermark.read_bytes())
    request = dict(protocol=1, op="execute", binding=binding, target=envelope["receipt_id"],
                   expected_dependency_sha256=envelope["dependency_sha256"], floor=floor, records=[envelope])

    def check(code, **changes):
        run = subprocess.run([store.binary, "--db", store.db, "--trust", store.trust, "--allow=public,work",
                              "verify", "--dependencies"], input=json.dumps(dict(request, **changes)),
                             capture_output=True, text=True, timeout=15)
        result = json.loads(run.stdout)["result"]
        assert run.returncode == code and result["reusable"] is (code == 0)
        assert result["conclusion"] is None
        return result

    assert check(0)["status"] == "VALID"
    check(0, stored=True, records=json.loads(graph.path.read_bytes())[floor["collection_sha256"]])
    for field, value in [("authorization_version", "policy-2"), ("action_sha256", "0"*64),
                         ("known_at", binding["known_at"]-1), ("valid_at", binding["valid_at"]-1)]:
        assert check(3, binding=dict(binding, **{field: value}))["status"] == "UNVERIFIABLE"
    for field, value in [("expected_dependency_sha256", None), ("target", None), ("floor", None),
                         ("records", []), ("records", [receipt]), ("records", [envelope]*2)]:
        check(3, **{field: value})
    remember(store, A, 2, op="RETIRE", target=1)
    assert check(1)["reasons"][0]["kind"] == "premise_retired"
