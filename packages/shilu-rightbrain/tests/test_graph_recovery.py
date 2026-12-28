"""Synthetic histories, projection ownership and publication recovery."""
from contextlib import closing
import json
import os
import shutil
import sqlite3
import time

import pytest

from shilu_rightbrain import _projection
from shilu_rightbrain.dependency_graph import DependencyGraph
from shilu_rightbrain.receipt_runtime import issue_premise_receipt
from test_dependency_graph import ALL, chain, cross_check
from test_projection_erasure import setup
from test_receipt_runtime import A, B, args, check, issue, remember


def test_expired_challenge_and_future_assertion(store):
    graph, first, records = chain(store)
    remember(store, A, 3, valid_at=4_000_000_000_000_000)
    assert graph.validate(records[-1], grants=ALL)["status"] == "VALID"
    cross_check(store, records, {n["receipt_id"]: "VALID" for n in records}, 0)
    expiry = time.time_ns() // 1000 + 1_500_000
    remember(store, A, 3, op="CHALLENGE", target=first, valid_to=expiry)
    with closing(sqlite3.connect(store.db)) as db:
        assert db.execute("SELECT recorded_us FROM batch ORDER BY s DESC").fetchone()[0] < expiry
    time.sleep(max(0, expiry / 1e6 - time.time()))
    for tail in (False, True):
        if tail:
            remember(store, dict(A, key="noise"), 3)
        for result in (graph.validate(records[-1], grants=ALL), check(store, records[0]["receipt"])):
            assert result["status"] == "INVALIDATED" and result["conclusion"] is None
            assert result["reasons"][0]["kind"] == "premise_changed"
        cross_check(store, records, {n["receipt_id"]: "INVALIDATED" for n in records}, 1)


def test_same_head_roundtrip_requires_ordered_reissue(store):
    graph, _, (root, mid, leaf) = chain(store)
    a, b, c = [n["receipt_id"] for n in (root, mid, leaf)]
    assert graph.register(root["receipt"]) == root
    other = issue_premise_receipt(*args(store), conclusion="Other", premises=[A])
    newer = graph.reissue(a, other)
    back = graph.reissue(a, root["receipt"])
    assert back["dependency_sha256"] != root["dependency_sha256"]
    assert back["previous_dependency_sha256"] == newer["dependency_sha256"]
    assert graph.register(root["receipt"]) == back
    for rebuilt in (False, True):
        if rebuilt:
            graph.rebuild([back, mid, leaf], grants=ALL)
        assert graph.validate(leaf, grants=ALL)["status"] == "INVALIDATED"
        cross_check(store, [back, mid, leaf], {a: "VALID", b: "INVALIDATED", c: "INVALIDATED"}, 1)
    mid = graph.reissue(b, mid["receipt"])
    cross_check(store, [back, mid, leaf], {a: "VALID", b: "VALID", c: "INVALIDATED"}, 1)
    leaf = graph.reissue(c, leaf["receipt"], action_kind="deploy")
    cross_check(store, [back, mid, leaf], {a: "VALID", b: "VALID", c: "VALID"}, 0)


def test_longer_fork_cannot_overwrite_floor(store, tmp_path):
    graph, _, records = chain(store)
    root = records[0]
    shutil.copy2(store.db, tmp_path / "old")
    shutil.copytree(store.trust, tmp_path / "old-trust")
    remember(store, A, 3)
    floor = graph.watermark
    assert check(store, root["receipt"], watermark_path=floor)["status"] == "INVALIDATED"
    prior = floor.read_bytes()
    shutil.copy2(tmp_path / "old", store.db)
    store.trust.rename(tmp_path / "new-trust")
    (tmp_path / "old-trust").rename(store.trust)
    (graph.path.parent / "read.db").unlink()
    for key in ("one", "two"):
        remember(store, dict(A, key=key), 3)
    for result in (check(store, root["receipt"], watermark_path=floor), graph.validate(root, grants=ALL)):
        assert result["status"] == "UNVERIFIABLE" and result["conclusion"] is None
    with pytest.raises(ValueError, match="waterline_rollback"):
        issue(store, A, watermark_path=floor)
    cross_check(store, records, {n["receipt_id"]: "UNVERIFIABLE" for n in records}, 3)
    assert floor.read_bytes() == prior


@pytest.mark.parametrize("count", [0, 1, 3])
def test_genesis_prefix(binary, tmp_path, count):
    import subprocess
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    def run(*arg):
        subprocess.run([binary, "--db", db, "--trust", trust, *arg], check=True, capture_output=True)
    run("init")
    graph = DependencyGraph(binary, db, trust, ["clip"])
    graph.rebuild([], grants=["clip"])
    genesis = graph.watermark.read_bytes()
    for pos in range(count):
        run("clip", f"data {pos}")
    graph.watermark.write_text(json.dumps(dict(json.loads(genesis), head_root="0"*64)))
    assert graph.affected(grants=["clip"])["reason"] == "waterline_rollback"
    graph.watermark.write_bytes(genesis)
    assert graph.affected(grants=["clip"])["head_seq"] == count


def test_bad_outer_shapes_and_missing_projections(store):
    graph, records, ledger, pair, _ = setup(store)
    paths = graph.path, graph.watermark
    before = [p.read_bytes() for p in paths]
    for bad in ({}, "", b""):
        with pytest.raises(ValueError):
            graph.rebuild(bad, grants=ALL)
        assert before == [p.read_bytes() for p in paths]
    graph.path.unlink()
    ledger.path.unlink()
    with pytest.raises(ValueError, match="rebuild"):
        graph.register(issue(store, B))
    with pytest.raises(ValueError, match="rebuild"):
        ledger.record_decision("Other", decision_witness_id=2, forecast_prob=.6)
    assert not ledger.path.exists() and not graph.path.exists()
    graph.rebuild(iter(records), grants=ALL)
    ledger.rebuild(pair, grants=ALL)


@pytest.mark.parametrize("explicit_default", [False, True])
def test_foreign_database_is_never_replaced(store, explicit_default):
    graph = DependencyGraph(*args(store))
    remember(store, A, 1)
    item = issue(store, A, watermark_path=graph.watermark)
    foreign = graph.path.parent / "dependency.db"
    with closing(sqlite3.connect(foreign)) as db, db:
        db.execute("PRAGMA application_id=0x53444731")
        db.execute("CREATE TABLE nodes(id TEXT PRIMARY KEY, envelope TEXT NOT NULL) WITHOUT ROWID")
    before = foreign.read_bytes()
    explicit = DependencyGraph(*args(store), dep_db=foreign)
    assert explicit.affected(grants=ALL)["status"] == "UNVERIFIABLE"
    with pytest.raises(ValueError):
        explicit.register(item)
    with pytest.raises(ValueError):
        explicit.rebuild([], grants=ALL)
    floor = graph.watermark.read_bytes()
    if explicit_default:
        graph = DependencyGraph(*args(store), dep_db=graph.path)
    with pytest.raises(ValueError, match="rebuild"):
        graph.register(item)
    assert not graph.path.exists() and graph.watermark.read_bytes() == floor
    assert foreign.read_bytes() == before
    graph.rebuild([item], grants=ALL)
    graph.register(item)
    assert foreign.read_bytes() == before and graph.path != foreign


def test_custom_cache_paths_remain_independent_of_legacy_files(store, tmp_path):
    from shilu_rightbrain.calibration import CalibrationLedger
    remember(store, A, 1)
    for cls, name, arg in [(DependencyGraph, "dependency", "dep_db"),
                           (CalibrationLedger, "calibration", "cal_db")]:
        cache = cls(*args(store), **{arg: tmp_path / f"shilu-{name}.db"})
        record = issue(store, A, watermark_path=cache.watermark)
        legacy = cls(*args(store)).path.with_name(f"{name}.db")
        legacy.write_bytes(b"foreign")
        if name == "dependency":
            cache.register(record)
        else:
            cache.record_decision("Other", decision_witness_id=1, forecast_prob=.5, falsification_conditions=["miss"])
        assert cache.path.exists() and legacy.read_bytes() == b"foreign"


def test_missing_version_table_requires_full_rebuild(store):
    graph, _, records = chain(store)
    mark = json.loads(graph.watermark.read_bytes())
    del mark["dependency_versions"]
    graph.watermark.write_text(json.dumps(mark))
    before = graph.watermark.read_bytes()
    assert graph.validate(records[0], grants=ALL)["status"] == "UNVERIFIABLE"
    with pytest.raises(ValueError):
        graph.register(issue(store, B))
    assert graph.watermark.read_bytes() == before
    graph.rebuild(records, grants=ALL)
    assert graph.validate(records[-1], grants=ALL)["reusable"]


@pytest.mark.parametrize("mode", ["initial", "add", "replace"])
@pytest.mark.parametrize("point", ["stage", "pins", "committed"])
def test_publication_has_only_one_commit_point(store, monkeypatch, mode, point):
    from shilu_rightbrain import dependency_graph as adapter
    remember(store, A, 1)
    graph = DependencyGraph(*args(store))
    if mode != "initial":
        first = graph.register(issue(store, A))
    new = issue_premise_receipt(*args(store), conclusion="Changed", premises=[A])
    def write():
        if mode == "replace":
            return graph.reissue(first["receipt_id"], new)
        return graph.register(new)
    save = adapter.save_json
    def interrupt(path, data):
        if point == "stage" and path == graph.path or point == "pins" and path == graph.watermark:
            raise OSError("interrupted")
        save(path, data)
        if point == "committed" and path == graph.watermark:
            raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(adapter, "save_json", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            write()
    if mode == "initial" and point != "committed":
        assert not graph.watermark.exists()
        assert graph.affected(grants=ALL)["status"] == "UNVERIFIABLE"
        graph.rebuild([], grants=ALL)
    elif mode != "initial" and point != "committed":
        assert graph.validate(first, grants=ALL)["conclusion"] == "Ship"
    else:
        assert graph.affected(grants=ALL)["affected"] == []
    node = write()
    assert graph.validate(node, grants=ALL)["conclusion"] == "Changed"
    mark = json.loads(graph.watermark.read_bytes())
    nodes = json.loads(graph.path.read_bytes())[mark["collection_sha256"]]
    assert mark["dependency_versions"] == {n["receipt_id"]: n["dependency_sha256"] for n in nodes}


@pytest.mark.parametrize("mode", ["implicit", "explicit", "dir_alias", "name_alias"])
def test_unsigned_old_calibration_requires_rebuild(store, mode):
    from shilu_rightbrain.calibration import CalibrationLedger
    _, _, ledger, records, markers = setup(store)
    old = ledger.path.with_name("calibration.db")
    ledger.path.rename(old)
    _projection.anchor(ledger.path, ledger.watermark).unlink()
    with closing(sqlite3.connect(old)) as db, db:
        db.execute("PRAGMA user_version=0")
    before = old.read_bytes(), ledger.watermark.read_bytes()
    auths_before = sorted(ledger.watermark.parent.glob(f"{ledger.watermark.name}.*.auth"))
    case_insensitive = _projection._case_insensitive(ledger.path.parent)
    if mode == "implicit":
        target = None
    elif mode == "explicit":
        target = ledger.path
    elif mode == "dir_alias":
        target = ledger.path.parent.with_name(ledger.path.parent.name.swapcase()) / ledger.path.name
    else:
        target = ledger.path.with_name(ledger.path.name.swapcase())
    if mode in ("dir_alias", "name_alias") and not case_insensitive:
        pytest.skip("volume is case-sensitive")
    fresh = CalibrationLedger(*args(store), cal_db=target)
    assert fresh.path == ledger.path
    with pytest.raises(ValueError, match="rebuild"):
        fresh.record_decision("Other", decision_witness_id=1, forecast_prob=.5, falsification_conditions=["miss"])
    assert (old.read_bytes(), ledger.watermark.read_bytes()) == before and not fresh.path.exists()
    assert sorted(ledger.watermark.parent.glob(f"{ledger.watermark.name}.*.auth")) == auths_before
    fresh.rebuild(records, grants=ALL)
    assert fresh.calibrate(markers[3], grants=ALL, min_samples=1)["resolved_count"] == 1
    assert old.read_bytes() == before[0]


def test_case_alias_explicit_default_dependency_blocks_unsigned_old(store, tmp_path):
    remember(store, A, 1)
    first = DependencyGraph(*args(store))
    probe_dir = tmp_path / "case_probe_dir"
    probe_dir.mkdir()
    case_insensitive = os.path.exists(probe_dir.with_name("CASE_PROBE_DIR")) and os.path.samefile(
        probe_dir, probe_dir.with_name("CASE_PROBE_DIR")
    )
    if not case_insensitive:
        pytest.skip("volume is case-sensitive")
    first.path.parent.mkdir(parents=True, exist_ok=True)
    old = first.path.with_name("dependency.db")
    with closing(sqlite3.connect(old)) as db, db:
        db.execute("PRAGMA application_id=0x53444731")
        db.execute("CREATE TABLE nodes(id TEXT PRIMARY KEY, envelope TEXT NOT NULL) WITHOUT ROWID")
    issue(store, A, watermark_path=first.watermark)
    before = old.read_bytes(), first.watermark.read_bytes()
    auths_before = sorted(first.watermark.parent.glob(f"{first.watermark.name}.*.auth"))
    for alias in (
        first.path.parent.with_name(first.path.parent.name.swapcase()) / first.path.name,
        first.path.with_name(first.path.name.swapcase()),
    ):
        fresh = DependencyGraph(*args(store), dep_db=alias)
        assert fresh.path == first.path
        with pytest.raises(ValueError, match="rebuild"):
            fresh.register(issue(store, A))
        assert (old.read_bytes(), first.watermark.read_bytes()) == before and not first.path.exists()
        assert sorted(first.watermark.parent.glob(f"{first.watermark.name}.*.auth")) == auths_before


def test_numeric_db_missing_read_dir_and_symlink_safety(tmp_path):
    from shilu_rightbrain._projection import _lstat_same, cache_path, anchor
    parent = tmp_path / "case_alpha"
    parent.mkdir()
    db = parent / "123"
    db.write_bytes(b"")
    floor = parent / "123.calibration.floor"
    old_dir = parent / "123.read"
    old = (old_dir / "calibration.db").resolve()
    current = (old_dir / "shilu-calibration.db").resolve()
    anchor(old, floor).write_text("{}")
    probe_dir = tmp_path / "case_probe_num"
    probe_dir.mkdir()
    if os.path.exists(probe_dir.with_name("CASE_PROBE_NUM")) and os.path.samefile(
        probe_dir, probe_dir.with_name("CASE_PROBE_NUM")
    ):
        resolved, legacy = cache_path(db, floor, "calibration", old_dir / "SHILU-CALIBRATION.DB")
        assert resolved == current and legacy == old
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    assert not _lstat_same(real_dir, link_dir)
    assert not _lstat_same(real_dir, tmp_path / "missing_dir")


def test_old_or_missing_generation_requires_full_pinned_set(store):
    graph, _, records = chain(store)
    old = graph.path.read_bytes()
    records[0] = graph.reissue(records[0]["receipt_id"], issue(store, B))
    floor = graph.watermark.read_bytes()
    graph.path.write_bytes(old)
    for missing in (False, True):
        if missing:
            graph.path.unlink()
        assert graph.affected(grants=ALL)["status"] == "UNVERIFIABLE"
        with pytest.raises(ValueError):
            graph.register(issue(store, A))
        with pytest.raises(ValueError):
            graph.rebuild(records[:1], grants=ALL)
        assert graph.watermark.read_bytes() == floor
    graph.rebuild(records, grants=ALL)
    assert graph.validate(records[0], grants=ALL)["reusable"]
    assert graph.validate(records[2], grants=ALL)["status"] == "INVALIDATED"


def test_first_empty_rebuild_binds_explicit_floor_before_publication(store, tmp_path):
    graph = DependencyGraph(*args(store))
    default, floor = graph.watermark, tmp_path / "separate" / "head"
    assert graph.rebuild([], grants=ALL, watermark_path=floor)["registered"] == 0
    assert not default.exists() and not _projection.anchor(graph.path, default).exists()
    assert json.loads(floor.read_bytes())["dependency_versions"] == {}
    assert json.loads(floor.read_bytes())["collection_sha256"] in json.loads(graph.path.read_bytes())
    assert graph.affected(grants=ALL, watermark_path=floor)["head_seq"] == 3
    assert DependencyGraph(*args(store), watermark_path=floor).affected(grants=ALL)["head_seq"] == 3
