"""Pinned neighbor preflight using synthetic frames and disposable native stores."""

import json
from hashlib import sha256

import pytest

from shilu_rightbrain._neighbor_check import eligible
from shilu_rightbrain._query_session import EvidenceChanged, _BoundedSession, _Session


class Turns:
    stamp = ("test", 0, 100)
    namespaces = ("work",)
    known_at = 100
    valid_at = 1

    def __init__(self):
        self.calls = []
        self.flags = {}
        self.text = {}
        self.missing = set()
        self.page_size = 9

    def row(self, w, length):
        raw = self.text.get(w, f"example turn {w}").encode()
        part = raw[:length]
        row = dict(w=w, kind=1, namespace="work", source="notes", revision=1,
                   derived=False, instruction_authority="none", offset=0,
                   length=len(part), total_bytes=len(raw), bytes_hex=part.hex(),
                   range_sha256=sha256(part).hexdigest(), quote_sha256=sha256(raw).hexdigest())
        row.update(self.flags.get(w, {}))
        return row

    def internal(self, op, **args):
        assert op == "open" and args["namespaces"] == ["work"]
        if "witnesses" in args:
            ids = args["witnesses"]
        else:
            assert args["cursor"] == "test"
            assert args["before"] == args["after"] == 4 and args["length"] == 8
            w = args["witness"]
            self.calls.append(w)
            ids = [w, *range(w - 1, w - 5, -1), *range(w + 1, w + 5)]
            ids = [i for i in ids if i > 0 and i not in self.missing]
        start = args.get("start", 0)
        end = start + self.page_size
        return dict(cursor=self.stamp[0], revocation_epoch=self.stamp[1], searchable_s=100,
                    evidence=[self.row(w, args["length"]) for w in ids[start:end]],
                    next_start=end if end < len(ids) else None)


def session_for(*ids, bounded=False):
    session = (_BoundedSession if bounded else _Session)(Turns(), ["work"], 100)
    session.open(ids)
    return session


def test_native_order_and_gaps_even_across_delivered_and_preopened_turns():
    session = session_for(6, 4, 7)
    session.host.page_size = 3
    session.host.missing = {3, 9}
    delivered = {5, 8}
    proofs = {}
    assert eligible(session, [6, 6], delivered, proofs=proofs) == {6: [4, 7]}
    assert set(proofs) == {4, 7}
    assert session.host.calls == [6, 6, 6]
    assert set(session.opened) == {6, 4, 7} and delivered == {5, 8}


@pytest.mark.parametrize("boundary", [
    {"source": "other"}, {"revision": 2}, {"topic": "other"}, {"topic_tag": "other"},
    {"session_tag": "other"}, {"cwd_root": "other"}, {"scope": "other"},
    {"domain_id": "other"}, {"thread_id": "other"}, {"meeting_id": "other"},
    {"instruction_authority": "explicit"}, {"truncated": True},
])
def test_boundary_closes_only_its_direction_even_if_delivered(boundary):
    session = session_for(5)
    session.host.flags[4] = boundary
    assert eligible(session, [5], {4, 5, 6}) == {5: [7, 8, 9]}


def test_scoped_exclusion_and_suppressed_text_do_not_bridge():
    session = session_for(5, bounded=True)
    session.host.text[4] = "x" * 8193
    session.host.text[7] = "<private>hidden</private>"
    assert eligible(session, [5], {5, 6}) == {}
    assert session.excluded == {4: "length"}


@pytest.mark.parametrize("unsafe", [
    {"revision_chain": True}, {"namespace": "other"}, {"derived": True}, {"erased": True}, {"revoked": True},
    {"head_erased": True}, {"challenged": True}, {"range_sha256": "0" * 64},
])
def test_native_rejection_propagates(unsafe):
    session = session_for(5)
    session.host.flags[6] = unsafe
    with pytest.raises(EvidenceChanged):
        eligible(session, [5], {5})


@pytest.mark.parametrize("changed", [5, 6])
def test_recheck_opened_anchor_and_neighbor(changed):
    session = session_for(5, 6)
    session.host.text[changed] = "replacement"
    with pytest.raises(EvidenceChanged):
        eligible(session, [5], {5})


def test_epoch_change_aborts_entire_directory(monkeypatch):
    session = session_for(5, 15)
    internal = session.host.internal

    def revoke(op, **args):
        if args["witness"] == 15:
            session.host.stamp = ("test", 1, 100)
        return internal(op, **args)

    monkeypatch.setattr(session.host, "internal", revoke)
    with pytest.raises(EvidenceChanged, match="snapshot"):
        eligible(session, [5, 15], {5, 15})
    assert session.host.calls == [5, 15]


def test_noop_and_directory_limits_include_pagination():
    ids = list(range(5, 116, 10))
    session = session_for(*ids)
    assert eligible(session, [], set()) == {}
    assert eligible(session, [5], set(range(1, 10))) == {}
    assert not session.host.calls
    assert list(eligible(session, ids, set(ids))) == ids[:3]
    assert session.host.calls == ids[:3]
    session.host.calls.clear()
    session.host.page_size = 2
    assert list(eligible(session, ids, set(ids))) == [5]
    assert session.host.calls == [5] * 5 + [15]


def test_known_foreign_boundaries_save_probes_for_later_handles():
    host = Turns()
    for w in range(1, 12):
        host.flags[w] = {"source": f"isolated-{w}"}
    session = _Session(host, ["work"], 100)
    ids = list(range(1, 13))
    session.open(ids)
    assert eligible(session, ids, set(ids)) == {12: [13, 14, 15, 16]}
    assert host.calls == [12]


def test_split_utf8_prefix_and_non_text_barrier():
    session = session_for(2)
    session.host.text[1] = "短文本"
    session.host.text[3] = "    "
    assert eligible(session, [2], {2}) == {2: [1]}


class Native:
    def __init__(self, store):
        self.store = store

    def internal(self, op, **kwargs):
        return json.loads(self.store.run(op, "--json", json.dumps(kwargs)))


def test_native_topic_erasure_gap_and_isolated_source(store):
    path = store.db.parent / "turns.jsonl"
    records = [dict(logical=f"turn-{i}", text=f"example turn {i}",
                    private_meta={"topic_tag": ("b" if i == 5 else "a") * 64})
               for i in range(7)]
    path.write_text(json.dumps(dict(namespace="work", source="example", records=records)) + "\n")
    result = json.loads(store.run("import", "--jsonl", str(path)))
    a, b, c, d, e, _, _ = result["witness_ids"]
    session = _Session(Native(store), ["work"], None)
    session.open([2, d])
    assert eligible(session, [2, d], {2, d}) == {d: [c, b, a, e]}
    assert eligible(session, [d], {a, b, c, d, e}) == {}

    store.tags[c] = result["logical_tags"][2]
    store.forget(c)
    session = _Session(Native(store), ["work"], None)
    session.open([d])
    assert eligible(session, [d], {d}) == {d: [e]}
