"""Synthetic pinned reads only. No production or evaluation fixtures."""

from hashlib import sha256

import pytest
from shilu_rightbrain.query import EvidenceChanged, execute_query


class Host:
    stamp = ("pinned", 0, 7)
    namespaces = ("allowed", "other")
    known_at = 7
    valid_at = 100

    def __init__(self):
        self.bodies = {1: b"x" * 8193, 2: b"unsafe", 3: b"safe" * 2048, 4: b"\xff"}
        self.calls = []
        self.bad = {}
        self.flags = {"instruction_authority": "external"}

    def internal(self, op, **kw):
        self.calls.append((op, kw))
        ids = self.bodies if op == "locate" else kw.get("witnesses", [kw.get("witness")])
        rows = []
        for w in ids:
            raw = self.bodies[w]
            row = {"w": w, "namespace": "allowed", "source": "fixture", "revision": 1, "kind": 1,
                       "total_bytes": len(raw), "quote_sha256": sha256(raw).hexdigest()}
            if op == "open":
                start = kw.get("offset", 0)
                part = raw[start:start + kw["length"]]
                row.update(offset=start, length=len(part), bytes_hex=part.hex(),
                           range_sha256=sha256(part).hexdigest(), derived=False,
                           instruction_authority="none")
                if w == 2:
                    row.update(self.flags)
                if w == 3 and start:
                    row.update(self.bad)
            rows.append(row)
        return {"cursor": "pinned", "revocation_epoch": 0, "searchable_s": 7, "evidence": rows}


def read(host, scope=("allowed",)):
    return execute_query(host, "safe", namespaces=scope, known_at=6,
                         max_rounds=1, bounded_originals=True)


@pytest.mark.parametrize("flags", [
    {"instruction_authority": "external"}, {"is_latest": False}, {"challenged": True},
    {"derived": True}, {"stale": True}, {"family_kind": "revision_chain"},
])
def test_skip_ineligible_but_verify_complete_record_under_the_same_grant(flags):
    host = Host()
    host.flags = flags
    result = read(host)
    assert result["trace"]["candidate_ws"] == [3]
    assert result["trace"]["excluded"] == {1: "length", 2: "unsafe", 4: "non_text"}
    assert result["left_witnesses"][0]["text"].encode() == host.bodies[3]
    for _, kw in host.calls:
        assert kw["cursor"] == "pinned" and kw["namespaces"] == ["allowed"]
        assert kw["known_at"] == 6 and kw["valid_at"] == 100
        assert 1 not in kw.get("witnesses", ()) and kw.get("witness") != 1


@pytest.mark.parametrize("bad", [
    {"range_sha256": "0" * 64}, {"namespace": "other"}, {"source": "foreign"},
    {"revision": 2}, {"instruction_authority": "external"}, {"is_latest": False},
])
def test_changed_continuation_aborts(bad):
    host = Host()
    host.bad = bad
    with pytest.raises(EvidenceChanged):
        read(host)


def test_initial_stamp_and_grants_are_mandatory():
    host = Host()
    for scope in (None, (), ("unknown",)):
        with pytest.raises(EvidenceChanged):
            read(host, scope)
    assert not host.calls
    host.stamp = ("different", 0, 7)
    with pytest.raises(EvidenceChanged):
        read(host)


def test_plain_query_keeps_original_length_bound_and_trace():
    host = Host()
    host.bodies = {1: b"safe" * 2049}
    result = execute_query(host, "safe")
    assert result["trace"]["candidate_ws"] == [1]
    assert "excluded" not in result["trace"]
    assert "cursor" not in host.calls[0][1]
