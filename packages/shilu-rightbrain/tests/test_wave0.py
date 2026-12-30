"""Synthetic, model-free transport and packet regressions."""
import hashlib

import pytest

from shilu_rightbrain._query_session import EvidenceChanged, _Session
from shilu_rightbrain.native_reader import NativeReader


def test_fixed_limit_client_slice():
    class Host:
        limits = []

        def internal(self, op, limit, start, **kwargs):
            self.limits.append(limit)
            rows = [{"w": w} for w in range(start + 1, start + 11)]
            return dict(cursor="root", searchable_s=1, revocation_epoch=0, evidence=rows,
                        next_start=start + 10, next_page_token=str(start + 10))

    host = Host()
    rows = _Session(host, None, None).locate_index_paginated("topic", 37)
    assert len(rows) == 37 and rows[-1]["w"] == 37
    assert host.limits == [37] * 4


def test_native_reopen(store):
    from shilu_rightbrain import open_verified

    body = '深"\n' * 700 + "ANCHOR"
    store.run("clip", body, "--namespace", "work", "--source", "long")
    store.run("index")
    with NativeReader(store.binary, store.db, store.trust, ["work"]) as reader:
        session = _Session(reader, ["work"], None)
        request = dict(query="anchor", fields="index", must_terms=["ANCHOR"])
        raw = session.request("locate", order="scan", **request)["evidence"]
        hits = session.request("locate", **request)["evidence"]
        w = raw[0]["w"]
        first = session.request("open", witness=w)["evidence"][0]
        assert not first["complete"] and first["next_offset"] == first["length"]
        row = open_verified(reader, w)
        assert row["text"] == body and row["complete"] and row["next_offset"] is None
        assert row["quote_sha256"] == hashlib.sha256(body.encode()).hexdigest()
        assert [r["w"] for r in hits] == [w] and "ANCHOR" in row["text"]


@pytest.mark.parametrize("fault", ["hash", "cursor", "offset", "premature", "identity", "range", "missing"])
def test_reopen_rejects_inconsistent_parts(fault):
    from shilu_rightbrain import open_verified

    class Host:
        def internal(self, op, **kwargs):
            offset = kwargs.get("offset", 0)
            chunk = "ab"[offset]
            row = dict(w=1, text=chunk, total_bytes=2, length=1, offset=offset,
                       quote_sha256=hashlib.sha256(b"ab").hexdigest(),
                       range_sha256=hashlib.sha256(chunk.encode()).hexdigest(),
                       complete=bool(offset), next_offset=None if offset else 1, kind=1,
                       namespace="test", source="source", revision=1)
            if fault == "hash":
                row["quote_sha256"] = "0" * 64
            if fault == "offset":
                row["next_offset"] = 0
            if fault == "premature":
                row["complete"] = True
            if fault == "identity" and offset:
                row["revision"] += 1
            if fault == "range" and offset:
                row["range_sha256"] = "0" * 64
            if fault == "missing":
                del row["complete"]
            return dict(cursor="new" if fault == "cursor" and offset else "root",
                        searchable_s=1, revocation_epoch=0, evidence=[row])

    with pytest.raises(EvidenceChanged):
        open_verified(Host(), 1)
