"""The native source outline is paginated independently from the exact-read index."""
import json
import re

import pytest
from test_agentic import NOW, seed
from test_track2_scan import _cli
from test_unified_read import Track, read
from shilu_rightbrain._query_session import EvidenceChanged
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.unified_read import unified_read


class Paged(Track):
    def row(self, w, op, *args):
        return dict(super().row(w, op, *args), source="one" if w <= 2 else "two")

    def internal(self, op, **kw):
        if kw.get("fields") != "outline":
            frame = super().internal(op, **kw)
            if op == "locate" and kw.get("query"):
                frame.update(evidence=[], total=0, exhausted=True, next_start=None)
            return frame
        self.log.append((op, kw))
        start = kw["start"]
        w = (1, 3)[start]
        row = dict(self.row(w, op), last_w=w+1, first_occurred_us=100+w, last_occurred_us=200+w)
        return dict(cursor="root", revocation_epoch=self.epoch, searchable_s=99, evidence=[row],
                    exhausted=start == 1, next_start=None if start else 1, total=2)


def neighborhood(host, **opts):
    def choose(phase, messages, *_):
        ids = re.findall(r"^\[(w\d+)\]", messages[1]["content"], re.M)
        return dict(answer=json.dumps({"ids": ids}))
    return read(host, mode="deep", whole_max_bytes=1, full_scan_max_bytes=2,
                sieve=choose, **opts)["binding"]


def test_late_page_last_w_not_returned_by_index_or_neighbors():
    host = Paged("launch", "first tail", "second head", "second tail")
    receipt = neighborhood(host)
    assert receipt["delivered_ws"] == [1, 2, 3, 4]
    assert receipt["outline_spans"][-1] == dict(namespace="work", source="two", w=3, last_w=4,
                                               first_occurred_us=103, last_occurred_us=203)
    assert {kw["start"] for _, kw in host.log if kw.get("fields") == "outline"} == {0, 1}
    assert all(kw["limit"] <= 64 for _, kw in host.log if "limit" in kw)


@pytest.mark.parametrize("change", [dict(last_w=True), dict(last_w=0), dict(last_w=3)])
def test_bad_or_cross_source_endpoint_stops_before_publication(change):
    class Bad(Paged):
        def internal(self, op, **kw):
            frame = super().internal(op, **kw)
            if kw.get("fields") == "outline" and not kw["start"]:
                frame["evidence"][0].update(change)
            return frame

    with pytest.raises(EvidenceChanged):
        neighborhood(Bad("launch", "first tail", "second head", "second tail"))


def test_real_native_pagination_and_source_times(binary, tmp_path):
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    _cli(binary, db, trust, "init")
    base = 1700000000000000
    data = [dict(namespace="chat", source=f"session-{source}", version=str(index),
                 private_meta=dict(family_kind="append_container"), occurred_from=base+source*100+index,
                 text=f"Orion entry {index}") for source in range(24) for index in range(2)]
    _cli(binary, db, trust, "import", "--jsonl", "-", stdin_bytes="".join(json.dumps(r)+"\n" for r in data).encode())
    _cli(binary, db, trust, "index")
    with NativeReader(binary, db, trust, ["chat"]) as host:
        first = host.internal("locate", query="Orion", fields="outline", kind=1, limit=64)
        assert first["next_start"] and first["total"] == 24
        initial = seed(1, text="")
        initial["snapshot"] = [first[k] for k in ("cursor", "revocation_epoch", "searchable_s")]

        def select_all(phase, messages, *_):
            ids = re.findall(r"^\[(w\d+)\]", messages[1]["content"], re.M)
            return dict(answer=json.dumps({"ids": ids}))

        out = unified_read(host, "Orion", seed=initial, now=NOW, namespaces=["chat"], binding=lambda: "grant",
                           reader=lambda *_: dict(answer="ok"), sieve=select_all, mode="deep",
                           whole_max_bytes=1, full_scan_max_bytes=2)
        receipt = out["binding"]
        assert receipt["delivered_ws"] == list(range(1, 49))
        spans = receipt["outline_spans"]
        assert len(spans) == 24 and all(s["last_w"] == s["w"]+1 for s in spans)
        assert all(s["last_occurred_us"] == s["first_occurred_us"]+1 for s in spans)
        assert receipt["packet_bytes"] <= 36000
