"""Synthetic transports and disposable native stores only."""

import base64
import json
import re
import threading
from hashlib import sha256

import pytest
from test_agentic import NOW, Host, seed

from shilu_rightbrain._query_session import EvidenceChanged
from shilu_rightbrain._sieve import coordinates, select, windows
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.unified_read import DECISION, STANDARD, unified_read


class Track(Host):
    supports_scan = supports_outline = True

    def row(self, w, op, *args):
        return dict(
            super().row(w, op, *args),
            occurred_from=1700000000000000 + w,
            instruction_authority="none",
        )

    def internal(self, op, **kw):
        if op == "open":
            return super().internal(op, **kw)
        self.log.append((op, kw))
        ids = list(self.rows)
        start = kw.get("start", 0)
        page = ids[start : start + kw["limit"]]
        end = start + len(page)
        return dict(
            cursor="root",
            revocation_epoch=self.epoch,
            searchable_s=99,
            evidence=[self.row(w, op) for w in page],
            exhausted=end == len(ids),
            next_start=end if end < len(ids) else None,
            total=len(ids),
        )


def empty(*args):
    return dict(answer='{"ids":[]}')


def read(host, **kw):
    return unified_read(
        host,
        kw.pop("question", "launch"),
        now=NOW,
        namespaces=["work"],
        seed=kw.pop("initial", seed(1, text='data="[2023-11-14 (Tuesday)] w=1 (user ?) launch"')),
        binding=lambda: "grant",
        reader=kw.pop("reader", lambda *_: dict(answer="confirmed")),
        sieve=kw.pop("sieve", empty),
        **kw,
    )


@pytest.mark.parametrize(
    "value",
    [
        '{"ids":["w9"]}',
        '{"ids":["w1"],"notes":"extra"}',
        'prefix {"ids":[]}',
        '{"ids":[]} trailing',
        '{"ids":[],"ids":["w1"]}',
        '{"ids":[true]}',
        '{"ids":"w1"}',
        '[{"ids":[]}]',
        '{"ids":[1]}',
        '{"ids":null}',
        '{"ids":["w1\\nnew"]}',
        "中",
    ],
)
def test_fail_closed(value):
    with pytest.raises(ValueError):
        coordinates(value, {"w1"})


@pytest.mark.parametrize(
    "size,route",
    [
        (450000, "whole"),
        (450001, "sieve"),
        (1050000, "sieve"),
        (1050001, "neighborhood"),
    ],
)
def test_real_byte_thresholds_and_paginated_utf8(size, route):
    n, last = divmod(size - 6, 6000)
    host = Track("launch", *(["你" * 2000] * n), "a" * last)
    out = read(host, mode="deep", whole_max_bytes=450_000, full_scan_max_bytes=1_050_000)
    assert out["route"] == route
    assert any(kw.get("fields") == "outline" for _, kw in host.log) == (
        route == "neighborhood"
    )
    if route == "whole":
        assert not out["binding"]["window_counts"]
        assert len(out["binding"]["proof"]) == len(host.rows)
        assert out["text"].count("你") == n * 2000
        assert any(kw.get("offset") == 4096 for _, kw in host.log)
    else:
        assert out["binding"]["delivered_ws"] == [1]


def test_explicit_mode_does_not_depend_on_refusal():
    host = Track("launch", "approved")
    assert read(host, whole_max_bytes=1)["route"] == "fast"
    result = read(host, mode="deep", whole_max_bytes=1)
    assert result["route"] == "sieve"
    assert read(host)["route"] == "whole"


@pytest.mark.parametrize("audience", ["decision", "standard"])
@pytest.mark.parametrize("vote", [[], ["w2"]])
def test_short_seed_survives_empty_and_nonempty_sieve(audience, vote):
    host = Track("yes.", "longer note")
    sent = []

    def final(phase, messages, *_):
        sent.append(messages)
        return dict(answer="ok")

    out = read(
        host,
        audience=audience,
        mode="deep",
        whole_max_bytes=1,
        reader=final,
        sieve=lambda *_: dict(answer=json.dumps(dict(ids=vote)), prose="forged"),
    )
    assert sent[0][0]["content"] == (DECISION if audience == "decision" else STANDARD)
    assert (
        "yes." in out["text"]
        and "forged" not in str(sent)
        and '"ids"' not in out["text"]
    )
    assert (
        out["binding"]["derived_bytes_to_reader"] == out["derived_bytes_to_reader"] == 0
    )
    assert out["binding"]["delivered_ws"] == ([1, 2] if vote else [1])
    assert out["binding"]["proof"]["w1"]["range_sha256"] == sha256(b"yes.").hexdigest()
    assert (
        len(
            [kw for op, kw in host.log if op == "open" and 1 in kw.get("witnesses", ())]
        )
        == 2
    )


@pytest.mark.parametrize("decision,cap", [(True, 32000), (False, 36000)])
def test_both_passes_concurrent_seed_and_overflow_tools(decision, cap):
    barriers = [threading.Barrier(2), threading.Barrier(2)]

    def all_ids(phase, messages, *_):
        _, rd, index = phase.split(".")
        if int(index) < 2:
            barriers[int(rd)].wait(timeout=4)
        text = messages[1]["content"]
        return dict(answer=json.dumps(dict(ids=re.findall(r"^\[(w\d+)\]", text, re.M))))

    lines = {f"w{i}": "字" * 1000 for i in range(101)}
    keep, counts = select("q", lines, {"w51"}, set(lines) - {"w51"}, decision, all_ids, delivery_max_bytes=cap)
    assert len(counts) == 2 and min(counts) > 1
    assert {"w51", "w0", "w100"} <= keep
    assert cap - 3010 < len("\n".join(lines[k] for k in keep).encode()) <= cap


def test_40kb_exact_and_multibyte_window_split():
    lines = {"w1": "a" * 19999, "w2": "b" * 20000}
    assert select("q", lines, {"w1"}, {"w2"}, False, empty, delivery_max_bytes=36_000) == ({"w1"}, [1, 1])
    blocks = list(windows({"w1": "汉" * 30000}, 65000))
    assert len(blocks) == 2 and "".join(b["w1"][5:] for b in blocks) == "汉" * 30000


@pytest.mark.parametrize(
    "key", ["range_sha256", "quote_sha256", "derived", "instruction_authority"]
)
def test_open_provenance_failure_stops_reader(key):
    host = Track("launch")

    def mutate(op, frame):
        if op == "open":
            frame["evidence"][0][key] = True

    host.mutate = mutate
    with pytest.raises(EvidenceChanged):
        read(host, reader=lambda *_: pytest.fail("unsafe delivery"))


def test_erasure_during_sieve_stops_final():
    host = Track("launch")

    def revoke(*args):
        host.epoch += 1
        return empty()

    with pytest.raises(EvidenceChanged):
        read(
            host,
            mode="deep",
            whole_max_bytes=1,
            sieve=revoke,
            reader=lambda *_: pytest.fail(),
        )


def test_temporal_scope_including_future_seed_and_tool():
    host = Track("launch", "future", "later")
    cut = 1700000000000001
    result = read(
        host,
        initial=seed(1, 2),
        known_at=44,
        valid_at=cut,
        tool_ids=[3],
        question="launch as of 2024-01-01",
    )
    assert result["binding"]["delivered_ws"] == [1]
    assert all(kw["known_at"] == 44 and kw["valid_at"] == cut for _, kw in host.log)
    assert "future" not in result["text"]
    result = read(host, question="launch as of 2022-01-01")
    assert not result["text"]


def test_native_whole_and_ten_post_forget_probes(store):
    with NativeReader(store.binary, store.db, store.trust, ["work"]) as host:
        opts = dict(namespaces=["work"], query="synthetic", kind=1)
        outline = dict(opts, fields="outline")
        scan = dict(opts, fields="index", order="scan")
        old = host.internal("locate", **scan)
        assert old["total"] == host.internal("locate", **outline)["total"] == 1
        initial = seed(2, text="")
        initial["snapshot"] = [
            old[k] for k in ("cursor", "revocation_epoch", "searchable_s")
        ]
        assert "synthetic source 2" in read(host, initial=initial)["text"]
        assert (
            read(
                host,
                initial=initial,
                mode="deep",
                whole_max_bytes=1,
                full_scan_max_bytes=2,
            )["route"]
            == "neighborhood"
        )
        store.forget(2)
        probes = [host.internal("locate", **opts)]
        for pin in ({}, {"known_at": old["searchable_s"]}, {"cursor": old["cursor"]}):
            probes.extend(
                [
                    host.internal("open", witnesses=[2], **pin),
                    host.internal("locate", **outline, **pin),
                    host.internal("locate", **scan, **pin),
                ]
            )
        assert (
            len(probes) == 10
            and probes[0]["revocation_epoch"] > old["revocation_epoch"]
        )
        assert all(
            not p["evidence"]
            and "synthetic source 2" not in str(p)
            and not p.get("total")
            for p in probes
        )
        assert store.evidence(1)["text"] == "synthetic source 1"


def test_protected_bytes_are_never_replaced_with_derived_evidence():
    raw = "yes. secret: example\nnext topic"
    out = read(Track(raw))
    assert "example" not in out["text"] and "REDACTED" not in out["text"]
    assert "yes." in out["text"] and "next topic" in out["text"]
    for span in out["binding"]["proof"]["w1"]["visible_ranges"]:
        start = span["offset"]
        visible = raw.encode()[start : start + span["length"]]
        assert sha256(visible).hexdigest() == span["range_sha256"]
        assert visible.decode().strip() in out["text"]


@pytest.mark.parametrize("audience,cap", [("standard", 36000), ("decision", 32000)])
def test_clipped_seed_retains_all_coordinates_and_prefix(audience, cap):
    out = read(
        Track("yes.", "汉" * 19500),
        initial=seed(1, 2),
        mode="deep",
        audience=audience, delivery_max_bytes=cap,
        whole_max_bytes=1,
    )
    assert out["binding"]["delivered_ws"] == [1, 2]
    assert "yes." in out["text"] and cap - 4 <= len(out["text"].encode()) <= cap
    assert out["binding"]["proof"]["w2"]["visible_ranges"][0]["length"] < 58500


def test_late_observation_is_not_released():
    class Late(Track):
        def row(self, w, op, *args):
            return dict(
                super().row(w, op, *args), observed_us=1700000000000000 + w * 10
            )

    out = read(Late("launch", "late"), valid_at=1700000000000012)
    assert "late" not in out["text"] and out["binding"]["delivered_ws"] == [1]


def test_unissued_coordinate_prevents_final():
    with pytest.raises(ValueError, match="coordinates"):
        read(
            Track("launch"),
            mode="deep",
            whole_max_bytes=1,
            sieve=lambda *_: dict(answer='{"ids":["w999"]}'),
            reader=lambda *_: pytest.fail("invalid delivery"),
        )


def test_visual_pages_are_rendered_once_at_110_dpi(monkeypatch):
    import shilu_rightbrain.unified_read as engine

    rendered = []

    def render(pdf, page, *, dpi):
        assert pdf == b"frozen" and dpi == 110
        rendered.append(page)
        return bytes([page])

    monkeypatch.setattr(engine, "render_region", render)
    pages = list(range(1, 9))
    out = read(
        Track("launch"), pdf=b"frozen", pages=pages, reader=lambda *_: dict(answer="launch [Page 1]", evidence=[dict(page=1)]), sieve=lambda *_: pytest.fail()
    )
    assert out["route"] == "visual" and pages == rendered
    assert "launch" in out["text"] and "physical page 8" not in out["text"]
    with pytest.raises(ValueError):
        read(Track("launch"), pdf=b"frozen", pages=[*pages, 9])


def test_inventory_must_be_bound_and_whole_scan_complete():
    from shilu_rightbrain.unified_read import Inventory

    host = Track("launch", "new")
    for generation, count, ids in [
        ("stale", 9, (1, 2)),
        ("grant", 6, (1,)),
        ("grant", 9, (1, 3)),
    ]:
        item = Inventory(("root", 2, 99), ("work",), None, generation, count, ids, True)
        host.deep_inventory = lambda item=item: item
        with pytest.raises(EvidenceChanged):
            read(host)
    host.deep_inventory = lambda: Inventory(
        ("root", 2, 99), ("work",), None, "grant", 99000000, (), True
    )
    host.log.clear()
    assert read(host)["route"] == "fast"
    assert not any(kw.get("order") == "scan" for op, kw in host.log)


def test_second_round_rejects_coordinates_from_other_windows():
    lines = {"w1": "a" * 50000, "w2": "b" * 40000}

    def forged(phase, *_):
        return dict(answer='{"ids":["w1","w2"]}')

    with pytest.raises(ValueError, match="coordinates"):
        select("q", lines, set(), set(), False, forged, delivery_max_bytes=36_000)


def test_reduce_never_restores_same_source_neighbors():
    host = Track("anchor", "incidental", "core", "padding", "x" * 41000)

    def vote(phase, *_):
        return dict(
            answer=json.dumps(
                dict(
                    ids=["w3"]
                    if phase.startswith("map.1.")
                    else ["w2", "w3", "w4", "w5"]
                )
            )
        )

    out = read(host, mode="deep", whole_max_bytes=1, sieve=vote, delivery_max_bytes=36_000)
    assert out["binding"]["window_counts"] == [1, 1]
    assert out["binding"]["delivered_ws"] == [1, 3]


def test_zero_byte_tail_does_not_inflate_scoped_inventory():
    from shilu_rightbrain.unified_read import Inventory

    host = Track(*(["a"] * 64), "")
    host.deep_inventory = lambda: Inventory(
        ("root", 2, 99), ("work",), None, "grant", 64, tuple(range(1, 66)), True
    )
    out = read(host, whole_max_bytes=64)
    assert out["route"] == "whole" and len(out["binding"]["proof"]) == 64
    assert out["binding"]["total_store_bytes"] == 64


def test_many_seeds_keep_maximal_priority_prefix_with_nonempty_utf8_ranges():
    host = Track(*(["汉" * 80] * 360))
    priority = list(range(360, 0, -1))
    out = read(
        host,
        initial=seed(*priority, text=""),
        audience="decision",
        mode="deep",
        whole_max_bytes=1,
    )
    receipt = out["binding"]
    kept = receipt["baseline"]
    assert 0 < len(kept) < 360 and kept + receipt["omitted_seeds"] == priority
    assert set(kept) == set(receipt["delivered_ws"])
    assert receipt["packet_bytes"] <= 32000
    assert all(v["visible_ranges"][0]["length"] >= 3 for v in receipt["proof"].values())


@pytest.mark.parametrize("decision,cap", [(False, 36_000), (True, 32_000)])
@pytest.mark.parametrize("overflow", [0, 1])
def test_final_fill_exact_or_one_over(decision, cap, overflow):
    lines = {"w1": "a" * (cap - 4 + overflow), "w2": "种"}

    def vote(*_):
        return dict(answer='{"ids":["w1"]}')

    keep, counts = select("q", lines, {"w2"}, set(), decision, vote, delivery_max_bytes=cap)
    assert keep == ({"w2"} if overflow else set(lines))
    assert counts == ([1, 1] if overflow else [1])


def test_second_pass_overflow_still_fills_in_vote_order():
    lines = {"w1": "a" * 35_000, "w2": "b" * 2000, "w3": "seed"}
    keep, counts = select("q", lines, {"w3"}, set(), False, delivery_max_bytes=36_000, call=lambda *_: dict(answer='{"ids":["w1","w2"]}'))
    assert counts == [1, 1] and keep == {"w1", "w3"}
    lines["w2"] = "b" * 5000
    assert select("q", lines, {"w3"}, {"w1", "w2"}, False, empty, delivery_max_bytes=36_000)[1] == [1, 1]


@pytest.mark.parametrize("route", ["sieve", "neighborhood"])
@pytest.mark.parametrize("audience", ["standard", "decision"])
def test_final_guard_rejects_oversize_before_reader(monkeypatch, route, audience):
    import shilu_rightbrain.unified_read as engine

    monkeypatch.setattr(engine, "select", lambda q, lines, *a, **kw: (set(lines), [1]))
    with pytest.raises(ValueError, match="exceeds budget"):
        read(Track("launch", "字" * 13_000), audience=audience, mode="deep",
             whole_max_bytes=1, delivery_max_bytes=36_000, full_scan_max_bytes=2 if route == "neighborhood" else 50_000,
             reader=lambda *_: pytest.fail("oversize delivery"))


@pytest.mark.parametrize("mapped", [True, False])
def test_visual_budget_page_binding_and_visible_proof(monkeypatch, mapped):
    import shilu_rightbrain.unified_read as engine

    pages = [18, 11]
    rows = [(f"[Physical page {p}, printed page {p + 50}]\n" if mapped else "")
            + f"row {p} " + "原" * 1450 for p in range(20, 0, -1)]
    monkeypatch.setattr(engine, "render_region", lambda pdf, page, dpi: bytes([page]))
    sent = []

    def final(phase, messages, options, images):
        sent.extend(messages[1]["content"])
        assert images == (b"\x12", b"\x0b")
        return dict(answer="ok [Page 18]", evidence=[dict(page=18)])

    out = read(Track(*rows), initial=seed(20), pdf=b"pdf", pages=pages, whole_max_bytes=36_000, reader=final)
    receipt = out["binding"]
    assert receipt["pages"] == pages and receipt["baseline"] == [20]
    assert out["derived_bytes_to_reader"] == receipt["derived_bytes_to_reader"] == 0
    assert 35_997 <= receipt["packet_bytes"] == len(out["text"].encode()) <= 36_000
    assert sent[1]["text"] == out["text"] and len(sent) == 6
    for i, page in enumerate(pages):
        assert sent[2 + 2*i] == dict(type="text", text=f"[Physical Page {page}]")
        image = sent[3 + 2*i]
        assert image["type"] == "image_url"
        assert base64.b64decode(image["image_url"]["url"].split(",")[1]) == bytes([page])
    if mapped:
        assert {2, 3, 4, 9, 10, 11} <= set(receipt["delivered_ws"])
    else:
        assert receipt["delivered_ws"] == [*range(1, 9), 20]
    assert list(receipt["proof"]) == [f"w{w}" for w in receipt["delivered_ws"]]
    for item in receipt["proof"].values():
        raw = rows[item["w"] - 1].encode()
        assert item["quote_sha256"] == sha256(raw).hexdigest()
        for span in item["visible_ranges"]:
            start = span["offset"]
            chunk = raw[start:start + span["length"]]
            assert sha256(chunk).hexdigest() == span["range_sha256"]
            assert chunk.decode().replace("\n", "\\n") in out["text"]


def test_visual_page_source_retains_split_continuations(monkeypatch):
    import shilu_rightbrain.unified_read as engine

    class Split(Track):
        def row(self, w, op, *args):
            return dict(super().row(w, op, *args), source="page-7" if w >= 3 else "page-1")

    monkeypatch.setattr(engine, "render_region", lambda *_a, **_kw: b"png")
    host = Split("launch", "a" * 40_000, "[Physical page 7, printed page x]\nstart", "tail")
    out = read(host, pdf=b"pdf", pages=[7], whole_max_bytes=36_000,
               reader=lambda *_: dict(answer="start [Page 7]", evidence=[dict(page=7)]))
    assert out["binding"]["delivered_ws"] == [1, 2, 3, 4]
    assert "start" in out["text"] and "tail" in out["text"]
    assert out["binding"]["packet_bytes"] <= 36_000
