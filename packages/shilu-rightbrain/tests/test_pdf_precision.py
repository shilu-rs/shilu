"""Original-page selection, structured citations and opt-in precision verification."""
import json
from io import BytesIO

import pytest
from PIL import Image

from shilu_rightbrain import pdf_grid as grid
from shilu_rightbrain.p0_exit_gate import REFUSAL, Status, audit_pages_v2
from shilu_rightbrain.region import render_region
from test_pdf_grid import NativeReader, TEXT, attach, candidate, document, service


def test_100_page_scout_keeps_both_continuation_pages():
    pdf = document(["Other results " * 8]*9 + [TEXT] + ["Other results " * 8]*90)
    plan = grid._plan(pdf, "Harbor revenue")
    assert plan.ranked[0] == 10
    hits = [2, 3, 4, 5, 6, 7, 96, 97]
    assert grid._select(plan, hits) == tuple(hits)
    assert set(hits) <= set(plan.tiles)
    anchored = grid._plan(pdf, "Harbor revenue page 11")
    assert grid._select(anchored, hits[1:]) == (11, *hits[1:])
    assert grid._select(plan, [2, True, -1, 2, 101, 96, 97])[:6] == (2, 96, 97, 10, 9, 11)
    broad = grid._select(plan, [96, 97], whole_document=True)
    assert broad[:2] == (96, 97) and len(broad) == 32
    assert any(40 <= p <= 60 for p in broad)


@pytest.mark.parametrize("ref", [
    "see Page No. 9", "Page #9", "见第9张", "第九张幻灯片", "第 9 张工作表", "第1、9张",
    "pp. 1-9", "see p9", "详见 P9", "page no. 1, 9", "slide #9", "Page No. ９",
])
def test_undeclared_page_references(ref):
    audit = audit_pages_v2(f"42 [Page 1] {ref}", [1])
    assert audit.status == Status.OUT_OF_SCOPE


@pytest.mark.parametrize("label", [
    "设备型号 P9", "Model P9", "SKU P9", "SKU: P9", "型号：P9", "第9张发票", "第9张订单",
    "P9 Pro", "设备型号 P9，参见第1张",
])
def test_business_identifier_is_not_a_page(label):
    assert audit_pages_v2(label + " [Page 1]", [1]).status == Status.VALID
    assert audit_pages_v2(label + " [Page 1] see Page No. 9", [1]).status == Status.OUT_OF_SCOPE


@pytest.mark.parametrize("evidence,status", [
    ([{"page": 1}], Status.VALID), ([{"page": 1}, {"page": 1}], Status.VALID),
    ([{"page": 9}], Status.OUT_OF_SCOPE), ([{"page": True}], Status.MALFORMED_PAGE),
    ([{"page": "1"}], Status.MALFORMED_PAGE), ([{}], Status.MALFORMED_PAGE),
    ([], Status.MISSING_CITATION), ([{"page": 2}], Status.MISSING_CITATION),
])
def test_structured_declarations(evidence, status):
    assert audit_pages_v2("42 [Page 1]", [1, 2], evidence=evidence).status == status
    assert audit_pages_v2("42", [1], evidence=[{"page": 1}]).status == Status.MISSING_CITATION


def test_precision_original_bilateral_cache_and_forget(store, tmp_path):
    pdf = document([TEXT], chart=True)
    attach(store, tmp_path, pdf)
    response = candidate(1)
    response["evidence"][0]["box"] = [25, 40, 500, 160]
    expected = render_region(pdf, 1, (.025, .04, .5, .16), dpi=300)
    width, height = Image.open(BytesIO(expected)).size
    calls, seen = [], []

    def reader(stage, *args):
        calls.append(stage)
        return dict(answer=json.dumps({"pages": [1]} if stage == "pdf.scout" else response))

    def verify(question, answer, originals, evidence):
        assert dict(originals)[1] == render_region(pdf, 1, dpi=110)
        assert evidence[0].crop_png == expected
        seen.append(question)
        return grid.Verdict.SUPPORTED if len(seen) == 1 else grid.Verdict.CONFLICT

    with NativeReader(store.binary, store.db, store.trust, ["public"]) as host, grid.GridCache(tmp_path / "cache") as cache:
        def run():
            return grid.read_pdf(host, "Harbor revenue", witness=4, pdf=pdf, reader=reader,
                                 verify=verify, cache=cache, model="test", precision_crop=True)
        first = run()
        assert first["answer"] == "742 [Page 1]"
        assert first["ms"]["crop_render"] > 0 and first["crop_pixels"] == width * height
        assert first["ms"]["wall"] >= sum(v for k, v in first["ms"].items() if k != "wall")
        assert cache.db.execute("select count(*) from entries where body=?", (expected,)).fetchone() == (1,)
        assert expected[:50] in cache.path.read_bytes()
        second = run()
        assert second["answer"] == REFUSAL and "crop" in second["hits"]
        assert second["ms"]["crop_render"] == second["crop_pixels"] == 0
        assert second["crop_delivered_pixels"] == width * height
        store.forget(4)
        out = run()
        assert out["epoch"] == 1 and out["answer"] == REFUSAL and out["crop_pixels"] == 0
        assert len(seen) == 2 and calls == ["pdf.scout", "pdf.reader"]
        assert cache.db.execute("pragma secure_delete").fetchone() == (1,)
        assert not cache.db.execute("select * from entries").fetchall()
        assert list(cache.path.parent.iterdir()) == [cache.path]
        assert expected[:50] not in cache.path.read_bytes() and b"742 [Page" not in cache.path.read_bytes()
        print("precision timing", first["ms"], "pixels", first["crop_pixels"])


def test_revoked_while_rendering_does_not_reach_verifier(service, store, monkeypatch):
    run, cache, _ = service
    def revoke(*args, **kwargs):
        png = render_region(*args, **kwargs)
        if kwargs["dpi"] == 300:
            store.forget(4)
        return png
    monkeypatch.setattr(grid, "render_region", revoke)
    out = run(precision_crop=True, verify=lambda *_: pytest.fail("stale crop"))
    assert out["answer"] == REFUSAL and out["epoch"] == 1
    assert not cache.db.execute("select * from entries").fetchall()


def test_invalid_structured_page_never_renders_crop(service, monkeypatch):
    run, _, transport = service
    transport.response["evidence"][0]["page"] = 18
    def render(*args, **kwargs):
        assert kwargs["dpi"] != 300
        return render_region(*args, **kwargs)
    monkeypatch.setattr(grid, "render_region", render)
    assert run(precision_crop=True, verify=lambda *_: pytest.fail("bad declaration"))["answer"] == REFUSAL


def test_scout_tail_reaches_reader_with_partial_bad_suggestions(store, tmp_path):
    pdf = document(["Other results " * 8]*9 + [TEXT] + ["Other results " * 8]*90)
    attach(store, tmp_path, pdf)
    hits = [2, 3, 4, 5, 6, 7, 96, 97]

    def reader(stage, messages, options, images):
        if stage == "pdf.scout":
            assert len(images) in (4, 3)
            return dict(answer=json.dumps({"pages": [False, 999, *hits]}))
        labels = [item["text"] for item in messages[1]["content"][1:] if item["type"] == "text"]
        assert labels == [f"[Physical Page {page}]" for page in (2, 96, 3, 97, 4, 5, 6, 7)]
        return dict(answer=json.dumps({"answer": REFUSAL}))

    with NativeReader(store.binary, store.db, store.trust, ["public"]) as host, grid.GridCache() as cache:
        out = grid.read_pdf(host, "Harbor revenue", witness=4, pdf=pdf, reader=reader, verify=lambda *_: pytest.fail(),
                            cache=cache, model="test")
        assert set(out["pages"]) == set(hits) and out["answer"] == REFUSAL
        assert out["inspected_pages"] == tuple(range(1, 101))


@pytest.mark.parametrize("full,crop,verdict", [
    ([], ["Revenue: 742"], grid.Verdict.SUPPORTED),
    (["Revenue: 742"], [], grid.Verdict.UNSUPPORTED),
    (["Revenue: 750"], ["Revenue: 742"], grid.Verdict.CONFLICT),
    (["Revenue: 742"], ["Revenue: 750"], grid.Verdict.CONFLICT),
    ([], ["Profit: 742"], grid.Verdict.UNSUPPORTED),
])
def test_bilateral_field_verification(full, crop, verdict):
    verify = grid.field_verifier(lambda image: {b"full": full, b"crop": crop}[image])
    observation = grid.Observation(1, (0, 0, 100, 100), "Revenue: 742", crop_png=b"crop")
    assert verify("Revenue", "742 [Page 1]", ((1, b"full"),), (observation,)) == verdict


def test_crop_cache_hit_still_checks_live_epoch(service, store, monkeypatch):
    run, cache, _ = service
    assert run(precision_crop=True)["answer"] != REFUSAL
    old = cache.get
    def get(pin, kind, key):
        body = old(pin, kind, key)
        if kind == "crop":
            assert body is not None
            store.forget(4)
        return body
    monkeypatch.setattr(cache, "get", get)
    result = run(precision_crop=True, verify=lambda *_: pytest.fail("cached after revocation"))
    assert result["answer"] == REFUSAL and result["epoch"] == 1
    assert not cache.db.execute("select * from entries").fetchall()
