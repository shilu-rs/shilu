"""Native PDF reads over disposable stores. No model service or embedding backend."""
import json
import re
import sqlite3
from contextlib import closing
from hashlib import sha256
from io import BytesIO
from time import sleep

import pymupdf
import pytest
from PIL import Image

from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.p0_exit_gate import REFUSAL, Status, audit_pages_v2
from shilu_rightbrain.pdf_grid import GridCache, Verdict, read_pdf, _plan


def document(lines, chart=False):
    with pymupdf.open() as doc:
        for text in lines:
            page = doc.new_page(width=480, height=320)
            page.insert_textbox((20, 20, 460, 300), text)
            if chart:
                for i in range(12):
                    page.draw_rect((30*i, 180, 30*i+10, 210+i), fill=(0, 0, 1))
        return doc.tobytes(expand=255, ascii=True)


TEXT = "Harbor revenue 742 units. " + "Quarterly business performance. " * 4


@pytest.mark.parametrize("lines,chart,question,scout", [
    ([TEXT], False, "Harbor revenue", False),
    ([TEXT]*3, False, "Harbor revenue", False),
    ([TEXT]*18, False, "Harbor revenue", True),
    (["", "Revenue"], False, "Revenue", True),
    ([TEXT]*2, True, "Harbor revenue", True),
    ([TEXT]*2, False, "Unlisted milestone", True),
])
def test_demand(lines, chart, question, scout):
    plan = _plan(document(lines, chart), question)
    assert bool(plan.tiles) is scout


@pytest.mark.parametrize("bad", [
    "42 [Page 1] see slide 42", "42 [Page 1] 见第1、42页", "42 [Page 1] 第42张幻灯片",
    "42 [Page 1] pages 1, 42", "42 [Page 1] 见第1、42 页", "42 [Page 1] slides 1/42", "42 [Page 1] 第四十二页", "42 [Page 1] [Page -1]",
    "42 [Page 1] 见第1到3页", "42 [Page 1] [Pa\u200bge ?]", "42 [Page 1] [Slide ?]",
    "42 [Page 1] [Page 2.0]", "42 [Page 1] [Page 0]", "42", "42 [Page 2]",
])
def test_whitelist(bad):
    assert audit_pages_v2(bad, (1, 3)).status not in (Status.VALID, Status.REFUSAL)


@pytest.mark.parametrize("good", ["第42页签", "合计42页", "第42步", "第42版草案", "见第1、3页"])
def test_numeric_business_controls(good):
    assert audit_pages_v2("42 [Page 1] " + good, [1, 3]).status == Status.VALID


def attach(store, tmp_path, pdf):
    path = tmp_path / "original.pdf"
    path.write_bytes(pdf)
    out = store.run("import", str(path), "--namespace", "public")
    store.tags[4] = out.split("logical=")[1].strip()
    path.unlink()
    assert store.evidence(4)["quote_sha256"] == sha256(pdf[:4096]).hexdigest()


def candidate(page=17, value="742"):
    return dict(answer=f"{value} [Page {page}]", conflict=False,
                evidence=[dict(page=page, box=[0, 0, 1000, 500], observation="Harbor revenue 742 units")])


class Transport:
    def __init__(self):
        self.calls = []
        self.response = candidate()

    def __call__(self, phase, messages, options, images):
        self.calls.append(phase)
        if phase == "pdf.scout":
            assert len(images) == 2
            assert all(Image.open(BytesIO(im)).size == (1024, 1024) for im in images)
            return dict(answer='{"pages":[17]}')
        assert phase == "pdf.reader"
        assert 1 <= len(images) <= 8 and Image.open(BytesIO(images[0])).width == 734
        assert "Physical Page 17" in str(messages[1]["content"][0:2])
        return dict(answer=json.dumps(self.response))


def check(question, answer, originals, evidence):
    assert originals and evidence and evidence[0].page in dict(originals)
    return Verdict.SUPPORTED if answer == "742 [Page 17]" else Verdict.UNSUPPORTED


@pytest.fixture
def service(store, tmp_path):
    pdf = document(["Other business results " * 6]*16 + [TEXT])
    attach(store, tmp_path, pdf)
    transport = Transport()
    with NativeReader(store.binary, store.db, store.trust, ["public"]) as host:
        with GridCache(tmp_path / "grid") as cache:
            def run(**kwargs):
                return read_pdf(host, kwargs.pop("question", "Harbor revenue"), witness=4,
                                pdf=kwargs.pop("pdf", pdf), reader=kwargs.pop("reader", transport),
                                verify=kwargs.pop("verify", check), cache=cache, model="test", **kwargs)
            yield run, cache, transport


def test_live_purge_and_zero_vectors(service, store, tmp_path):
    run, cache, transport = service
    before = store.db.read_bytes()
    first = run()
    assert first["answer"] == "742 [Page 17]" and first["epoch"] == 0
    assert run()["hits"] == ["scout", "visual", "reader"]
    assert transport.calls == ["pdf.scout", "pdf.reader"]
    assert store.db.read_bytes() == before
    with closing(sqlite3.connect(store.db.as_uri() + "?mode=ro", uri=True)) as db:
        assert not db.execute("SELECT name FROM sqlite_master WHERE lower(name) LIKE '%vec%'").fetchall()
    assert not list(tmp_path.rglob("*.vec"))
    keys = cache.db.execute("select k from entries").fetchall()
    assert len(keys) == 3 and all(re.fullmatch("[a-f0-9]{64}", key) for key, in keys)
    assert b"742 [Page" in cache.path.read_bytes() and b"iVBORw0KGgo" in cache.path.read_bytes()
    store.forget(4)
    out = run()
    assert out["answer"] == REFUSAL and out["epoch"] == 1 and not out["pages"]
    assert len(transport.calls) == 2 and not cache.db.execute("select * from entries").fetchall()
    assert b"Harbor revenue" not in cache.path.read_bytes()
    assert b"742 [Page" not in cache.path.read_bytes() and b"iVBORw0KGgo" not in cache.path.read_bytes()
    assert [cache.path] == list(cache.path.parent.iterdir())


@pytest.mark.parametrize("answer", ["742 [Page 18]", "742 [Page 09]", "742", "742 [Page 17] 见第18页"])
def test_gate_even_on_authenticated_cache_hit(service, answer, monkeypatch):
    run, cache, transport = service
    assert run()["answer"] != REFUSAL
    old = cache.get
    def poison(pin, kind, key):
        if kind == "reader":
            return json.dumps(dict(candidate(), answer=answer)).encode()
        return old(pin, kind, key)
    monkeypatch.setattr(cache, "get", poison)
    out = run()
    assert "reader" in out["hits"] and out["answer"] == REFUSAL
    assert len(transport.calls) == 2 and "742" not in str({k:v for k,v in out.items() if k != "ms"})


@pytest.mark.parametrize("mutation", [
    dict(conflict=True), dict(evidence=[]), dict(answer="888 [Page 17]"),
    dict(evidence=[dict(page=17, box=[0, 800, 1000, 999], observation="invisible")]),
    dict(evidence=[dict(page=True, box=[0, 0, 1000, 999], observation="wrong")]),
])
def test_unverified(service, mutation):
    run, _, transport = service
    transport.response.update(mutation)
    assert run()["answer"] == REFUSAL


def test_reverify_cached_evidence(service):
    run, _, _ = service
    assert run()["answer"] != REFUSAL
    for result in (Verdict.CONFLICT, Verdict.UNSUPPORTED, True, "supported", None):
        assert run(verify=lambda *_: result)["answer"] == REFUSAL


def test_substitution(service):
    run, _, transport = service
    assert run(pdf=document([TEXT]))["answer"] == REFUSAL
    assert not transport.calls


@pytest.mark.parametrize("phase", ["pdf.scout", "pdf.reader", "verify"])
def test_revocation_during_request(service, store, phase):
    run, cache, transport = service
    def invoke(stage, *args):
        if stage == phase:
            store.forget(4)
        return transport(stage, *args)
    def verify(*args):
        if phase == "verify":
            store.forget(4)
        return check(*args)
    assert run(reader=invoke, verify=verify)["answer"] == REFUSAL
    assert not cache.db.execute("select * from entries").fetchall()
    assert "pdf.reader" not in transport.calls or phase != "pdf.scout"


def test_real_time_includes_retry_and_gate(service):
    run, _, transport = service
    attempts = []
    def flaky(*args):
        if not attempts:
            attempts.append(1)
            sleep(.02)
            raise TimeoutError()
        return transport(*args)
    def verify(*args):
        sleep(.02)
        return check(*args)
    out = run(reader=flaky, verify=verify)
    t = out["ms"]
    print("PDF read with injected retry (ms)", json.dumps(t, sort_keys=True))
    assert out["answer"] != REFUSAL and out["retries"] == 1
    assert t["retry"] >= 19 and t["gate"] >= 19 and t["preprocess"] > 0 and t["render"] > 0
    assert t["wall"] >= sum(v for k, v in t.items() if k != "wall")


@pytest.mark.parametrize("text", ["Not answerable.", " NOT  ANSWERABLE ", "not answerable。"])
def test_normalized_explicit_abstention(text):
    assert audit_pages_v2(text, []).status == Status.REFUSAL
    assert audit_pages_v2(text + " guess 42", []).status == Status.MISSING_CITATION


def test_tampered_disk_entries_never_authorize_release(service):
    run, cache, transport = service
    assert run()["answer"] != REFUSAL
    with cache.db:
        cache.db.execute("update entries set body=?", (json.dumps(candidate(value="888")).encode(),))
    out = run()
    assert out["hits"] == [] and out["answer"] == "742 [Page 17]"
    assert len(transport.calls) == 4


def test_cache_fences_across_connections_and_rollback(tmp_path):
    from shilu_rightbrain._query_session import EvidenceChanged

    pin = ("a"*64, 1)
    newer = (pin[0], 2)
    with GridCache(tmp_path / "cache") as old, GridCache(tmp_path / "cache") as other:
        old.reconcile(pin)
        old.put(pin, "reader", "private", b"sensitive")
        assert old.get(pin, "reader", "private") == b"sensitive"
        other.reconcile(newer)
        assert b"sensitive" not in other.path.read_bytes()
        with pytest.raises(EvidenceChanged):
            old.put(pin, "reader", "private", b"sensitive")
        with pytest.raises(EvidenceChanged):
            old.reconcile(pin)
        with pytest.raises(EvidenceChanged):
            other.reconcile(("b"*64, 2))


def test_in_memory_purge_and_cheap_direct_read(store, tmp_path):
    pdf = document([TEXT])
    attach(store, tmp_path, pdf)
    calls = []
    def reader(stage, *args):
        calls.append(stage)
        return dict(answer=json.dumps(candidate(1)))
    with NativeReader(store.binary, store.db, store.trust, ["public"]) as host, GridCache() as cache:
        def run():
            return read_pdf(host, "Harbor revenue", witness=4, pdf=pdf, reader=reader,
                            verify=lambda *_: Verdict.SUPPORTED, cache=cache, model="test")
        assert run()["answer"] == "742 [Page 1]"
        assert run()["hits"] == ["visual", "reader"]
        assert calls == ["pdf.reader"]
        assert b"742 [Page" in cache.db.serialize()
        store.forget(4)
        assert run()["answer"] == REFUSAL and calls == ["pdf.reader"]
        assert b"742 [Page" not in cache.db.serialize()


def test_split_tail_substitution(service):
    run, _, transport = service
    pdf = document(["Other business results " * 6]*16 + [TEXT])
    assert run(pdf=pdf[:-1]+b"!")["answer"] == REFUSAL
    assert not transport.calls


@pytest.mark.parametrize("answer", ["no citation", "wrong [Page 2]", "wrong [page 1]"])
def test_read_first_cannot_skip_visual_gate(answer):
    from test_agentic import NOW, PNG, Host, seed
    from shilu_rightbrain.read_first import read_full

    result = read_full(Host(), reader=("inspect", "q"), namespaces=["work"], now=NOW,
                       seed=seed(text="physical page 1", images=(PNG,), pages=[1]),
                       call=lambda *_: dict(answer=answer), pdf=b"doc", page_count=2, render=lambda *_, **kw: PNG)
    assert result["answer"] == REFUSAL
