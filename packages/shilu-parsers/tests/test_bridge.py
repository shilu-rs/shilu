"""Native/derived separation and compatibility for the local parser bridge."""
import io
import json
import os
import shutil
import subprocess
import zipfile

import pytest

from shilu_parsers import ingest, parse_pptx
from test_parsers import _pptx_bytes, CountingOcr


def test_blank_deck_has_no_native_evidence(tmp_path):
    path = tmp_path / "blank.pptx"
    with zipfile.ZipFile(path, "w") as z:
        for n in [1, 2]:
            z.writestr(f"ppt/slides/slide{n}.xml", "<sld/>")
    with path.open("rb") as stream:
        assert not ingest(stream, path.name, domain_id="owner").native


@pytest.fixture
def deck():
    data = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(_pptx_bytes())) as src, zipfile.ZipFile(data, "w") as out:
        for name in src.namelist():
            raw = src.read(name)
            if name.endswith("slide1.xml"):
                raw = raw[:raw.index(b"</a:tr>")] + b"</a:tr>" + raw[raw.index(b"</a:tbl>"):]
            if name.endswith("slide2.xml"):
                raw = raw.replace(b"</p:spTree>", b'<a:blip r:embed="rIdImg"/>' * 2 + b"</p:spTree>")
            if name.endswith("chart1.xml"):
                raw = raw.replace(b'<c:pt idx="0">', b'<c:pt idx="10"><c:v>LAST</c:v></c:pt><c:pt idx="2">')
            out.writestr(name, raw)
    backend = CountingOcr()
    result = parse_pptx(data.getvalue(), ocr_backend=backend)
    assert backend.calls == 1
    return result.blocks


def test_one_row(deck):
    assert any(b.block_type == "table_row" and "Score" in b.text for b in deck)


def test_chart_index(deck):
    assert any("Q1, LAST" in b.text and "42, LAST" in b.text for b in deck)


def test_each_image_reference(deck):
    assert [b.slide_number for b in deck if b.block_type == "image_ocr"] == [1, 2, 2]


@pytest.fixture
def store(tmp_path):
    binary = os.getenv("SHILU_TEST_BINARY")
    if not binary:
        pytest.skip("set SHILU_TEST_BINARY for the Rust integration suite")
    root = tmp_path.resolve()
    docs = root / "docs"
    docs.mkdir()
    (root / ".shilu").mkdir()
    env = dict(os.environ, HOME=str(root), USERPROFILE=str(root))
    def run(*args, payload=None, fail=False):
        p = subprocess.run([binary, "--db", root / ".shilu/canonical.db", "--trust", root / ".shilu/trust", *map(str, args)], input=json.dumps(payload), env=env,
                           cwd=root, capture_output=True, text=True, timeout=50)
        assert bool(p.returncode) == fail, (p.stderr, p.stdout)
        return json.loads(p.stdout) if p.stdout.startswith("{") else p.stdout
    run("init")
    def sync():
        result = run("sync", "--json", "--dir", docs)["sync"]["namespaces"]["file"]
        assert not result["errors"], result
        return result
    def find(text="CITRUS"):
        return run("locate", text)["evidence"]
    def erase(w, logical=False, fail=False):
        row = run("export", payload=dict(op="visibility", witnesses=[w]))["rows"][0]
        args = ("forget", "--format", "json", *(("--logical", row["logical"]) if logical else ("--witness", w)))
        digest = run(*args)["plan"]
        result = run(*args, "--expected", digest, fail=fail)
        if fail:
            assert "projections_purged" not in result
        else:
            assert result["projections_purged"]
        return result
    return docs, run, sync, find, erase, env


@pytest.mark.parametrize("case", ["rename", "atomic", "copy", "erased"])
def test_identity(store, case):
    docs, run, sync, find, erase, _ = store
    a, b = docs / "a.csv", docs / "b.csv"
    a.write_text("CITRUS,900\n")
    sync()
    old, = find()
    if case == "copy":
        shutil.copyfile(a, docs / "c.csv").rename(b)
        sync()
        ids = {e["source"] for e in run("collect", "CITRUS")["evidence"]}
        assert len(ids) == 2
        erase(old["w"], logical=True)
        sync()
        assert {e["source"] for e in find()} == ids - {old["source"]}
        return
    if case == "erased":
        erase(old["w"])
    if case == "atomic":
        b.write_text("CITRUS,901\n")
        b.replace(a)
    else:
        a.rename(b)
    sync()
    if case == "erased":
        assert not find()
    else:
        assert {e["source"] for e in find()} == {old["source"]}
        if case == "atomic":
            assert find("901")[0]["revision"] > old["revision"]
    assert sync()["imported"] == 0


def test_without_plugin(store):
    docs, run, sync, find, erase, env = store
    env["PATH"] = str(docs)
    (docs / "a.csv").write_text("CITRUS,123\n")
    (docs / "b.md").write_text("LEMON")
    assert sync()["parser_gaps"]["csv:missing_parser"] == 1
    erase(find("LEMON")[0]["w"])
    assert not find("LEMON")


@pytest.mark.parametrize("logical", [False, True])
def test_persistent_withdrawal(store, logical):
    from shilu_parsers import OcrCache, VisualPageSlot
    from PIL import Image, ImageDraw, ImageFont
    pytest.importorskip("Vision")
    docs, run, sync, find, erase, env = store
    image = Image.new("RGB", (900, 200), "white")
    ImageDraw.Draw(image).text((30, 40), "CITRUS", fill="black", font=ImageFont.truetype("Helvetica.ttc", 80))
    path = docs / "a.png"
    image.save(path)
    sync()
    hit, = find()
    assert hit["kind"] == 2 and hit["derived"] and hit["instruction_authority"] == "none"
    cache, = (docs.parent / ".shilu").glob("*.parsers-*/pages.db")
    key = str(hit["revision"])
    slots = VisualPageSlot(cache)
    assert slots.search_visual_pages([1]*64, doc_source=key)
    assert b"CITRUS" in cache.read_bytes()
    original = env["PATH"]
    env["PATH"] = str(docs)
    erase(hit["w"], logical, fail=True)
    assert find()
    env["PATH"] = original
    erase(hit["w"], logical)
    OcrCache(cache).verify_purged([key])
    VisualPageSlot(cache).verify_epoch(0, purged=[key])
    assert b"CITRUS" not in cache.read_bytes()
    path.rename(docs / "b.png")
    sync()
    assert not find()


def test_repagination_and_reversion(store):
    pdf = pytest.importorskip("pymupdf")
    docs, run, sync, find, erase, _ = store
    path = docs / "pages.pdf"
    def content(lines):
        with pdf.open() as doc:
            for line in lines:
                doc.new_page().insert_text((40, 60), line)
            return doc.tobytes()
    first, second = content(["ABC", "DEF"]), content(["AB", "CDEF"])
    previous = None
    for raw, term in [(first, "ABC"), (second, "CDEF"), (first, "ABC")]:
        path.write_bytes(raw)
        assert sync()["imported"] == 1
        assert sync()["unchanged"] == 1
        hits = run("collect", term)["evidence"]
        latest = max(hits, key=lambda h: h["revision"])
        row, = run("export", payload=dict(op="visibility", witnesses=[latest["w"]]))["rows"]
        assert row["parent_r"] == previous
        previous = row["r"]
    result = erase(latest["w"], logical=True)
    assert len(result["erased_witness_ids"]) == 6
    path.rename(docs / "new.pdf")
    sync()
    assert not find("ABC") and not find("CDEF")
    assert "PASS" in run("verify")


@pytest.mark.skipif(os.name != "posix", reason="POSIX process fixtures")
@pytest.mark.parametrize("mode", ["crash", "protocol", "timeout"])
def test_parser_failure_and_foreground_read(store, mode):
    from concurrent.futures import ThreadPoolExecutor
    import time

    docs, run, sync, find, erase, env = store
    (docs / "ok.md").write_text("CITRUS")
    sync()
    (docs / "invalid.pdf").write_bytes(b"%PDF")
    stub = docs.parent / "shilu-parsers"
    env["PATH"] = str(docs.parent)
    stub.write_text("#!/bin/sh\n" + {"crash": "exit 4", "protocol": "echo bad",
                                      "timeout": "/usr/bin/touch started; /bin/sleep 60"}[mode])
    stub.chmod(0o700)
    with ThreadPoolExecutor() as pool:
        start = time.monotonic()
        job = pool.submit(sync)
        if mode == "timeout":
            while not (docs.parent / "started").exists() and time.monotonic() - start < 3:
                time.sleep(.02)
            assert (docs.parent / "started").exists()
            assert find() and time.monotonic() - start < 4
        assert job.result()["parser_gaps"][f"pdf:parser_{mode}"] == 1
        assert time.monotonic() - start < 41


def test_missing_vision_is_a_gap(monkeypatch, tmp_path):
    from shilu_parsers import bridge, Engines
    from PIL import Image
    monkeypatch.setattr(bridge, "engines", lambda _: Engines())
    path = tmp_path / "scan.png"
    Image.new("RGB", (120, 120), "white").save(path)
    with path.open("rb") as stream:
        reply = bridge.parse(stream, ".png")
    assert not reply["blocks"] and "ocr_unavailable" in reply["gaps"]


def test_move_and_replace_with_copy_in_same_scan(store):
    docs, run, sync, find, erase, _ = store
    a, b = docs / "a.csv", docs / "z.csv"
    a.write_text("CITRUS,900\n")
    sync()
    original, = find()
    a.rename(b)
    shutil.copyfile(b, a)
    sync()
    erase(original["w"], logical=True)
    sync()
    copy, = find()
    assert copy["source"] != original["source"]
    a.write_text("REPLACEMENT,902\n")
    sync()
    assert find("REPLACEMENT")[0]["source"] == copy["source"]


def test_purge_rejects_residual_visual_row(tmp_path):
    from contextlib import closing
    import sqlite3
    from shilu_parsers.bridge import project
    from shilu_parsers import VisualPageSlot

    db = tmp_path / "pages.db"
    slots = VisualPageSlot(db)
    slots.add_page("1", 1, b"page", [1], "image")
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("""CREATE TRIGGER keep BEFORE DELETE ON visual_slots
                        BEGIN SELECT RAISE(IGNORE); END""")
    with pytest.raises(RuntimeError, match="readback"):
        project(db, "purge", [1])


def test_blank_public_deck_cannot_create_an_import():
    from shilu_parsers.pptx_parser import to_jsonl

    raw = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(_pptx_bytes())) as src, zipfile.ZipFile(raw, "w") as out:
        for part in src.namelist():
            if part.startswith("ppt/slides/_rels/"):
                continue
            out.writestr(part, b"<sld/>" if part.startswith("ppt/slides/") else src.read(part))
    assert not to_jsonl(parse_pptx(raw.getvalue()))


def test_failed_projection_preflight_keeps_parser_cache_live(store):
    from shilu_parsers import OcrCache, VisualPageSlot
    docs, run, sync, find, erase, _ = store
    (docs / "a.md").write_text("CITRUS")
    sync()
    hit, = find()
    key = str(hit["revision"])
    root = docs.parent / ".shilu"
    sid = run("export", payload={"op": "diagnostics"})["store_id"]
    cache = root / ("canonical.db.parsers-" + sid) / "pages.db"
    cache.parent.mkdir(exist_ok=True)
    ocr, visual = OcrCache(cache), VisualPageSlot(cache)
    ocr.put(key, "page", "CITRUS")
    visual.add_page(key, 1, b"page", [1], "image")
    vector = root / "canonical.db.read/vector"
    vector.mkdir()
    manifest = vector / "manifest"
    manifest.write_text(json.dumps(dict(version=4, store=[42]*32, seq=1, epoch=0)))
    erase(hit["w"], fail=True)
    assert not (root / "trust/intent").exists()
    assert ocr.get(key, "page") == "CITRUS"
    assert visual.search_visual_pages([1], doc_source=key)
    ocr.put(key, "second", "still live")
    manifest.unlink()
    vector.rmdir()
    erase(hit["w"])
    ocr.verify_purged([key])
    visual.verify_epoch(0, purged=[key])


@pytest.mark.skipif(os.name != "posix", reason="POSIX process fixture")
def test_parser_crash_replays_withdrawal_from_intent(store):
    from shilu_parsers import OcrCache
    docs, run, sync, find, erase, env = store
    (docs / "b.md").write_text("CITRUS")
    sync()
    hit, = find()
    root = docs.parent / ".shilu"
    sid = run("export", payload={"op": "diagnostics"})["store_id"]
    cache = root / ("canonical.db.parsers-" + sid) / "pages.db"
    cache.parent.mkdir(exist_ok=True)
    key = str(hit["revision"])
    OcrCache(cache).put(key, "page", "CITRUS")
    stub = docs.parent / "shilu-parsers"
    stub.write_text("#!/bin/sh\nexit 1\n")
    stub.chmod(0o700)
    original = env["PATH"]
    env["PATH"] = str(docs.parent)
    erase(hit["w"], fail=True)
    assert (root / "trust/intent").is_file()
    env["PATH"] = original
    vector = root / "canonical.db.read/vector"
    vector.mkdir()
    manifest = vector / "manifest"
    foreign = json.dumps(dict(version=4, store=[42]*32, seq=1, epoch=0))
    manifest.write_text(foreign)
    run("index", "--recover", fail=True)
    assert (root / "trust/intent").exists() and manifest.read_text() == foreign
    assert OcrCache(cache).get(key, "page") == "CITRUS"
    manifest.unlink()
    vector.rmdir()
    run("index", "--recover")
    OcrCache(cache).verify_purged([key])
    assert not (root / "trust/intent").exists() and not find()
