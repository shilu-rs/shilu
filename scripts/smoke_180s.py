#!/usr/bin/env python3
"""Offline end-to-end acceptance smoke for the Stage 3 CLI and Apple Vision bridge."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import hashlib
import shutil
import venv
import zipfile

from bare_mcp_acceptance import Room

HERE = pathlib.Path(__file__).resolve().parents[1]


def install(root):
    """Build the exported public package in scratch, with local dependencies only."""
    package = root / "package"
    shutil.copytree(HERE / "packages/shilu-parsers", package,
                    ignore=shutil.ignore_patterns("build", "*.egg-info", "__pycache__", ".pytest_cache"))
    venv.EnvBuilder(system_site_packages=True).create(root / "venv")
    tools = root / "venv/bin"
    subprocess.run([sys.executable, "-m", "pip", "--python", tools / "python", "install",
                    "--no-index", "--ignore-installed", "--no-deps", "--no-build-isolation",
                    "--no-cache-dir", "--quiet", package], cwd=root, check=True, timeout=45)
    return tools


def documents(root):
    import pymupdf
    from openpyxl import Workbook
    from pptx import Presentation
    from PIL import Image, ImageDraw, ImageFont

    docs = root / "documents"
    docs.mkdir()
    font = ImageFont.truetype("Helvetica.ttc", 64)
    for name in ("CITRUS", "ORCHARD"):
        image = Image.new("RGB", (660, 130), "white")
        ImageDraw.Draw(image).text((40, 25), name, font=font, fill="black")
        image.save((docs if name == "CITRUS" else root) / (name + ".png"))
    with pymupdf.open() as doc:
        doc.new_page().insert_text((40, 55), "NATIVEPINE")
        page = doc.new_page(width=330, height=65)
        page.insert_image(page.rect, filename=str(root / "ORCHARD.png"))
        doc.save(docs / "mixed.pdf")
    deck = Presentation()
    deck.slides.add_slide(deck.slide_layouts[0]).shapes.title.text = "DECKFIR"
    deck.save(docs / "pitch.pptx")
    book = Workbook()
    book.active.append(["GRIDPEAR", 119])
    book.save(docs / "grid.xlsx")
    (docs / "report.csv").write_text("BERRYCSV,3\n")
    (docs / "report.tsv").write_text("PLUMTSV\t7\n")
    with zipfile.ZipFile(docs / "summary.docx", "w") as doc:
        doc.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        doc.writestr("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        doc.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>WORDCEDAR</w:t></w:r></w:p></w:body></w:document>')
    return docs


def check_documents(room, docs, tools):
    def call(*args, payload=None):
        return json.loads(room.command(*map(str, args), data=json.dumps(payload)))

    result = call("sync", "--json", "--dir", docs)
    counts = result["sync"]["namespaces"]["file"]
    assert result["extensions"]["parsers"] and counts["imported"] == 7, counts
    assert counts["parser_gaps"] == {} and counts["errors"] == 0, counts
    hits = {}
    for term in ("NATIVEPINE", "ORCHARD", "CITRUS", "DECKFIR", "GRIDPEAR", "BERRYCSV", "PLUMTSV", "WORDCEDAR"):
        hit, = call("locate", term)["evidence"]
        opened, = call("open", hit["w"])["evidence"]
        assert term in opened["text"] and hit["quote_sha256"] == hashlib.sha256(opened["text"].encode()).hexdigest()
        ocr = term in {"ORCHARD", "CITRUS"}
        assert opened["kind"] == (2 if ocr else 1) and opened["derived"] == ocr
        assert opened["instruction_authority"] == "none"
        hits[term] = hit
    native, scan = hits["NATIVEPINE"], hits["ORCHARD"]
    assert native["revision"] == scan["revision"]
    # A physical page must be recoverable from the pinned source, including an OCR-only page.
    subprocess.run([tools / "python", "-I", "-c", """
import hashlib, sys
from shilu_parsers import open_png, OcrCache, VisualPageSlot
from pathlib import Path
path = Path("mixed.pdf")
cache, = (path.resolve().parents[1]/"home/.shilu").glob("*.parsers-*/pages.db")
slot, = VisualPageSlot(cache).search_visual_pages_rich([1]*64, doc_source=sys.argv[1])
assert slot.page_num == 2
with path.open("rb") as stream:
    raw = open_png(stream, page=slot.page_num, expected=sys.argv[2])
assert hashlib.sha256(raw).hexdigest() == slot.page_sha256
assert OcrCache(cache).get(sys.argv[1], "apple-vision/"+slot.page_sha256) == sys.argv[3]
""", str(scan["revision"]), hashlib.sha256((docs / "mixed.pdf").read_bytes()).hexdigest(),
                    scan["text"]], cwd=docs, check=True, timeout=10)
    for term, hit in hits.items():
        if term == "ORCHARD":
            continue
        row, = call("export", payload={"op":"visibility", "witnesses":[hit["w"]]})["rows"]
        selector = ("--witness", hit["w"]) if term == "NATIVEPINE" else ("--logical", row["logical"])
        args = ("forget", "--format", "json", *selector)
        preview = call(*args)
        receipt = call(*args, "--expected", preview["plan"])
        assert receipt["projections_purged"] and hit["w"] in receipt["erased_witness_ids"]
        if term == "NATIVEPINE":
            assert scan["w"] in receipt["erased_witness_ids"]
    for path in docs.iterdir():
        path.rename(path.with_stem("renamed-" + path.stem))
    result = call("sync", "--json")["sync"]["namespaces"]["file"]
    assert not result["imported"] and not result["errors"] and not result["parser_gaps"], result
    for term, hit in hits.items():
        assert not call("locate", term)["evidence"]
        assert not call("open", hit["w"])["evidence"]
    assert "PASS" in room.command("verify")


def run(binary: str) -> float:
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="shilu-track-c-") as temp:
        root = pathlib.Path(temp).resolve()
        tools = install(root)
        home = root / "home"
        db, trust = home / ".shilu/canonical.db", home / ".shilu/trust"
        vault = root / "vault"
        vault.mkdir()
        (vault / "note.md").write_text("---\ntags: [alpha, beta]\naliases: [A]\ndate: 2026-12-22\n---\nDecision: import the first-minute asset\nPreference: deterministic parsing\nSee [[other-note]].\n", encoding="utf-8")
        (vault / "other-note.md").write_text("# Linked evidence\n", encoding="utf-8")
        decisions = root / "DECISIONS.md"
        decisions.write_text("| id | decision | append-only | supersedes | date |\n|---|---|---|---|---|\n| D-SMOKE | keep evidence local | yes | | 2026-12-22 |\n", encoding="utf-8")
        session = root / "session.jsonl"
        session.write_text(json.dumps({"timestamp": "2026-12-22T01:02:03Z", "role": "user", "content": "synthetic session <private>omit</private> token=secret"}) + "\n", encoding="utf-8")
        for profile in (".claude", ".codex", ".cursor", ".config/opencode"):
            (home / profile).mkdir(parents=True)
        room = Room(home, pathlib.Path(binary).resolve(strict=True))
        room.env["PATH"] = str(tools) + os.pathsep + os.defpath
        def cli(*args, input_text=None):
            return room.command(*args, allow="file,clip,obsidian,session,decisions", data=input_text or "")
        result = json.loads(room.run([room.binary, "--db", db, "--trust", trust, "onboard",
                                     "--json", "--no-schedule", "--source", f"obsidian:{vault}",
                                     "--source", f"cursor:{session}", "--source", f"markdown:{decisions}"]))
        counts = result["sync"]["namespaces"]
        assert [counts[k]["imported"] for k in ("obsidian", "session", "file")] == [2, 1, 1]
        for host in (home / ".claude.json", home / ".codex/config.toml", home / ".cursor/mcp.json", home / ".config/opencode/opencode.json"):
            assert host.exists(), host
        located = json.loads(cli("locate", "first-minute"))
        evidence = located.get("evidence", [])
        assert evidence and evidence[0].get("quote_sha256"), located
        witness = evidence[0]["w"]
        opened = json.loads(cli("open", str(witness)))
        assert opened.get("evidence"), opened
        resolved = json.loads(cli("resolve", "D-SMOKE"))
        assert isinstance(resolved, dict)
        mark = {"theta": "ba" * 32, "result_kind": "note", "text": "verified memo", "witnesses": [witness]}
        sealed = json.loads(cli("memo", "seal", "--json", "-",input_text=json.dumps(mark)))
        assert sealed["derived"] and sealed["instruction_authority"]=="none"
        assert not (root / "MEMORY_VIEW").exists()
        # The source is not the logical tag, so obtain an exact logical tag from a tiny known import.
        clip = cli("clip", "ERASE_ME_UNIQUE_7294", "--source", "smoke-erase")
        tag = clip.strip().split("logical=", 1)[1]
        preview = cli("forget", "--logical", tag).strip().split()[-1].split("=", 1)[1]
        confirmed = cli("forget", "--logical", tag, "--expected", preview)
        assert "".join(confirmed.split())
        cli("verify")
        assert not json.loads(cli("locate", "ERASE_ME_UNIQUE_7294")).get("evidence")
        check_documents(room, documents(root), tools)
    return time.monotonic() - started


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    args = parser.parse_args()
    elapsed = run(args.binary)
    assert elapsed < 180, elapsed
    print(json.dumps({"status": "PASS", "elapsed_seconds": round(elapsed, 3)}))


if __name__ == "__main__":
    main()
