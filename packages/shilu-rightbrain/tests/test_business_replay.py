"""Local, offline regression replay. Keep documents and scored answers outside the repository."""
import json
import os
import re
from collections import defaultdict
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from time import perf_counter

import pytest

from shilu_rightbrain.pdf_grid import Verdict, _plan, _release, _select, _sheets
from shilu_rightbrain.p0_exit_gate import Status, audit_pages_v2
from shilu_rightbrain.region import render_region


@pytest.mark.skipif("SHILU_TRACK5" not in os.environ, reason="requires local scored business documents")
def test_business_replay():
    """Replay frozen answers and judgments, never call a model or ingest private data."""
    from shilu_parsers.pdf_parser import parse_pdf
    from shilu_parsers.pptx_parser import parse_pptx

    files = json.loads(os.environ["SHILU_TRACK5_FILES"])
    archive = Path(os.environ["SHILU_TRACK5"])
    by_doc = defaultdict(list)
    for path in sorted(archive.glob("M[12]-*.json")):
        record = json.loads(path.read_bytes())
        by_doc[record["k"]].append(record)
    assert len(by_doc) == len(files) == 6
    start = perf_counter()
    passed, documents, visual_only = [0, 0], [0, 0], 0
    for key, rows in by_doc.items():
        data = Path(files[key]).read_bytes()
        assert len(key) >= 12 and sha256(data).hexdigest().endswith(key)
        pdf = data.startswith(b"%PDF-")
        lane = 0 if pdf else 1
        documents[lane] += 1
        parsed = parse_pdf(data) if pdf else parse_pptx(data)
        text = defaultdict(str)
        for block in parsed.blocks:
            page = block.page_number if pdf else block.slide_number
            text[page] += block.text.replace(",", "") + "\n"
        if pdf:
            plan = _plan(data, rows[0]["q"])
            assert plan.tiles and len(_sheets(data, plan.tiles)) == (len(plan.tiles) + 15)//16
        for record in rows:
            # Preserve the old physical delivery check before testing the new fallback.
            answer, gold = record["answer"], record["p"]
            match = re.fullmatch(r"([-0-9.,]+)\s*\[(Page|Slide) (\d+)\]", answer)
            assert match and match[2] == ("Page" if pdf else "Slide")
            assert Decimal(match[1].replace(",", "")) == Decimal(record["g"])
            assert int(match[3]) == gold and gold in (record["pages"] or record["delivery"])
            if pdf:
                plan = _plan(data, record["q"])
                # No oracle page suggestions. Exercise the fallback with no Scout hits.
                pages = _select(plan, [])
                assert gold in pages
                images = {p: render_region(data, p, dpi=110) for p in pages}
                if record["g"] not in text[gold]:
                    assert not record["literal_visible"] and record["gate"] == "VALID"
                    visual_only += 1
                # The archive contains verified coordinates and values, not fresh model judgments.
                obs = dict(page=gold, observation=record["coord"], box=[0, 0, 1000, 1000])
                def replay(question, proposed, originals, evidence):
                    if (question == record["q"] and proposed == record["answer"]
                            and evidence[0].page == gold and gold in dict(originals)):
                        return Verdict.SUPPORTED
                    return Verdict.UNSUPPORTED
                response = dict(answer=answer, conflict=False, evidence=[obs])
                assert _release(response, plan.count, images, record["q"], replay) == answer
            else:
                assert record["g"] in text[gold]
                normalized = answer.replace("[Slide ", "[Page ")
                assert audit_pages_v2(normalized, sorted(text)).status == Status.VALID
            passed[lane] += 1
    assert documents == [2, 4] and passed == [15, 15] and visual_only == 1
    print(f"Track 5 offline replay PDF/PPTX={passed}, visual-only={visual_only}, wall={perf_counter()-start:.3f}s")
