"""Fresh randomized field controls with independent local OCR, no remote model."""
from random import Random

import pymupdf
import pytest

from shilu_rightbrain.pdf_grid import _release, field_verifier
from shilu_rightbrain.p0_exit_gate import REFUSAL
from shilu_rightbrain.region import render_region


def recognize(png):
    import Vision
    from Foundation import NSData, NSDictionary
    import Quartz
    request = Vision.VNRecognizeTextRequest.alloc().init()
    request.setUsesCPUOnly_(True)
    request.setUsesLanguageCorrection_(False)
    source = Quartz.CGImageSourceCreateWithData(NSData.dataWithBytes_length_(png, len(png)), None)
    image = Quartz.CGImageSourceCreateImageAtIndex(source, 0, None)
    handler = Vision.VNImageRequestHandler.alloc().initWithCGImage_orientation_options_(image, 1, NSDictionary.dictionary())
    assert handler.performRequests_error_([request], None)[0]
    return [str(item.topCandidates_(1)[0].string()) for item in request.results()]


def field(value):
    with pymupdf.open() as doc:
        page = doc.new_page(width=400, height=130)
        page.insert_text((35, 80), f"Revenue: {value}", fontsize=36)
        return render_region(doc.tobytes(), 1, dpi=110)


def test_unseen_visual_field_controls():
    pytest.importorskip("Vision")
    verify = field_verifier(recognize)
    values = Random(5002).sample(range(10000, 99999), 12)
    pages = [field(value) for value in values]
    assert len(set(pages)) == len(values)
    for i, (png, value) in enumerate(zip(pages, values, strict=True)):
        answer = f"{value} [Page 1]"
        obs = dict(page=1, box=[0, 0, 1000, 1000], observation=f"Revenue: {value}")
        claim = dict(answer=answer, evidence=[obs], conflict=False)
        assert _release(claim, 1, {1: png}, "Revenue", verify) == answer
        # The model fabricates a plausible observation on a real but irrelevant page.
        fake = dict(claim, evidence=[dict(obs, observation=f"Profit: {value}")])
        assert _release(fake, 1, {1: png}, "Profit", verify) == REFUSAL
        assert _release(claim, 2, {1: png, 2: pages[i-1]}, "Revenue", verify) == REFUSAL
