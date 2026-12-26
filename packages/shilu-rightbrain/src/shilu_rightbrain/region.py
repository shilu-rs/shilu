"""Render a cited PDF page or a bounded high-resolution region in memory."""

from __future__ import annotations
import math
from threading import RLock
from ._validation import invalid_if

# The native PDF engine must not execute on two worker threads simultaneously.
PDF_LOCK = RLock()

def render_region(pdf: bytes, page: int, box: tuple[float, float, float, float] | None = None, *, dpi: int = 180,
                  receipt: dict | None = None) -> bytes:
    with PDF_LOCK:
        return _render(pdf, page, box, dpi, receipt)

def _render(pdf, page, box, dpi, receipt):
    import pymupdf as fitz

    invalid_if((type(page) is not int or page < 1 or type(dpi) is not int or not 36 <= dpi <= 600), "invalid page or resolution")
    invalid_if(not isinstance(pdf, bytes) or not pdf.lstrip().startswith(b"%PDF"), "expected PDF bytes")
    x0, y0, x1, y1 = (0.0, 0.0, 1.0, 1.0) if box is None else box
    invalid_if(not all(type(v) in {int, float} and math.isfinite(v) for v in (x0, y0, x1, y1)), "invalid crop coordinates")
    invalid_if(not 0 <= x0 < x1 <= 1 or not 0 <= y0 < y1 <= 1, "crop must be inside the displayed page")
    with fitz.open(stream=pdf, filetype="pdf") as doc:
        invalid_if(doc.needs_pass or page > len(doc), "page unavailable")
        p = doc[page - 1]
        r = p.rect
        clip = fitz.Rect(r.x0 + x0 * r.width, r.y0 + y0 * r.height, r.x0 + x1 * r.width, r.y0 + y1 * r.height)
        invalid_if(not 0 < clip.width <= 100000 or not 0 < clip.height <= 100000, "unsupported page geometry")
        scale = min(dpi / 72, 4094 / max(clip.width, clip.height), math.sqrt(7_980_000 / (clip.width * clip.height)))
        # Fractional clip origins expand outwards by up to two pixels.
        while (math.ceil(clip.width * scale) + 2) * (math.ceil(clip.height * scale) + 2) > 8_000_000:
            scale *= .999
        pix = p.get_pixmap(matrix=fitz.Matrix(scale, scale), clip=clip, colorspace=fitz.csRGB, alpha=False, annots=False)
        invalid_if(pix.width < 1 or pix.height < 1, "empty crop")
        invalid_if(max(pix.width, pix.height) > 4096 or pix.width * pix.height > 8_000_000, "oversized crop")
        if receipt is not None:
            receipt.update(page=page, box=[x0, y0, x1, y1], dpi=scale * 72,
                           width=pix.width, height=pix.height, requested_dpi=dpi)
        return pix.tobytes("png")
