"""Render a cited PDF page or a bounded high-resolution region in memory."""

from __future__ import annotations

import math


def render_region(
    pdf: bytes,
    page: int,
    box: tuple[float, float, float, float] | None = None,
    *,
    dpi: int = 180,
) -> bytes:
    import pymupdf as fitz

    if (
        type(page) is not int
        or page < 1
        or type(dpi) is not int
        or not 36 <= dpi <= 600
    ):
        raise ValueError("invalid page or resolution")
    if not isinstance(pdf, bytes) or not pdf.lstrip().startswith(b"%PDF"):
        raise ValueError("expected PDF bytes")
    x0, y0, x1, y1 = (0.0, 0.0, 1.0, 1.0) if box is None else box
    if not all(type(v) in {int, float} and math.isfinite(v) for v in (x0, y0, x1, y1)):
        raise ValueError("invalid crop coordinates")
    if not 0 <= x0 < x1 <= 1 or not 0 <= y0 < y1 <= 1:
        raise ValueError("crop must be inside the displayed page")
    with fitz.open(stream=pdf, filetype="pdf") as doc:
        if doc.needs_pass or page > len(doc):
            raise ValueError("page unavailable")
        p = doc[page - 1]
        r = p.rect
        clip = fitz.Rect(
            r.x0 + x0 * r.width,
            r.y0 + y0 * r.height,
            r.x0 + x1 * r.width,
            r.y0 + y1 * r.height,
        )
        if not 0 < clip.width <= 100000 or not 0 < clip.height <= 100000:
            raise ValueError("unsupported page geometry")
        scale = min(
            dpi / 72,
            4096 / max(clip.width, clip.height),
            math.sqrt(8_000_000 / (clip.width * clip.height)),
        )
        pix = p.get_pixmap(
            matrix=fitz.Matrix(scale, scale),
            clip=clip,
            colorspace=fitz.csRGB,
            alpha=False,
            annots=False,
        )
        if pix.width < 1 or pix.height < 1:
            raise ValueError("empty crop")
        return pix.tobytes("png")
