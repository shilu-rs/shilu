"""Build a standalone Vision.framework worker without importing model bridges."""

import io
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from .ocr import CommandOcrBackend
from .streams import Boundary

_MAX_TILE_PIXELS = 160_000

_SOURCE = r"""
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <ImageIO/ImageIO.h>
#import <Vision/Vision.h>

// Decode at native resolution directly into the buffer passed to Vision.
// Release the compressed stream and decoder before loading the OCR model.
static CVPixelBufferRef drawImage(CGImageRef image) {
    size_t w = CGImageGetWidth(image), h = CGImageGetHeight(image);
    if (!w || !h || w > MAX_TILE_PIXELS / h) return NULL;
    CVPixelBufferRef pixels = NULL;
    if (CVPixelBufferCreate(NULL, w, h, kCVPixelFormatType_32BGRA, NULL, &pixels)
            != kCVReturnSuccess) return NULL;
    if (CVPixelBufferLockBaseAddress(pixels, 0) != kCVReturnSuccess) {
        CVPixelBufferRelease(pixels);
        return NULL;
    }
    CGColorSpaceRef rgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGContextRef ctx = CGBitmapContextCreate(
        CVPixelBufferGetBaseAddress(pixels), w, h, 8, CVPixelBufferGetBytesPerRow(pixels),
        rgb, kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst);
    CGColorSpaceRelease(rgb);
    if (ctx) {
        CGRect bounds = CGRectMake(0, 0, w, h);
        CGContextSetRGBFillColor(ctx, 1, 1, 1, 1);
        CGContextFillRect(ctx, bounds);
        CGContextDrawImage(ctx, bounds, image);
        CGContextRelease(ctx);
    }
    CVPixelBufferUnlockBaseAddress(pixels, 0);
    if (!ctx) {
        CVPixelBufferRelease(pixels);
        return NULL;
    }
    return pixels;
}

static CVPixelBufferRef decodeInput(void) {
    NSMutableData *data = [NSMutableData data];
    unsigned char chunk[32768];
    size_t n;
    while ((n = fread(chunk, 1, sizeof chunk, stdin))) {
        if (data.length + n > 16 * 1024 * 1024) return NULL;
        [data appendBytes:chunk length:n];
    }
    if (!data.length || ferror(stdin)) return NULL;
    CGImageSourceRef src = CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL);
    if (!src) return NULL;
    if (CGImageSourceGetStatus(src) != kCGImageStatusComplete) {
        CFRelease(src);
        return NULL;
    }
    CGImageRef image = CGImageSourceCreateImageAtIndex(
        src, 0, (__bridge CFDictionaryRef)@{(__bridge NSString *)kCGImageSourceShouldCache: @NO});
    CFRelease(src);
    if (!image) return NULL;
    CVPixelBufferRef pixels = drawImage(image);
    CGImageRelease(image);
    return pixels;
}

int main(void) {
    CVPixelBufferRef pixels;
    @autoreleasepool {
        pixels = decodeInput();
    }
    if (!pixels) return 2;
    @autoreleasepool {
        VNRecognizeTextRequest *request = [[VNRecognizeTextRequest alloc] init];
        request.recognitionLevel = VNRequestTextRecognitionLevelAccurate;
        request.usesLanguageCorrection = NO;
        request.usesCPUOnly = YES;
        request.recognitionLanguages = @[@"zh-Hans", @"en-US"];
        VNImageRequestHandler *handler = [[VNImageRequestHandler alloc] initWithCVPixelBuffer:pixels options:@{}];
        CVPixelBufferRelease(pixels);
        if (![handler performRequests:@[request] error:NULL]) return 3;
        NSUInteger remaining = 65536;
        for (VNRecognizedTextObservation *observation in request.results) {
            NSString *text = [observation topCandidates:1].firstObject.string;
            if (!text.length) continue;
            if (text.length > remaining) return 4;
            puts(text.UTF8String);
            remaining -= text.length;
        }
    }
    return 0;
}
"""


def _paper_and_rules(image):
    """Only ignore isolated one- or two-pixel rules of a single exact color."""
    w, h = image.width, image.height
    if hasattr(image, "getpixel"):
        pixel = image.getpixel
    else:
        samples = image.samples_mv
        first = bytes(samples[:3])
        blank = first * w
        if samples[: len(blank)] == blank and samples[-len(blank) :] == blank:
            return tuple(first), []

        def pixel(xy):
            x, y = xy
            offset = y * image.stride + x * 3
            return bytes(samples[offset : offset + 3])

    # The outermost columns can themselves be a page frame.
    edge = [pixel((x, y)) for y in (0, h - 1) for x in range(w)]
    paper, count = Counter(edge).most_common(1)[0]
    if count <= w:
        return None
    rules = []
    top = bytes(pixel != paper for pixel in edge[:w])
    for run in re.finditer(rb"\x01+", top):
        a, b = run.span()
        if b - a > 2 or h < 32 or edge[a:b] != edge[w + a : w + b]:
            continue
        if all(pixel((x, y)) == edge[a] for y in range(h) for x in range(a, b)):
            rules.append((a, b))
            if len(rules) > 8:
                return None
    for x in (0, w - 1):
        if (edge[x] != paper or edge[w + x] != paper) and not any(
            a <= x < b for a, b in rules
        ):
            return None
    return (paper if isinstance(paper, int) else tuple(paper)), rules


def _projection(image, left, right, paper_color, rules):
    """Compare every channel exactly. Even a one-level change is ink."""
    if hasattr(image, "samples_mv"):
        return _pixmap_projection(image, left, right, paper_color, rules)
    from PIL import Image, ImageChops

    rows = bytearray()
    occupied = bytearray(right - left)
    for y in range(0, image.height, 64):
        with (
            image.crop((left, y, right, min(image.height, y + 64))) as strip,
            Image.new(strip.mode, strip.size, paper_color) as paper,
            ImageChops.difference(strip, paper) as ink,
        ):
            # The mask exists only on this temporary projection. Actual OCR
            # crops always come from the untouched source, including margin ink.
            for a, b in rules:
                if a < right and b > left:
                    ink.paste(
                        0, (max(a - left, 0), 0, min(b, right) - left, ink.height)
                    )
            columns, lines = ink.getprojection()
        rows.extend(lines)
        for x, used in enumerate(columns):
            if used:
                occupied[x] = 1
    return occupied, rows


def _pixmap_projection(image, left, right, paper_color, rules):
    # The PDF renderer already owns MuPDF. Work one RGB row at a time without
    # loading another decoder or copying the entire sample buffer.
    occupied = bytearray(right - left)
    rows = bytearray(image.height)
    samples = image.samples_mv
    blank = bytes(paper_color) * (right - left)
    ignored = {x - left for a, b in rules for x in range(a, b)}
    for y in range(image.height):
        start = y * image.stride + left * 3
        row = bytes(samples[start : start + len(blank)])
        if row == blank:
            continue
        for x, color in enumerate(zip(row[::3], row[1::3], row[2::3], strict=True)):
            if color != paper_color and x not in ignored:
                rows[y] = occupied[x] = 1
    return occupied, rows


def _spans(projection, gap):
    start = projection.find(b"\x01")
    if start < 0:
        return []
    end = projection.rfind(b"\x01") + 1
    spans = []
    for match in re.finditer(rb"\x00{%d,}" % gap, projection):
        if start < match.start() and match.end() < end:
            spans.append((start, match.start()))
            start = match.end()
    spans.append((start, end))
    return spans


def _scan_bands(image):
    """Find safe original-pixel crops, or return no plan for an ambiguous layout."""
    w, h = image.width, image.height
    layout = _paper_and_rules(image)
    if layout is None:
        return []
    occupied, rows = _projection(image, 0, w, *layout)
    columns = _spans(occupied, 24)
    lines = _spans(rows, 16)
    if not columns or len(columns) > 2:
        return []
    pad = 32
    if len(columns) == 2:
        # Only accept a regular pair of columns, separated by at least one
        # line's ink height. A word space or a title must not create a column.
        gap = columns[1][0] - columns[0][1]
        if len(lines) < 4 or any(end - start > gap for start, end in lines):
            return []
        for x0, x1 in columns:
            _, column_rows = _projection(image, x0, x1, *layout)
            spans = _spans(column_rows, 16)
            if len(spans) != len(lines) or any(
                not (top <= a < b <= bottom)
                for (a, b), (top, bottom) in zip(spans, lines, strict=True)
            ):
                return []
        pad = min(pad, gap // 2)

    # Keep reading order within each column. Only blank margins may overlap.
    bands = []
    for x0, x1 in columns:
        left, right = max(0, x0 - pad), min(w, x1 + pad)
        column = []
        count = 0
        for top, bottom in lines:
            end = min(h, bottom + 16)
            if (
                column
                and (end - column[-1][1]) * (right - left) <= 100_000
                and count < 4
            ):
                column[-1] = (left, column[-1][1], right, end)
                count += 1
            else:
                column.append((left, max(0, top - 16), right, end))
                count = 1
        bands.extend(column)
    if len(bands) > 32 or any(
        (x1 - x0) * (y1 - y0) > _MAX_TILE_PIXELS for x0, y0, x1, y1 in bands
    ):
        return []
    return [] if bands == [(0, 0, w, h)] else bands


def _pdf_tiles(data, fitz):
    # Drop the PDF renderer's cached surfaces before re-decoding its PNG.
    fitz.TOOLS.store_shrink(100)
    page = fitz.Pixmap(data)
    if page.n != 3 or page.alpha or page.width * page.height > 4_000_000:
        raise Boundary("vision_input_limit")
    boxes = _scan_bands(page)
    if not boxes:
        if page.width * page.height <= _MAX_TILE_PIXELS:
            yield data
            return
        raise Boundary("vision_no_safe_split")
    for box in boxes:
        tile = fitz.Pixmap(page.colorspace, fitz.IRect(*box), False)
        tile.copy(page, box)
        yield tile.tobytes("png")


def _images(data, *, native_size_guard=False):
    """Validate the entire plan before the first Vision request."""
    if len(data) > 16 * 1024 * 1024:
        raise Boundary("vision_input_limit")
    # PyMuPDF emits RGB8 PNGs. Reuse its decoder only when already loaded
    # and Pillow is absent (a standalone PDF parser, not an image parser).
    png = data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 26
    if png:
        w = int.from_bytes(data[16:20], "big")
        h = int.from_bytes(data[20:24], "big")
        if not w or not h or w * h > 4_000_000 or max(w, h) > 8192:
            raise Boundary("vision_input_limit")
        if w * h <= 100_000:
            yield data
            return
        if (
            "PIL.Image" not in sys.modules
            and "pymupdf" in sys.modules
            and data[24:26] == b"\x08\x02"
        ):
            yield from _pdf_tiles(data, sys.modules["pymupdf"])
            return
    try:
        from PIL import Image, UnidentifiedImageError
    except ImportError:
        # A normalized PNG has a fixed-size IHDR even without Pillow.
        if png and w * h <= _MAX_TILE_PIXELS:
            yield data
            return
        raise Boundary("vision_decoder_unavailable") from None
    try:
        page = Image.open(io.BytesIO(data))
    except Image.DecompressionBombError:
        raise Boundary("vision_input_limit") from None
    except UnidentifiedImageError:
        # Only the standalone decoder checks the pixel count again in C.
        if not native_size_guard:
            raise Boundary("vision_decoder_unavailable") from None
        yield data
        return
    with page:
        pixels = page.width * page.height
        if pixels > 4_000_000 or max(page.size) > 8192:
            raise Boundary("vision_input_limit")
        if (
            page.format == "PNG"
            and page.mode in ("RGB", "L")
            and "transparency" not in page.info
            and not page.is_animated
            and pixels > 100_000
        ):
            bands = _scan_bands(page)
            if bands:
                for box in bands:
                    with page.crop(box) as band, io.BytesIO() as buf:
                        band.save(buf, "PNG")
                        yield buf.getvalue()
                return
        if pixels > _MAX_TILE_PIXELS:
            raise Boundary("vision_no_safe_split")
    yield data


class VisionCommand(CommandOcrBackend):
    """Run all bands serially in the same measured parser/worker pipeline."""

    def extract_text(self, image_bytes, *, mime_type="", content_sha256=""):
        deadline = time.monotonic() + self.timeout
        parts = []
        remaining = 65536
        for data in _images(image_bytes, native_size_guard=True):
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise TimeoutError("Vision page timeout")
            part = CommandOcrBackend(
                self.command, timeout=timeout, backend_id=self.backend_id
            ).extract_text(data)
            remaining -= len(part.replace("\n", "").encode("utf-16-le")) // 2
            if remaining < 0:
                raise RuntimeError("Vision output limit exceeded")
            parts.append(part)
        return "".join(parts)


def compile_vision(directory):
    """Use a caller-owned private temporary directory. Compile once per batch."""
    output = Path(directory) / "vision-ocr"
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    subprocess.run(
        [
            "clang",
            "-x",
            "objective-c",
            "-fobjc-arc",
            f"-DMAX_TILE_PIXELS={_MAX_TILE_PIXELS}",
            "-framework",
            "Foundation",
            "-framework",
            "Vision",
            "-framework",
            "CoreVideo",
            "-framework",
            "CoreGraphics",
            "-framework",
            "ImageIO",
            "-",
            "-o",
            str(output),
        ],
        input=_SOURCE.encode(),
        capture_output=True,
        check=True,
        timeout=60,
    )
    return VisionCommand([str(output)], backend_id="apple-vision")


class _Worker:
    def __init__(self, directory):
        self.directory = directory
        self.command = None

    def extract_text(self, image_bytes, **kwargs):
        if self.command is None:
            self.command = compile_vision(self.directory)
        return self.command.extract_text(image_bytes, **kwargs).rstrip("\n")


@contextmanager
def vision_worker(*, scratch=None):
    """Lazily build once, discard the worker on batch completion or failure."""
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        yield _Worker(directory)
