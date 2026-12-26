"""Small OCR interfaces with optional local implementations."""

from __future__ import annotations

import hashlib
import math
import platform
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from ._local_ocr import execute, trusted, validate_image
from .derived import cache_connection, fence_key, withdrawn


class OcrBackend(Protocol):
    def extract_text(self, image_bytes: bytes, *, mime_type: str = "", content_sha256: str = "") -> str:
        ...


class NoopOcrBackend:
    backend_id = "noop"

    def extract_text(self, image_bytes: bytes, *, mime_type: str = "", content_sha256: str = "") -> str:
        return ""


class CommandOcrBackend:
    """Run a caller-supplied OCR command with image bytes on stdin."""

    def __init__(self, command: Sequence[str], *, timeout: float = 30.0, backend_id: str | None = None):
        if not command or any(not isinstance(part, str) or not part for part in command):
            raise ValueError("command must be a non-empty sequence of strings")
        if not math.isfinite(timeout) or not 0 < timeout <= 120:
            raise ValueError("invalid timeout")
        # Explicit Python plugins use this interpreter, never PATH lookup.
        exe, self._pin = trusted(sys.executable if command[0]=="python" else command[0])
        self.command=(str(exe), *command[1:])
        self.timeout=float(timeout)
        self.backend_id=backend_id or "command:"+hashlib.sha256("\0".join(self.command).encode()).hexdigest()[:16]

    def extract_text(self, image_bytes: bytes, *, mime_type: str = "", content_sha256: str = "") -> str:
        if trusted(self.command[0])[1] != self._pin:
            raise RuntimeError("changed OCR executable")
        if len(image_bytes)>32<<20:
            raise ValueError("OCR input size")
        if mime_type or self.backend_id.startswith("tesseract:") or image_bytes.startswith((b"\x89PNG",b"\xff\xd8")):
            validate_image(image_bytes)
        return execute(self.command,image_bytes,self.timeout)


class AppleVisionOcrBackend:
    """Optional Vision.framework OCR plugin. It is unavailable outside macOS."""

    backend_id = "apple-vision"

    def __init__(self):
        if platform.system() != "Darwin":
            raise RuntimeError("Apple Vision OCR is available only on macOS")
        try:
            import Foundation  # type: ignore
            import Vision  # type: ignore
        except ImportError as exc:
            raise RuntimeError("Apple Vision OCR requires the Vision and Foundation Python bridges") from exc
        self._vision = Vision
        self._foundation = Foundation

    def extract_text(self, image_bytes: bytes, *, mime_type: str = "", content_sha256: str = "") -> str:
        # Apply the same lossless tile limits to the optional in-process bridge.
        from .vision_worker import _images

        return "\n".join(filter(None, (self._recognize(tile) for tile in _images(image_bytes))))

    def _recognize(self, image_bytes: bytes) -> str:
        data = self._foundation.NSData.dataWithBytes_length_(image_bytes, len(image_bytes))
        options = self._foundation.NSDictionary.dictionary()
        request = self._vision.VNRecognizeTextRequest.alloc().init()
        request.setRecognitionLevel_(self._vision.VNRequestTextRecognitionLevelAccurate)
        request.setRecognitionLanguages_(["zh-Hans", "en-US"])
        handler = self._vision.VNImageRequestHandler.alloc().initWithData_options_(data, options)
        success, error = handler.performRequests_error_([request], None)
        if not success:
            raise RuntimeError(f"Apple Vision OCR failed: {error}")
        lines = []
        for observation in request.results() or []:
            candidates = observation.topCandidates_(1)
            if candidates:
                lines.append(str(candidates[0].string()))
        return "\n".join(lines)


class OcrCache:
    """Content-addressed cache. ``purge_cache`` permanently removes selected entries."""

    def __init__(self, path: str | Path, *, domain_id="owner"):
        self.domain_id = domain_id
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with cache_connection(self.path, self.domain_id) as db:
            db.execute("CREATE TABLE IF NOT EXISTS ocr_cache (content_sha256 TEXT NOT NULL, backend_id TEXT NOT NULL, text TEXT NOT NULL, PRIMARY KEY(content_sha256, backend_id))")

    def get(self, content_sha256: str, backend_id: str) -> str | None:
        with cache_connection(self.path, self.domain_id, read=True) as db:
            row = db.execute("SELECT text FROM ocr_cache WHERE content_sha256=? AND backend_id=?", (content_sha256, backend_id)).fetchone()
        return None if row is None else row[0]

    def put(self, content_sha256: str, backend_id: str, text: str) -> None:
        with cache_connection(self.path, self.domain_id) as db:
            if not withdrawn(db, "ocr", content_sha256):
                db.execute("INSERT OR REPLACE INTO ocr_cache VALUES(?,?,?)", (content_sha256, backend_id, text))

    def purge_cache(self, content_sha256s: Sequence[str]) -> int:
        values = tuple(dict.fromkeys(content_sha256s))
        if not values:
            return 0
        with cache_connection(self.path, self.domain_id) as db:
            # Fence even an empty cache: a worker may still be rendering its first page.
            db.executemany(
                "INSERT OR IGNORE INTO cache_fence VALUES(?,0)",
                ((fence_key("ocr", key),) for key in values),
            )
            return db.executemany(
                "DELETE FROM ocr_cache WHERE content_sha256=?", ((key,) for key in values)
            ).rowcount

    def verify_purged(self, content_sha256s: Sequence[str]) -> None:
        with cache_connection(self.path, self.domain_id, read=True) as db:
            for key in content_sha256s:
                if not withdrawn(db, "ocr", key) or db.execute(
                    "SELECT 1 FROM ocr_cache WHERE content_sha256=?", (key,)
                ).fetchone():
                    raise RuntimeError("OCR withdrawal readback failed")


class CachedOcrBackend:
    def __init__(self, backend: OcrBackend, cache: OcrCache, *, document=None):
        self.document = document
        self.pending = {}
        self.backend = backend
        self.cache = cache
        self.backend_id = getattr(backend, "backend_id", type(backend).__name__)

    def extract_text(self, image_bytes: bytes, *, mime_type: str = "", content_sha256: str = "") -> str:
        digest = content_sha256 or hashlib.sha256(image_bytes).hexdigest()
        # A page is a variant of its document. Document withdrawal deletes
        # every page/backend at once; identical pages in other documents survive.
        source = self.document or digest
        variant = f"{self.backend_id}/{digest}" if self.document else self.backend_id
        cached = self.cache.get(source, variant)
        if cached is not None:
            return cached
        text = self.backend.extract_text(image_bytes, mime_type=mime_type, content_sha256=digest)
        if self.document:
            self.pending[variant] = text
        else:
            self.cache.put(source, variant, text)
        return text

    def commit_document(self):
        if self.pending:
            with cache_connection(self.cache.path, self.cache.domain_id) as db:
                if not withdrawn(db, "ocr", self.document):
                    db.executemany(
                        "INSERT OR REPLACE INTO ocr_cache VALUES(?,?,?)",
                        ((self.document, variant, text) for variant, text in self.pending.items()),
                    )
            self.pending.clear()
