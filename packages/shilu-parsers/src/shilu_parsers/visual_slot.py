"""Disposable visual page slots for multimodal retrieval."""

from __future__ import annotations

import base64
import json
import math
import os
import re
import struct
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .derived import cache_connection, fence_key, withdrawn

_EPOCH = fence_key("visual-epoch", "")


def _stored_epoch(db):
    return db.execute("SELECT epoch FROM cache_fence WHERE token=?", (_EPOCH,)).fetchone()[0]


class VisualEmbedder(Protocol):
    def embed(self, image_bytes: bytes, *, mime_type: str = "image/png") -> Sequence[float]:
        ...


@dataclass(frozen=True, slots=True)
class VisualPageMatch:
    """A visual page hit with diagnostic similarity telemetry.

    ``abstain_reason`` is diagnostic telemetry only.  In particular,
    ``low_margin`` in 2048-dimensional cosine space MUST NEVER be used to
    hard-drop a visual image.
    """
    doc_source: str
    page_num: int
    score: float
    image_ref: str
    page_sha256: str
    revocation_epoch: int
    margin: float
    abstain_reason: str | None = None

    @property
    def label(self) -> str:
        """Return the explicit label used when rendering this PDF page image."""
        return format_page_label(self.page_num)


class WeMMHttpEmbedder:
    def __init__(self, endpoint: str, model: str, *, api_key_env: str | None = None, timeout: float = 30.0):
        if not endpoint or not endpoint.startswith(("http://", "https://")):
            raise ValueError("endpoint must be an absolute HTTP(S) URL")
        if not model:
            raise ValueError("model is required")
        self.endpoint, self.model, self.api_key_env, self.timeout = endpoint, model, api_key_env, float(timeout)

    def embed(self, image_bytes: bytes, *, mime_type: str = "image/png") -> Sequence[float]:
        encoded = base64.b64encode(image_bytes).decode("ascii")
        body = {
            "input": [{"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{encoded}"}}],
            "model": self.model,
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key_env:
            token = os.environ.get(self.api_key_env)
            if token:
                headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(self.endpoint, data=json.dumps(body).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            payload = json.loads(response.read())
        try:
            values = payload["data"][0]["embedding"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError("embedding response has no data[0].embedding") from exc
        if not isinstance(values, list) or not values or not all(isinstance(v, (int, float)) and math.isfinite(v) for v in values):
            raise ValueError("embedding response contains an invalid vector")
        return tuple(float(v) for v in values)


class VisualPageSlot:
    def __init__(self, database: str | Path, *, revocation_epoch: int = 0, domain_id="owner"):
        self.domain_id = domain_id
        if revocation_epoch < 0:
            raise ValueError("revocation_epoch must be non-negative")
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._epoch = int(revocation_epoch)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS visual_slots (doc_source TEXT NOT NULL, page_num INTEGER NOT NULL, revocation_epoch INTEGER NOT NULL, embedding BLOB NOT NULL, dimensions INTEGER NOT NULL, page_sha256 TEXT NOT NULL, image_ref TEXT NOT NULL, derived INTEGER NOT NULL CHECK(derived=1), PRIMARY KEY(doc_source,page_num,revocation_epoch))")

            # Upgrade old files using the highest persisted epoch. Opening a
            # newer handle alone never changes a previously established fence.
            if not db.execute("SELECT 1 FROM cache_fence WHERE token=?", (_EPOCH,)).fetchone():
                db.execute(
                    "INSERT INTO cache_fence SELECT ?,coalesce(max(revocation_epoch),?) FROM visual_slots",
                    (_EPOCH, self._epoch),
                )

    def _connect(self, *, read=False):
        return cache_connection(self.database, self.domain_id, read=read)

    @staticmethod
    def _pack(values: Sequence[float]) -> bytes:
        if not values or not all(math.isfinite(float(v)) for v in values):
            raise ValueError("embedding must be a non-empty finite vector")
        norm = math.sqrt(sum(float(v) * float(v) for v in values))
        if norm == 0:
            raise ValueError("embedding must not be zero")
        return struct.pack("<" + "f" * len(values), *(float(v) / norm for v in values))

    @staticmethod
    def _unpack(blob: bytes, dimensions: int) -> tuple[float, ...]:
        return struct.unpack("<" + "f" * dimensions, blob)

    def add_page(self, doc_source: str, page_num: int, image_bytes: bytes, embedding: Sequence[float], image_ref: str, *, revocation_epoch: int | None = None) -> str:
        digest = __import__("hashlib").sha256(image_bytes).hexdigest()
        return self.add_digest(doc_source, page_num, digest, embedding, image_ref, revocation_epoch=revocation_epoch)

    def add_digest(self, doc_source, page_num, digest, embedding, image_ref, *, revocation_epoch=None):
        if not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid image digest")
        epoch = self._epoch if revocation_epoch is None else int(revocation_epoch)
        if epoch != self._epoch:
            raise PermissionError("revocation epoch is stale")
        if not doc_source or page_num < 1:
            raise ValueError("doc_source and positive page_num are required")
        blob = self._pack(embedding)
        with self._connect() as db:
            if epoch != _stored_epoch(db) or withdrawn(db, "visual", doc_source):
                raise PermissionError("stale or withdrawn visual page")
            db.execute("INSERT OR REPLACE INTO visual_slots VALUES(?,?,?,?,?,?,?,1)", (doc_source, page_num, epoch, blob, len(embedding), digest, str(image_ref)))
        return digest

    def add_pdf_page(self, doc_source: str, page_num: int, pdf_source: str | Path | bytes | bytearray, embedder: VisualEmbedder, *, image_ref: str | None = None, revocation_epoch: int | None = None) -> str:
        """Rasterize one PDF page through optional PyMuPDF and index its visual embedding."""
        if revocation_epoch is None:
            revocation_epoch = self._epoch
        try:
            import pymupdf
        except ImportError as exc:
            raise RuntimeError("PDF page rasterization requires optional dependency pymupdf") from exc
        if isinstance(pdf_source, (bytes, bytearray)):
            document = pymupdf.open(stream=bytes(pdf_source), filetype="pdf")
        else:
            document = pymupdf.open(str(pdf_source))
        try:
            if page_num < 1 or page_num > len(document):
                raise IndexError("page_num is outside the PDF")
            image_bytes = document[page_num - 1].get_pixmap().tobytes("png")
        finally:
            document.close()
        vector = embedder.embed(image_bytes, mime_type="image/png")
        return self.add_page(doc_source, page_num, image_bytes, vector, image_ref or f"{doc_source}#page={page_num}", revocation_epoch=revocation_epoch)

    def search_visual_pages_rich(self, query_vec: Sequence[float], top_k: int = 5, *, expected_epoch: int | None = None, doc_source: str | None = None) -> list[VisualPageMatch]:
        """Return ranked visual pages and retain abstention telemetry.

        ``abstain_reason`` is diagnostic telemetry only.  Callers MUST NEVER
        hard-drop images because of ``low_margin`` or another non-empty
        diagnostic reason.
        """
        if expected_epoch is not None and int(expected_epoch) != self._epoch:
            raise PermissionError("revocation epoch mismatch")
        if top_k < 1:
            return []
        query = tuple(float(v) for v in query_vec)
        if not query or not all(math.isfinite(v) for v in query):
            raise ValueError("query_vec must be a non-empty finite vector")
        qnorm = math.sqrt(sum(v * v for v in query))
        if qnorm == 0:
            raise ValueError("query_vec must not be zero")
        with self._connect(read=True) as db:
            if self._epoch != _stored_epoch(db):
                raise PermissionError("revocation epoch mismatch")
            if doc_source is not None:
                rows = db.execute("SELECT doc_source,page_num,embedding,dimensions,image_ref,page_sha256,revocation_epoch FROM visual_slots WHERE revocation_epoch=? AND derived=1 AND doc_source=?", (self._epoch, str(doc_source))).fetchall()
            else:
                rows = db.execute("SELECT doc_source,page_num,embedding,dimensions,image_ref,page_sha256,revocation_epoch FROM visual_slots WHERE revocation_epoch=? AND derived=1", (self._epoch,)).fetchall()
        scored = []
        for source, page, blob, dims, image_ref, page_sha256, epoch in rows:
            if dims != len(query):
                continue
            vector = self._unpack(blob, dims)
            score = sum(a * b for a, b in zip(query, vector)) / qnorm
            scored.append((source, page, float(score), image_ref, page_sha256, epoch))
        scored.sort(key=lambda item: (-item[2], item[0], item[1]))
        if not scored:
            return [VisualPageMatch("", 0, 0.0, "", "", self._epoch, 0.0, "empty_slot")]
        margin = float(scored[0][2] - scored[1][2]) if len(scored) > 1 else 0.0
        result: list[VisualPageMatch] = []
        for source, page, score, image_ref, page_sha256, epoch in scored[:top_k]:
            # Fixed calibration shared by every document and benchmark.
            reason = "low_similarity" if score < 0.35 else ("low_margin" if len(scored) > 1 and margin < 0.05 else None)
            result.append(VisualPageMatch(str(source), int(page), float(score), str(image_ref), str(page_sha256), int(epoch), margin, reason))
        return result

    def search_visual_pages(self, query_vec: Sequence[float], top_k: int = 5, *, expected_epoch: int | None = None, doc_source: str | None = None) -> list[tuple[str, int, float, str]]:
        """Backward-compatible tuple view of rich visual matches."""
        return [(item.doc_source, item.page_num, item.score, item.image_ref) for item in self.search_visual_pages_rich(query_vec, top_k, expected_epoch=expected_epoch, doc_source=doc_source) if item.abstain_reason != "empty_slot"]

    @staticmethod
    def _purge(db, sources):
        db.executemany(
            "INSERT OR IGNORE INTO cache_fence VALUES(?,0)",
            ((fence_key("visual", source),) for source in sources),
        )
        return db.executemany(
            "DELETE FROM visual_slots WHERE doc_source=?", ((source,) for source in sources)
        ).rowcount

    def purge_source(self, doc_source: str) -> int:
        with self._connect() as db:
            if self._epoch != _stored_epoch(db):
                raise PermissionError("revocation epoch mismatch")
            return self._purge(db, (doc_source,))

    def reconcile_epoch(self, epoch: int, *, purged: Sequence[str] = ()) -> int:
        if epoch < self._epoch:
            raise ValueError("revocation epoch cannot move backwards")
        with self._connect() as db:
            if epoch < _stored_epoch(db):
                raise ValueError("revocation epoch cannot move backwards")
            db.execute("UPDATE cache_fence SET epoch=? WHERE token=?", (epoch, _EPOCH))
            removed = db.execute("DELETE FROM visual_slots WHERE revocation_epoch != ?", (epoch,)).rowcount
            if purged:
                removed += self._purge(db, tuple(purged))
        self._epoch = int(epoch)
        return removed

    def verify_epoch(self, epoch: int, *, purged=()) -> None:
        with self._connect(read=True) as db:
            if epoch != _stored_epoch(db) or db.execute(
                "SELECT 1 FROM visual_slots WHERE revocation_epoch<>?", (epoch,)
            ).fetchone():
                raise RuntimeError("visual epoch readback failed")
            for source in purged:
                if not withdrawn(db, "visual", source) or db.execute(
                    "SELECT 1 FROM visual_slots WHERE doc_source=?", (source,)
                ).fetchone():
                    raise RuntimeError("visual source readback failed")


def expand_adjacent_pages(
    pages: Sequence[Any],
    *,
    page_count: int,
    max_pages: int = 6,
    text_by_page: dict[int, str] | None = None,
    max_bytes: int = 16000,
) -> list[dict[str, Any]]:
    """Select direct visual pages first, then bounded page N+1 context.

    The two-pass order ensures an adjacent page can never evict a direct hit
    from the page budget.  Text is retained under a strict UTF-8 byte budget.
    """
    if page_count < 0 or type(max_pages) is not int or max_pages < 1 or type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("page_count, max_pages and max_bytes must be valid")
    direct_pages: list[int] = []
    for item in pages:
        if isinstance(item, VisualPageMatch):
            page = item.page_num
        elif isinstance(item, dict):
            page = item.get("page_num", item.get("page"))
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            page = item[1]
        else:
            page = item
        try:
            page = int(page)
        except (TypeError, ValueError):
            continue
        if 1 <= page <= page_count and page not in direct_pages:
            direct_pages.append(page)
        if len(direct_pages) >= max_pages:
            break
    selected: list[tuple[int, str]] = [(page, "direct") for page in direct_pages[:max_pages]]
    selected_pages = set(direct_pages)
    if len(selected) < max_pages:
        for page in direct_pages:
            adjacent = page + 1
            if 1 <= adjacent <= page_count and adjacent not in selected_pages:
                selected.append((adjacent, "adjacent"))
                selected_pages.add(adjacent)
            if len(selected) >= max_pages:
                break
    output: list[dict[str, Any]] = []
    used = 0
    for page, source in selected:
        text = "" if text_by_page is None else str(text_by_page.get(page, ""))
        encoded = text.encode("utf-8")
        remaining = max_bytes - used
        if len(encoded) > remaining:
            text = encoded[: max(0, remaining)].decode("utf-8", "ignore")
            encoded = text.encode("utf-8")
        output.append({"page_num": page, "text": text, "source": source, "label": format_page_label(page)})
        used += len(encoded)
    return output


def format_page_label(page_num: int) -> str:
    """Format the stable label attached to every rendered PDF page image."""
    return f"[PDF page {int(page_num)}]"


def select_evidence_pages(*, explicit, visual, lexical, page_count, limit=None, question=""):
    """Select physical pages using explicit coordinates and two ranked channels.

    Visual retrieval is an independent signal on image-only documents. Protect
    the strongest visual match, consider corroboration, and keep adjacent pages
    when both sides of a spread have support. Never synthesize a page hit.
    """
    if (
        type(page_count) is not int
        or page_count < 1
        or (limit is not None and (type(limit) is not int or not 1 <= limit <= 8))
    ):
        raise ValueError("invalid page bounds")

    def ordered(seq):
        pages = []
        for p in seq:
            if type(p) is not int or not 1 <= p <= page_count:
                raise ValueError("invalid physical page")
            if p not in pages:
                pages.append(p)
        return pages

    fixed, images, text = map(ordered, (explicit, visual, lexical))
    # Only exceed the default for independent anchors or an enumeration
    # across multiple supported pages. An explicit caller cap always wins.
    enumerating = re.search(
        r"\b(?:how many|count|total|list all|enumerate|across (?:all|the) pages)\b"
        r"|多少|一共|共计|总计|全部列出|逐页|跨页", question, re.IGNORECASE
    )
    multi = len(fixed) > 5 or (
        enumerating and len(set(fixed) | set(images) | set(text)) > 5
    )
    limit = min(limit if limit is not None else 8, 8 if multi else 5)
    if not images:
        return list(dict.fromkeys(fixed + text))[:limit]
    scores = {}
    for weight, channel in ((1.0, images), (0.55, text)):
        for rank, page in enumerate(channel):
            scores[page] = scores.get(page, 0.0) + weight / (3 + rank)
    for center in images[:2]:
        for page in (center - 1, center + 1):
            if page in scores:
                scores[page] += 0.035
    ranked = sorted(scores, key=lambda p: (-scores[p], p))
    return list(dict.fromkeys(fixed + images[:2] + ranked))[:limit]


def layout_anchors(
    question: str, pages: Sequence[str], ranked: Sequence[int]
) -> list[int]:
    """Prefer captioned objects to prose references. Keep short runs of numbered slides."""

    reference = re.compile(
        r"\b(table|fig(?:ure)?|exhibit|chapter|module|unit|section|appendix)\.?[ \t-]+"
        r"(\d+(?:\.\d+)*[a-z]?|[a-z])\b",
        re.IGNORECASE,
    )
    refs = [(m[1].casefold(), m[2]) for m in reference.finditer(question)][:8]
    fixed = []
    for kind, number in refs:
        name = r"fig(?:ure)?" if kind.startswith("fig") else kind
        heading = re.compile(
            rf"^\s*{name}\.?[ \t-]+{re.escape(number)}(?:[ \t]*[:.：—–-](?!\d)|[ \t]*$)",
            re.MULTILINE | re.IGNORECASE,
        )
        hits = [i for i, text in enumerate(pages, 1) if heading.search(text)]
        if len(hits) == 1:
            fixed.append(hits[0])
    if fixed:
        return list(dict.fromkeys(fixed))
    # Structured contact fields have precise textual signatures. Rank
    # physical pages containing requested fields before semantic near misses.
    field_patterns = (
        (
            r"\b(?:urls?|websites?|web addresses|hyperlinks?)\b|网址|网站",
            r"(?:https?://|www\.)\S+",
        ),
        (
            r"\be-?mail(?:s| addresses)?\b|电子邮箱|邮件地址",
            r"[\w.+-]+@[\w.-]+\.[a-z]{2,}",
        ),
        (r"\b(?:doi|dois)\b", r"\b10\.\d{4,9}/\S+"),
    )
    probes = [
        re.compile(p, re.IGNORECASE)
        for hint, p in field_patterns
        if re.search(hint, question, re.IGNORECASE)
    ]
    if probes:
        counts = [
            (sum(len(p.findall(text)) for p in probes), i)
            for i, text in enumerate(pages, 1)
        ]
        located = [
            i for count, i in sorted(counts, key=lambda it: (-it[0], it[1])) if count
        ]
        if located:
            return located
    if not ranked:
        return []
    lead = ranked[0]
    if not 1 <= lead <= len(pages):
        raise ValueError("invalid anchor")
    # A low-text deck can carry a numbered list over several slides. Only
    # extend within the same physical document and keep the strongest page.
    ordinal = re.search(
        r"\b(?:first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth|\d+(?:st|nd|rd|th))\b",
        question,
        re.IGNORECASE,
    )
    if ordinal and len(pages[lead - 1].strip()) < 80:
        return list(range(lead, min(len(pages), lead + 2) + 1))
    return []
