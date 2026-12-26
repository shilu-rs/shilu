"""Read candidate IDs only from Schema 7. The native opener owns all evidence."""

import hashlib
import json
import sqlite3
from contextlib import closing
from itertools import groupby

from .process import require_success, run_shilu

# Leave room for UTF-8 shard boundaries and one tag witness in the 16-witness reader budget.
MAX_BYTES = 60_000


def _frame(binary, db, trust, op, **request):
    result = run_shilu(binary, db, trust, ["--allow", "inbox", op, "--json", "-"],
                       input_text=json.dumps(request))
    return json.loads(require_success(result))


def open_item(binary, db, trust, w, cursor=None, *, kind=1):
    """Read one full quote, including UTF-8 splits, pinned across native frames."""
    if type(w) is not int or w <= 0:
        raise ValueError("invalid witness")
    data = bytearray()
    total = MAX_BYTES
    digest = None
    while len(data) < total:
        frame = _frame(binary, db, trust, "open", witness=w, offset=len(data), length=4096, cursor=cursor)
        if not frame.get("evidence"):
            return None, cursor
        row, = frame["evidence"]
        cursor = cursor or frame["cursor"]
        digest = digest or row["quote_sha256"]
        total = row["total_bytes"]
        if (cursor != frame["cursor"] or row["namespace"] != "inbox" or row["kind"] != kind
                or type(row["w"]) is not int or row["w"] != w or row["quote_sha256"] != digest
                or row["offset"] != len(data) or row.get("head_erased") or row.get("challenged")
                or row["derived"] is not (kind == 2) or row.get("instruction_authority")!="none" or not 0 < total <= MAX_BYTES):
            return None, cursor
        part = row["text"].encode() if "text" in row else bytes.fromhex(row["bytes_hex"])
        if not part or hashlib.sha256(part).hexdigest() != row["range_sha256"]:
            return None, cursor
        data.extend(part)
    if len(data) != total or hashlib.sha256(data).hexdigest() != digest:
        return None, cursor
    return {"w": w, "quote_sha256": digest, "text": data.decode(), "observed_us": row["observed_us"]}, cursor


def _matches(binary, db, trust, query, limit):
    """Page native search results at the pinned root, one hit per drop source."""
    hits, cursor, start = [], None, 0
    while len(hits) < limit:
        frame = _frame(binary, db, trust, "locate", query=query, fields="index",
                       max_per_family=1, order="recent", limit=min(limit, 64), start=start, cursor=cursor)
        cursor = cursor or frame["cursor"]
        if frame["cursor"] != cursor:
            raise RuntimeError("inbox snapshot changed")
        hits.extend(row["w"] for row in frame["evidence"])
        next_start = frame.get("next_start")
        if next_start is None or not start < next_start <= 1024:
            break
        start = next_start
    return hits, cursor


def _groups(db, hits, limit):
    # Only enumerate opaque coordinates. Apply the search predicate to the
    # group, never to its chunks, so a middle hit retains both ends of a note.
    match = "AND MAX(w IN (" + ",".join("?" for _ in hits) + "))" if hits else ""
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute("""
            WITH scoped AS (
                SELECT w.w, w.kind, u.logical_record AS logical, k.status
                FROM witness w JOIN unit u ON w.u=u.u JOIN revision r ON r.r=w.r
                JOIN unit_key k ON k.u=u.u
                WHERE r.namespace='inbox' AND r.access_label='local' AND w.kind IN (1,2,3)
            ), selected AS (
                SELECT logical, MAX(w) AS newest FROM scoped
                GROUP BY logical HAVING MAX(status)=0 AND SUM(kind=1) BETWEEN 1 AND 16 AND COUNT(*) <= 32
                """ + match + """
                ORDER BY newest DESC LIMIT ?
            )
            SELECT logical, w, kind FROM selected JOIN scoped USING(logical)
            WHERE status=0 ORDER BY newest DESC, w ASC
        """, [*hits, limit]).fetchall()
    for logical, group in groupby(rows, key=lambda row: row[0]):
        parts = list(group)
        yield logical, [w for _, w, kind in parts if kind == 1], next(
            (w for _, w, kind in parts if kind == 3), None), [w for _,w,kind in parts if kind==2]


def inbox(binary, db, trust, query="", limit=20):
    if type(query) is not str or len(query.encode()) > 4096 or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("invalid inbox query")
    hits, cursor = [], None
    if query.strip():
        hits, cursor = _matches(binary, db, trust, query, limit)
        if not hits:
            return []
    items = []
    for logical, witnesses, tag_w, derived in _groups(db, hits, limit):
        chunks = []
        for w in witnesses:
            part, cursor = open_item(binary, db, trust, w, cursor)
            if not part:
                break
            chunks.append(part)
        if len(chunks) != len(witnesses) or len(logical) != 32:
            continue
        item = dict(chunks[0], logical=logical.hex(), tags=[], mode="native_text", reasons=[])
        if len(chunks) > 1:
            item["text"] = "".join(part["text"] for part in chunks)
            item["proofs"] = [{"w": part["w"], "quote_sha256": part["quote_sha256"]} for part in chunks]
        if item["text"].startswith("[File: "):
            item["mode"]="metadata_only"
        if derived:
            pieces=[]
            for w in derived:
                part,cursor=open_item(binary,db,trust,w,cursor,kind=2)
                if not part:
                    break
                pieces.append(part)
            if len(pieces)!=len(derived):
                continue
            try:
                data=json.loads("".join(r["text"] for r in pieces))
                if (data["derived"] is not True or data["instruction_authority"]!="none"
                        or not all(isinstance(r["text"],str) and r["backend"] and r["page"] for r in data["pages"])):
                    continue
            except (ValueError,KeyError,TypeError,RecursionError):
                continue
            item["ocr"]=dict(data,witnesses=derived)
            item["mode"]="ocr"
            item["ocr_proofs"]=[dict(w=r["w"],quote_sha256=r["quote_sha256"],derived=True) for r in pieces]
        if tag_w:
            proof, cursor = open_item(binary, db, trust, tag_w, cursor, kind=3)
            if not proof:
                continue
            try:
                tags = json.loads(proof["text"])
            except (ValueError, RecursionError):
                continue
            if not isinstance(tags, list) or not all(type(t) is str for t in tags):
                continue
            item.update(tags=tags, tag_proof={"w": tag_w, "quote_sha256": proof["quote_sha256"]})
        items.append(item)
    return items
