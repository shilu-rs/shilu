"""Pure helpers shared by readers and producers."""
import base64, json
from contextlib import contextmanager
from hashlib import sha256
from time import perf_counter
from ._validation import quarantined, require as require
def sha(data): return sha256(data).hexdigest()
class Timed:
    @contextmanager
    def measure(self, phase):
        start = perf_counter()
        try: yield
        finally: self.ms[phase] += (perf_counter() - start) * 1000

def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()

def image_parts(images, pages=None):
    parts = [{"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(i).decode("ascii")}} for i in images]
    if pages is None: return parts
    return [item for page, part in zip(pages, parts, strict=True) for item in ({"type": "text", "text": f"[Physical Page {page}]"}, part)]

def packet_hash(text, images, pages=None):
    return sha(encode([{"type": "text", "text": text}, *image_parts(images, pages)]) if images else text.encode())

def current_original(row):
    """Append revisions add history. A replacement chain only admits its head."""
    chain = row.get("family_kind") == "revision_chain" or row.get("revision_chain", False) is not False
    latest = row.get("is_latest", not chain)
    return latest is True or (latest is False and not chain and row.get("family_kind") == "append_container")
_STALE_FLAGS = ("challenged", "stale", "superseded")

def original_metadata(row):
    return (type(row.get("kind")) is int and row["kind"] == 1 and current_original(row) and not quarantined(row)
            and all(row.get(k, False) is False for k in (*_STALE_FLAGS, "derived")))

def live_original(row: dict) -> bool:
    """Check liveness and full coverage, independently of identity and authority."""
    if type(row) is not dict or quarantined(row) or any(row.get(k, False) is not False for k in (*_STALE_FLAGS, "truncated", "derived")): return False
    if not current_original(row) or type(row.get("offset", 0)) is not int or row.get("offset", 0): return False
    lengths = [row[k] for k in ("length", "total_bytes") if k in row]
    if not lengths: return True
    if type(row.get("text")) is not str: return False
    try: size = len(row["text"].encode())
    except UnicodeEncodeError: return False
    return all(type(n) is int and n == size for n in lengths)

def read_sigma(requested, opened, selected, proof):
    """Subtract delivered half-open byte intervals from authorized selections."""
    missing = [[w, 0, None] for w in selected if w not in proof]
    for w, row in proof.items():
        start = 0
        for span in sorted(row.get("visible_ranges", [row]), key=lambda r: r["offset"]):
            if span["offset"] > start: missing.append([w, start, span["offset"] - start])
            start = max(start, span["offset"] + span["length"])
        if start < row["length"]: missing.append([w, start, row["length"] - start])
    return dict(requested=requested, located=requested, authorized=opened, opened=opened, selected=selected, delivered=list(proof), missing_ranges=missing)
