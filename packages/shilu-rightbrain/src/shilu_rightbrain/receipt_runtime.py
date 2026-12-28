"""Native receipt adapter and shared live evidence access for calibration and refutation."""
import json
import re
import shutil
import sqlite3
import subprocess
from contextlib import ExitStack, closing
from pathlib import Path
from ._validation import decode_unique, require
from ._query_session import verified_bytes
from .native_reader import NativeReader
from .operators import file_lock, save_json
from .operator_memo import digest as _hash  # noqa: F401 - compatibility export

def _number(value):
    return type(value) is int and 0 <= value < 2**53

def _slot(item, scope=None, subject=None, key=None):
    if isinstance(item, str):
        item = {"key": item}
    require(isinstance(item, dict), "expected premise address")
    slot = dict(scope=item.get("scope", scope), subject=item.get("subject", subject),
                key=item.get("key", key))
    require(all(isinstance(v, str) and v.strip() for v in slot.values()), "missing scope or key")
    return slot

class _Live(ExitStack):
    def __init__(self, binary, db, trust, allow):
        super().__init__()
        self.allow = allow.split(",") if isinstance(allow, str) else list(allow)
        require(self.allow and all(isinstance(n, str) and n.strip() and "," not in n
                                   for n in self.allow), "missing grants")
        self.paths = Path(db).resolve(), Path(trust).resolve()
        self.command = [binary, "--db", db, "--trust", trust, "--allow", ",".join(self.allow)]
        self.seq, self.root = self.verify()
        self.epoch, self.frames = None, {}
        self.reader = NativeReader(shutil.which(str(binary)) or binary, *self.paths, self.allow)

    def run(self, op, *args):
        return subprocess.run([*self.command, op, *args], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=30, check=True, encoding="utf-8").stdout.strip()

    def verify(self):
        result = re.fullmatch(r"PASS seq=(\d+) root=([a-f0-9]{64})(?: [a-z_]+=\d+)+", self.run("verify"))
        require(result and _number(int(result[1])), "unverified store")
        return int(result[1]), result[2]

    def _checked(self, frame):
        epoch = frame["revocation_epoch"]
        require(frame["cursor"] == self.root and frame["searchable_s"] == self.seq
                and _number(epoch) and self.epoch in (None, epoch), "snapshot changed")
        self.epoch = epoch
        return frame

    def first(self, w):
        require(_number(w) and w, "invalid witness")
        page = self.frame("open", witness=w, offset=0, length=2048)
        require(len(page["evidence"]) == 1, "unavailable original")
        return page["evidence"][0]

    def original(self, w, namespace, digest):
        def part(offset, length):
            page = self.frame("open", witness=w, offset=offset, length=length)
            if offset == 0 and page["evidence"] == [] and page["body_bytes_decrypted"] == 0:
                return None
            row, = page["evidence"]
            require(row["w"] == w and row["namespace"] == namespace and namespace in self.allow
                    and row["kind"] == 1 and row["derived"] is False and row["quote_sha256"] == digest,
                    "invalid original")
            return row
        first = part(0, 2048)
        if first is None:
            return None
        require(_number(first["total_bytes"]) and first["total_bytes"], "invalid original length")
        return verified_bytes(first, part, chunk_size=2048, max_parts=first["total_bytes"]).decode()

    def active(self, slot, frame):
        require(not frame["conflict"] and not frame["unknown_after_erasure"] and not frame["reason"],
                "premise unavailable")
        row, = frame["evidence"]
        require(not row["challenged"] and row["instruction_authority"] == "explicit"
                and _number(row["action"]) and row["action"] > 0, "inactive premise")
        text = self.original(row["w"], row["namespace"], row["quote_sha256"])
        require(text and len(text.encode()) == row["total_bytes"], "incomplete premise")
        return dict(slot, witness_id=row["w"], namespace=row["namespace"], length=row["total_bytes"],
                    quote_sha256=row["quote_sha256"], action_id=row["action"]), text

    def _pipe(self):
        if self.reader.process is None:
            self.enter_context(self.reader)
        return self.reader.process

    def _call(self, op, request):
        self._pipe()
        return self._checked(self.reader.internal(op, cursor=self.root, **request))

    def frame(self, op, **request):
        key = (op, tuple(sorted(request.items())))
        if key not in self.frames:
            self.frames[key] = self._call(op, request)
        frame = self.frames[key]
        return frame

    def prefix(self, mark):
        head = _native(self.command, "prefix", floor=mark)["head"]
        require((head["head_seq"], head["head_root"]) == (self.seq, self.root), "snapshot changed")

    def destroyed(self, references):
        ids = sorted({p["witness_id"] for p in references})
        if not self.epoch or not ids:
            return set()
        with closing(sqlite3.connect(self.paths[0].as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("""SELECT w,status FROM witness JOIN unit_key USING(u)
                              WHERE w IN (SELECT value FROM json_each(?))""", (json.dumps(ids),)).fetchall()
        require(len(rows) == len(ids), "unknown witness")
        return {w for w, status in rows if status}

def _floor(store, floor):
    seq, root, epoch = floor["head_seq"], floor["head_root"], floor["revocation_epoch"]
    require(_number(seq) and _number(epoch) and re.fullmatch("[0-9a-f]{64}", root), "invalid floor")
    require(store.seq >= seq and store.epoch >= epoch
            and (store.seq != seq or (store.root == root and store.epoch == epoch)), "waterline_rollback")

def _finish(store, watermark_path, *, issue=False):
    require(store.verify() == (store.seq, store.root), "snapshot changed")
    if watermark_path:
        path = Path(watermark_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(Path(str(path) + ".lock")):
            prior = {} if issue and not path.exists() else decode_unique(path.read_bytes())
            if prior:
                store.prefix(prior)
            save_json(path, dict(prior, head_seq=store.seq, head_root=store.root, revocation_epoch=store.epoch))

def _native(command, op, **fields):
    run = subprocess.run([*command, "verify", "--dependencies"], capture_output=True, timeout=120,
                         input=json.dumps(dict(protocol=1, op=op, **fields)), encoding="utf-8")
    data = decode_unique(run.stdout)
    require(type(data["protocol"]) is int and data["protocol"] == 1, "verification_failed")
    if "error" in data:
        raise ValueError(data["error"])
    result = data.get("result", {})
    rows = result if op == "inspect" else result["affected"] if op == "affected" else (
        [result] if op in ("check", "validate", "reopen") else [])
    codes = {"VALID": 0, "INVALIDATED": 1, "MUST_REREAD": 1, "UNVERIFIABLE": 3}
    require(run.returncode == max((codes[r["status"]] for r in rows), default=0)
            and all(r["reusable"] is (r["status"] == "VALID") and (r["reusable"] or r["conclusion"] is None)
                    for r in rows), "verification_failed")
    return data

def _receipt(binary, db, trust, allow, op, path, **fields):
    grants = allow if isinstance(allow, str) else ",".join(allow)
    command = [binary, "--db", db, "--trust", trust, "--allow", grants]
    if not path:
        return _native(command, op, **fields)["result"]
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(Path(str(path) + ".lock")):
        prior = None if op == "issue" and not path.exists() else decode_unique(path.read_bytes())
        out = _native(command, op, floor=prior, **fields)
        save_json(path, {**(prior or {}), **out["head"]})
        return out["result"]

def issue_premise_receipt(binary, db, trust, allow, *, conclusion, premises, scope=None,
                          subject=None, key=None, watermark_path=None):
    require(isinstance(premises, (list, tuple)), "premises required")
    return _receipt(binary, db, trust, allow, "issue", watermark_path, conclusion=conclusion,
                    premises=[_slot(p, scope, subject, key) for p in premises])

def check_premise_receipt(binary, db, trust, allow, receipt, *, watermark_path=None):
    from .dependency_graph import _ERRORS, _failure
    try:
        result = _receipt(binary, db, trust, allow, "check", watermark_path, records=[receipt])
    except _ERRORS as exc:
        result = _failure(exc)
    return {k: result[k] for k in ("status", "reusable", "conclusion", "reasons")}
