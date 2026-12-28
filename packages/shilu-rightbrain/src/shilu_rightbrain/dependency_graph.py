"""Host-owned sealed envelopes. The independent floor selects one complete generation."""
import re
import sqlite3
import subprocess
from collections.abc import Mapping
from contextlib import nullcontext
from pathlib import Path
from ._projection import _same_target
from ._validation import decode_unique, require
from .native_reader import EvidenceChanged
from .operators import file_lock, save_json
from .receipt_runtime import _Live as _Live, _hash, _native

_ERRORS = (ValueError, LookupError, TypeError, AttributeError, OSError, sqlite3.Error,
           subprocess.SubprocessError, OverflowError, EvidenceChanged)
def _digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)

def _verify(record, field):
    body = dict(record)
    require(body.pop(field, None) == _hash(body), "receipt_hash")

def _deny(reason):
    return dict(status="UNVERIFIABLE", reusable=False, conclusion=None,
                reason=reason, reasons=[dict(kind=reason)], root_causes=[])

def _failure(error):
    if "waterline rollback" in str(getattr(error, "stderr", "")):
        return _deny("waterline_rollback")
    reason = str(error)
    return _deny(reason if reason in ("waterline_rollback", "receipt_hash",
                                       "unauthorized_dependency") else "verification_failed")

class DependencyGraph:
    def __init__(self, binary, db, trust, allow, *, dep_db=None, watermark_path=None, migrate_legacy=False):
        self.args = binary, Path(db).resolve(), Path(trust).resolve()
        self.allow = allow.split(",") if isinstance(allow, str) else list(allow)
        self.watermark = Path(watermark_path or str(self.args[1]) + ".dependency.floor").resolve()
        directory = Path(str(self.args[1]) + ".read")
        default = directory / "shilu-envelopes.json"
        self.path = Path(dep_db or default).resolve()
        if _same_target(self.path, default, self.args[1]):
            self.path = default
        self._paths(self.watermark)

    def _paths(self, watermark):
        _, db, trust = self.args
        floor = Path(watermark).resolve()
        require(floor != self.path and not (floor.exists() and self.path.exists() and floor.samefile(self.path)),
                "overlapping paths")
        for path in (floor, self.path):
            require(path != db and trust not in path.parents and path.name not in ("canonical.db", "memo.db")
                    and not path.name.endswith(("-wal", "-shm", "-journal"))
                    and not (path.exists() and path.samefile(db)), "reserved path")
        return floor

    def _call(self, op, grants, path=None, **fields):
        floor = self._paths(path or self.watermark)
        grants = grants.split(",") if isinstance(grants, str) else list(grants)
        require(grants and set(grants) <= set(self.allow), "unauthorized_dependency")
        binary, db, trust = self.args
        write = op in ("register", "rebuild")
        inspect = op == "inspect"
        if not inspect:
            floor.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with nullcontext() if inspect else file_lock(Path(str(floor) + ".lock")):
            mark = decode_unique(floor.read_bytes()) if floor.exists() or not write else None
            generations = decode_unique(self.path.read_bytes()) if self.path.exists() else {}
            require(isinstance(generations, dict) and all(_digest(k) for k in generations), "foreign file")
            pin = (mark or {}).get("collection_sha256")
            records = generations.get(pin)
            if op != "rebuild":
                if records is None:
                    legacy = any(self.path.with_name(name).exists() for name in ("dependency.db", "shilu-dependency.db"))
                    require(op == "register" and pin is None and "dependency_versions" not in (mark or {})
                            and not generations and (self.path.name != "shilu-envelopes.json" or not legacy),
                            "complete rebuild required")
                fields.update(records=records or [], stored=records is not None)
            out = _native([binary, "--db", db, "--trust", trust, "--allow", ",".join(grants)],
                          op, floor=mark, **fields)
            if inspect:
                require(decode_unique(floor.read_bytes()) == mark, "snapshot changed")
                return {n["receipt_id"]: n for n in records}, out
            head = {**(mark or {}), **out["head"]}
            if write:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                # Stage both sides. A crash before floor publication keeps the old set usable.
                staged = {pin: records} if records is not None else {}
                staged[head["collection_sha256"]] = out["records"]
                save_json(self.path, staged)
            if head != mark:
                save_json(floor, head)
            return out["result"]

    def register(self, receipt, *, depends_on=(), action_kind=None, binding=None):
        return self._call("register", self.allow, receipt=receipt, depends_on=list(depends_on),
                          action_kind=action_kind, binding=binding)

    def reissue(self, receipt_id, receipt, *, depends_on=None, action_kind=None, binding=None):
        return self._call("register", self.allow, receipt=receipt, target=receipt_id, depends_on=depends_on,
                          action_kind=action_kind, binding=binding)

    def rebuild(self, receipts, *, grants, watermark_path=None):
        require(not isinstance(receipts, (Mapping, str, bytes)), "expected envelopes")
        return self._call("rebuild", grants, watermark_path, records=list(receipts))

    def _read(self, op, target, grants, path, cursor=0):
        try:
            return self._call(op, grants, path, target=target, cursor_seq=cursor)
        except _ERRORS as exc:
            result = _failure(exc)
            if op == "reopen":
                result["reopen_slices"] = []
            if op == "affected":
                result["affected"] = []
            return result

    def affected(self, cursor_seq=0, *, grants, watermark_path=None):
        return self._read("affected", None, grants, watermark_path, cursor_seq)

    def validate(self, receipt_or_id, *, grants, watermark_path=None):
        return self._read("validate", receipt_or_id, grants, watermark_path)

    def reopen(self, receipt_or_id, *, grants, watermark_path=None):
        return self._read("reopen", receipt_or_id, grants, watermark_path)
