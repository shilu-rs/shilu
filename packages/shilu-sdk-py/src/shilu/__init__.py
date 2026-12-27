"""Thin, local bindings to the Shilu CLI. All store access goes through shilu."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

__all__ = ["Answer", "Evidence", "Memory", "ShiluError", "resolve_binary"]


class ShiluError(RuntimeError):
    """Native command failure or unverifiable response."""


def resolve_binary(binary: str | Path | None = None) -> str:
    bundled = Path(__file__).parent / "_bin" / ("shilu.exe" if os.name == "nt" else "shilu")
    if binary is None:
        binary = bundled if bundled.is_file() else os.getenv("SHILU_BINARY") or shutil.which("shilu")
    if not binary or not Path(binary).is_file() or not os.access(binary, os.X_OK):
        raise FileNotFoundError("Set binary or SHILU_BINARY to an executable shilu path")
    return str(Path(binary).resolve())


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _receipt_hash(payload):
    return _sha(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())


def _check(ok):
    if not ok:
        raise ShiluError("Incomplete or inconsistent native evidence")


@dataclass
class Evidence:
    w: int
    namespace: str
    source: str
    revision: int
    quote_sha256: str
    text: str


@dataclass
class Answer:
    question: str
    text: str
    evidence: list[Evidence]
    citations: list[int]


Reader = Callable[[str, list[Evidence]], str | dict]


class Memory:
    def __init__(self, directory: str | Path, *, binary: str | Path | None = None,
                 allow: Sequence[str] = ("file", "clip")):
        self.binary = resolve_binary(binary)
        if isinstance(allow, str) or not allow or any(not n or "," in n for n in allow):
            raise ValueError("allow must contain individual namespace names")
        root = Path(directory).resolve()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        db, trust = root / "canonical.db", root / "trust"
        self._grants = tuple(allow)
        self._args = ["--db", str(db), "--trust", str(trust), "--allow", ",".join(allow)]
        if not db.exists() and not trust.exists():
            self._run("init")
        elif not db.is_file() or not trust.is_dir():
            raise ShiluError("Incomplete store: canonical.db and trust must both exist")

    def _run(self, command, *args, data=None):
        result = subprocess.run([self.binary, *self._args, command, *args],
                                input=data, capture_output=True, encoding="utf-8")
        if result.returncode:
            raise ShiluError(f"{command} failed: {result.stderr.strip()}")
        return result.stdout.strip()

    def _frame(self, command, **request):
        return json.loads(self._run(command, "--json", "-", data=json.dumps(request)))

    def mcp_config(self) -> dict:
        return {"command": self.binary, "args": [*self._args, "serve", "--stdio"]}

    def ingest(self, text: str, *, namespace: str = "file", source: str | None = None) -> dict:
        row = dict(text=text, namespace=namespace, auto_parent=True,
                   source=source if source is not None else _sha(text.encode()))
        result = json.loads(self._run("import", "--jsonl", "-", data=json.dumps(row) + "\n"))
        return dict(result, logical=result["logical_tags"][0], witness=result["witness_ids"][0])

    def remember(self, text: str | None = None, **action) -> dict:
        if text is not None:
            action["text"] = text
        return json.loads(self._run("remember", "--json", json.dumps(action)))

    def resolve(self, subject: str, *, scope: str, key: str, **options) -> dict:
        return self._frame("resolve", subject=subject, scope=scope, key=key, **options)

    def locate(self, query: str, **options) -> dict:
        return self._frame("locate", query=query, **options)

    def open(self, witness: int, **options) -> dict:
        return self._frame("open", witness=witness, **options)

    def _original(self, w: int, cursor: str, *, snapshot=None) -> Evidence:
        _check(type(w) is int and w > 0)
        data = bytearray()
        identity = None
        while True:
            frame = self.open(w, cursor=cursor, offset=len(data), length=2048)
            if snapshot is not None:
                _check((frame["searchable_s"], frame["revocation_epoch"]) == snapshot)
            _check(frame["cursor"] == cursor and len(frame["evidence"]) == 1)
            row = frame["evidence"][0]
            current = (row["namespace"], row["source"], row["revision"], row["quote_sha256"])
            _check(row["w"] == w and row["kind"] == 1 and row["derived"] is False
                   and row["offset"] == len(data) and identity in (None, current))
            identity = current
            part = row["text"].encode() if "text" in row else bytes.fromhex(row["bytes_hex"])
            _check(part and len(part) == row["length"] and _sha(part) == row["range_sha256"])
            data.extend(part)
            if len(data) >= row["total_bytes"]:
                _check(len(data) == row["total_bytes"] and _sha(data) == row["quote_sha256"])
                return Evidence(w, *identity, data.decode())

    def read(self, question: str, *, reader: Reader | None = None, **options) -> Answer:
        frame = self.locate(question, kind=1, fields="index", **options)
        originals = {}
        for hit in frame["evidence"]:
            item = self._original(hit["w"], frame["cursor"])
            _check(item.quote_sha256 == hit["quote_sha256"])
            originals[item.w] = item
        ids = list(originals)
        text = "\n".join(e.text for e in originals.values())
        if reader is not None and ids:
            result = reader(question, copy.deepcopy(list(originals.values())))
            if isinstance(result, dict):
                ids = result.get("citations", ids)
                text = result.get("text", result.get("answer"))
            else:
                text = result
            if (not isinstance(text, str) or not isinstance(ids, list) or not ids
                    or any(type(w) is not int or w not in originals for w in ids)
                    or len(set(ids)) != len(ids)):
                raise ValueError("Expected text and unique citations from the supplied witnesses")
        return Answer(question, text, [originals[w] for w in ids], ids.copy())

    def _store(self):
        report = self._run("verify")
        _check(re.fullmatch(r"PASS seq=\d+ root=[a-f0-9]{64}(?: [a-z_]+=\d+)+", report))
        return dict(pair.split("=") for pair in report.split()[1:])

    def verify_store(self) -> bool:
        try:
            self._store()
            return True
        except (OSError, ShiluError, ValueError):
            return False

    def verify(self, answer: Answer) -> bool:
        """Revalidate the cited originals under one store root, not semantic entailment."""
        try:
            root = self._store()["root"]
            return (isinstance(answer, Answer) and bool(answer.evidence)
                    and answer.citations == [e.w for e in answer.evidence]
                    and all(type(w) is int for w in answer.citations)
                    and len(set(answer.citations)) == len(answer.citations)
                    and all(isinstance(e, Evidence) and self._original(e.w, root) == e
                            for e in answer.evidence))
        except (OSError, ShiluError, ValueError, AttributeError, KeyError, TypeError, OverflowError):
            return False

    def forget_preview(self, logical: str) -> dict:
        raw = self._run("forget", "--logical", logical)
        match = re.fullmatch(r"targets=([1-9]\d*) plan=([a-f0-9]{64})", raw)
        _check(match)
        return dict(logical=logical, target_count=int(match[1]), plan=match[2])

    def _visible(self, store, known_at):
        # The CLI exposes target counts but no witness IDs on its forget receipt.
        ids, start = set(), 0
        while True:
            page = self.locate("", order="scan", fields="index", collapse="none",
                               known_at=known_at, cursor=store["root"], start=start, limit=64)
            _check(page["cursor"] == store["root"])
            ids.update(row["w"] for row in page["evidence"])
            if page["exhausted"]:
                _check(len(ids) == page["total"])
                return ids
            _check(page["next_start"] is not None and page["next_start"] > start)
            start = page["next_start"]

    def forget_confirm(self, logical: str, plan: str) -> dict:
        preview = self.forget_preview(logical)
        if preview["plan"] != plan:
            raise ValueError("Unexpected erasure plan")
        before = self._store()
        seq = int(before["seq"])
        visible = self._visible(before, seq)
        receipt = self._run("forget", "--logical", logical, "--expected", plan)
        try:
            match = re.fullmatch(rf"targets={preview['target_count']} plan={plan}\n"
                                 r"revoked seq=(\d+) epoch=(\d+) journal=([a-f0-9]{64})", receipt)
            after = self._store()
            _check(match and int(match[1]) == seq + 1 and after["seq"] == match[1])
            _check(int(after["erased"]) - int(before["erased"]) == preview["target_count"])
            removed = sorted(visible - self._visible(after, seq))
            _check(removed and len(removed) == int(before["quotes"]) - int(after["quotes"]))
            decrypted = 0
            for w in removed:
                frame = self.open(w, cursor=after["root"], length=4096)
                _check(frame["cursor"] == after["root"] and frame["revocation_epoch"] == int(match[2])
                       and frame["evidence"] == [] and frame["pieces"] == 0
                       and frame["metadata_bytes_decrypted"] == frame["body_bytes_decrypted"] == 0)
                decrypted += frame["body_bytes_decrypted"]
            return dict(preview, sequence=int(match[1]), epoch=int(match[2]), journal=match[3],
                        witnesses=removed, bytes_decryptable=decrypted, verified=True)
        except (ShiluError, OSError, ValueError, KeyError, TypeError) as error:
            raise ShiluError(f"Erasure committed but proof incomplete: {receipt}") from error

    def _receipt_snapshot(self, conclusion, premises, *, checking=False):
        _check(isinstance(conclusion, str) and conclusion.strip()
               and isinstance(premises, (list, tuple)) and premises)
        store = self._store()
        seq, root = int(store["seq"]), store["root"]
        epoch, bound, reasons = None, [], []
        for p in premises:
            slot = {name: p[name] for name in ("scope", "subject", "key")}
            _check(all(isinstance(v, str) and v.strip() for v in slot.values()))
            if checking:
                _check(p["namespace"] in self._grants)
            frame = self.resolve(**slot, cursor=root)
            _check(frame["cursor"] == root and frame["searchable_s"] == seq
                   and epoch in (None, frame["revocation_epoch"]))
            epoch = frame["revocation_epoch"]
            rows = frame["evidence"]
            reason = dict(key=slot["key"], old_w=p["witness_id"]) if checking else {}
            if frame["unknown_after_erasure"]:
                reasons.append(dict(reason, kind="premise_erased", revocation_epoch=epoch))
            elif frame["conflict"] or len(rows) > 1:
                reasons.append(dict(reason, kind="premise_conflict"))
            elif not rows and frame["reason"] == "no_evidence":
                reasons.append(dict(reason, kind="premise_retired"))
            else:
                _check(len(rows) == 1 and not frame["reason"])
                row = rows[0]
                live = self._original(row["w"], root, snapshot=(seq, epoch))
                _check(row["namespace"] == live.namespace and live.namespace in self._grants
                       and row["instruction_authority"] == "explicit" and not row["challenged"]
                       and row["action"] > 0 and row["quote_sha256"] == live.quote_sha256
                       and row["total_bytes"] == len(live.text.encode()))
                current = dict(slot, witness_id=live.w, namespace=live.namespace, length=row["total_bytes"],
                               quote_sha256=live.quote_sha256, action_id=row["action"])
                bound.append(current)
                if checking and (p["witness_id"], p["action_id"]) != (live.w, row["action"]):
                    reasons.append(dict(reason, kind="premise_superseded", new_w=live.w,
                                        new_text=live.text, new_quote_sha256=live.quote_sha256))
                elif checking:
                    _check(p == current)
        _check(store == self._store())
        return dict(conclusion=conclusion, head_seq=seq, head_root=root, revocation_epoch=epoch,
                    premises=bound, grants=list(self._grants)), reasons

    def issue_receipt(self, conclusion: str, premises: Sequence[dict]) -> dict:
        """Bind active {scope, subject, key} addresses. Keep the hashed payload trusted."""
        payload, reasons = self._receipt_snapshot(conclusion, premises)
        _check(not reasons)
        return dict(payload, receipt_sha256=_receipt_hash(payload))

    def check_receipt(self, receipt: dict) -> dict:
        """Reopen every dependency at a verified native root before releasing the conclusion."""
        try:
            payload = copy.deepcopy(dict(receipt))
            digest = payload.pop("receipt_sha256")
            _check(digest == _receipt_hash(payload) and payload["grants"]
                   and set(payload["grants"]) <= set(self._grants))
            live, reasons = self._receipt_snapshot(payload["conclusion"], payload["premises"], checking=True)
            seq, epoch = live["head_seq"], live["revocation_epoch"]
            if (seq < payload["head_seq"] or epoch < payload["revocation_epoch"]
                    or seq == payload["head_seq"] and (live["head_root"] != payload["head_root"]
                                                       or epoch != payload["revocation_epoch"])):
                return dict(status="UNVERIFIABLE", reusable=False, conclusion=None,
                            reasons=[dict(kind="waterline_rollback")])
            if epoch != payload["revocation_epoch"] and not reasons:
                reasons.append(dict(kind="revocation_epoch_changed", revocation_epoch=epoch))
            if reasons:
                return dict(status="INVALIDATED", reusable=False, conclusion=None, reasons=reasons)
            return dict(status="VALID", reusable=True, conclusion=payload["conclusion"], reasons=[])
        except (ShiluError, OSError, ValueError, KeyError, AttributeError, TypeError, OverflowError):
            return dict(status="UNVERIFIABLE", reusable=False, conclusion=None,
                        reasons=[dict(kind="verification_failed")])
