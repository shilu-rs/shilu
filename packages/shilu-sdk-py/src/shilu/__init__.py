"""Thin, local bindings to the Shilu CLI. All store access goes through shilu."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

__all__ = ["Answer", "Evidence", "Memory", "ShiluError", "resolve_binary", "check_exit"]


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
    read_sigma: dict | None = None


Reader = Callable[[str, list[Evidence]], str | dict]


def check_exit(result: dict | list[dict]) -> int:
    """Map a receipt or chain to the CLI exit contract, failing closed."""
    rows = result if isinstance(result, list) else [result]
    if any(not isinstance(row, dict) or row.get("status") not in ("VALID", "INVALIDATED", "MUST_REREAD")
           or row.get("reusable") is not (row["status"] == "VALID") for row in rows):
        return 3
    return int(any(not row["reusable"] for row in rows))


def _prefix(mark):
    _check(all(type(mark[k]) is int and 0 <= mark[k] < 2**53 for k in ("head_seq", "revocation_epoch"))
           and re.fullmatch("[0-9a-f]{64}", mark["head_root"]))
    return [mark["head_seq"], mark["head_root"], mark["revocation_epoch"]]


def _number(n):
    return type(n) is int and 0 <= n < 2**53


def _wire(raw):
    # Native frames and floors carry only integer numeric tokens.
    def integer(token):
        _check(re.fullmatch(r"-?[0-9]{1,16}", token))
        value = int(token)
        _check(abs(value) < 2**53)
        return value

    def unique(pairs):
        result = {}
        for key, value in pairs:
            _check(key not in result)
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique, parse_int=integer, parse_float=integer, parse_constant=integer)


def _delivery(frame):
    receipt = frame.get("read_sigma")
    if receipt is None:  # Legacy kernels
        return
    _check(isinstance(receipt, dict) and isinstance(receipt.get("opened"), list))
    for key in ("requested", "located", "authorized", "opened", "selected", "delivered"):
        if receipt.get(key) == "=opened":
            receipt[key] = list(receipt["opened"])
        _check(isinstance(receipt.get(key), list) and all(_number(w) for w in receipt[key]))
    gaps = receipt.get("missing_ranges")
    _check(isinstance(gaps, list) and all(isinstance(r, list) and len(r) == 3 and _number(r[0])
           and _number(r[1]) and (r[2] is None or _number(r[2])) for r in gaps))
    _check(receipt["delivered"] == [r["w"] for r in frame["evidence"]]
           and set(receipt["selected"]) - set(receipt["delivered"]) <= {r[0] for r in gaps})


def _frame_proof(frame, index_only):
    def digest(value):
        return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)

    _check(isinstance(frame, dict) and digest(frame.get("cursor"))
           and all(_number(frame.get(k)) for k in ("searchable_s", "revocation_epoch",
                   "body_bytes_decrypted", "metadata_bytes_decrypted", "pieces"))
           and all(type(frame.get(k)) is bool for k in ("unknown_after_erasure", "conflict"))
           and "reason" in frame and frame["reason"] in (None, "weak_relevance", "no_evidence",
                                                       "blocked_by_policy_or_conflict", "budget_truncated")
           and isinstance(frame.get("evidence"), list)
           and all(k not in frame or type(frame[k]) is bool for k in ("exhausted", "prefix_verified"))
           and all(k not in frame or _number(frame[k]) for k in ("total", "unknown_count"))
           and (frame.get("next_start") is None or _number(frame["next_start"])))
    for row in frame["evidence"]:
        if (frame["conflict"] and frame["reason"] == "blocked_by_policy_or_conflict"
                and isinstance(row, dict) and "revision" not in row):
            _check(row.keys() <= {"w", "action", "authority", "challenged", "quote_sha256", "text",
                                      "observed_us", "occurred_from", "date_precision", "origin_channel", "authority_tier"}
                   and all(_number(row.get(k)) and row[k] > 0 for k in ("w", "action", "authority"))
                   and type(row.get("challenged")) is bool and digest(row.get("quote_sha256"))
                   and row.get("text", "") == "")
            continue
        _check(isinstance(row, dict) and all(_number(row.get(k)) and row[k] > 0 for k in ("w", "revision", "kind"))
               and _number(row.get("total_bytes")) and digest(row.get("quote_sha256")) and digest(row.get("source"))
               and isinstance(row.get("namespace"), str) and row["namespace"]
               and (row.get("action") is None or _number(row["action"]) and row["action"] > 0)
               and ("challenged" not in row or type(row["challenged"]) is bool))
        if not index_only:
            _check(_number(row.get("offset")) and _number(row.get("length")) and type(row.get("derived")) is bool
                   and digest(row.get("range_sha256")) and ("text" in row) != ("bytes_hex" in row)
                   and (isinstance(row.get("text"), str) or isinstance(row.get("bytes_hex"), str)
                        and re.fullmatch("(?:[0-9a-f]{2})*", row["bytes_hex"])))


def _reap(child):
    try:
        child.stdin.close()
    except OSError:
        pass
    try:
        child.wait(timeout=1)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
    finally:
        child.stdout.close()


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
        self._lock = threading.RLock()
        self._child = None
        self._rpc_id = 0
        self._args = ["--db", str(db), "--trust", str(trust), "--allow", ",".join(allow)]
        if not db.exists() and not trust.exists():
            self._run("init")
        elif not db.is_file() or not trust.is_dir():
            raise ShiluError("Incomplete store: canonical.db and trust must both exist")

        self.initial_diagnostics = self.diagnostics

    @property
    def diagnostics(self):
        return _wire(self._run("export", data=json.dumps(dict(op="diagnostics", client_name="shilu-python"))))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with self._lock:
            if self._child is not None:
                self._cleanup()
                self._child = None

    def _rpc(self, method, params):
        self._rpc_id += 1
        message = dict(jsonrpc="2.0", method=method, params=params, id=self._rpc_id)
        self._child.stdin.write(json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n")
        self._child.stdin.flush()
        line = self._child.stdout.readline()
        if not line or not line.endswith("\n"):
            raise BrokenPipeError("Shilu reader exited")
        reply = _wire(line)
        _check(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0"
               and _number(reply.get("id")) and reply["id"] == self._rpc_id)
        if "error" in reply:
            raise ShiluError(str(reply["error"]))
        _check(isinstance(reply.get("result"), dict))
        return reply["result"]

    def _read_rpc(self, command, request):
        with self._lock:
            for attempt in range(2):
                try:
                    if self._child is None:
                        self._child = subprocess.Popen(
                            [self.binary, *self._args, "serve", "--stdio", "--mcp-text-only"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, encoding="utf-8")
                        self._cleanup = weakref.finalize(self, _reap, self._child)
                        init = self._rpc("initialize", dict(protocolVersion="2025-06-18", capabilities={},
                                                           clientInfo=dict(name="shilu-python", version="1")))
                        _check(init.get("protocolVersion") == "2025-06-18")
                        self._child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
                    result = self._rpc("tools/call", dict(name=command, arguments=request))
                    content = result.get("content")
                    _check(not result.get("isError") and isinstance(content, list) and len(content) == 1
                           and isinstance(content[0], dict) and content[0].get("type") == "text"
                           and isinstance(content[0].get("text"), str))
                    return content[0]["text"]
                except OSError as exc:
                    self.close()
                    if attempt:
                        raise ShiluError("Shilu reader failed twice") from exc
                except BaseException:
                    self.close()
                    raise

    def _run(self, command, *args, data=None):
        if command in ("locate", "open", "resolve", "collect") and data is not None and len(data.encode("utf-8")) <= 5000:
            request = json.loads(data)
            # Explicit resolve budgets must cover every member of a conflict.
            # Use the raw frame so MCP escaping cannot displace a member.
            if command != "resolve" or "budget" not in request:
                return self._read_rpc(command, request)
        result = subprocess.run([self.binary, *self._args, command, *args],
                                input=data, capture_output=True, encoding="utf-8")
        if args == ("--dependencies",):
            frame = _wire(result.stdout)
            code = 3 if "error" in frame else (check_exit(frame["result"]) if "receipt_id" in frame.get("result", {}) or isinstance(frame.get("result"), list) else 0)
            _check(result.returncode == code)
        elif result.returncode:
            raise ShiluError(f"{command} failed: {result.stderr.strip()}")
        return result.stdout.strip()

    def _frame(self, command, **request):
        frame = _wire(self._run(command, "--json", "-", data=json.dumps(request)))
        if "changes_since" in request:
            _check(command in ("locate", "open") and frame.get("derived_bytes_to_reader") == 0
                   and frame.get("revocation_epoch") == request["changes_since"]["revocation_epoch"]
                   and _number(frame.get("committed_s")) and isinstance(frame.get("evidence"), list)
                   and re.fullmatch("[0-9a-f]{64}", frame["cursor"]) and "read_sigma" in frame)
            for row in frame["evidence"]:
                _check(_number(row["w"]) and row["w"] > 0 and 0 < row["seq"] <= frame["committed_s"])
                if row["event"] == "revoked":
                    _check(command == "locate" and set(row) == {"event", "seq", "w"})
                else:
                    _check(row["namespace"] in self._grants and row["instruction_authority"] == "none")
                    if command == "open":
                        _check(row["w"] == request["witness"] and row["kind"] == 1
                               and _sha(row["text"].encode()) == row["range_sha256"])
        else:
            _frame_proof(frame, command in ("locate", "collect") and request.get("fields") in ("index", "outline"))
        _delivery(frame)
        return frame

    def mcp_config(self) -> dict:
        return {"command": self.binary, "args": [*self._args, "serve", "--stdio"]}

    def ingest(self, text: str, *, namespace: str = "file", source: str | None = None,
               observed_us: int | None = None) -> dict:
        row = dict(text=text, namespace=namespace, auto_parent=True,
                   observed_us=int(time.time() * 1_000_000) if observed_us is None else observed_us,
                   source=source if source is not None else _sha(text.encode()))
        result = _wire(self._run("import", "--jsonl", "-", data=json.dumps(row) + "\n"))
        return dict(result, logical=result["logical_tags"][0], witness=result["witness_ids"][0])

    def remember(self, text: str, **action) -> dict:
        """Save an agent note. Only confirm() may assert owner authority."""
        return _wire(self._run("remember", "--agent", "--json", json.dumps(dict(action, text=text))))

    def confirm(self, text: str | None = None, **action) -> dict:
        if text is not None:
            action["text"] = text
        return _wire(self._run("remember", "--json", json.dumps(action)))

    def resolve(self, subject: str, *, scope: str, key: str, **options) -> dict:
        return self._frame("resolve", subject=subject, scope=scope, key=key, **options)

    def locate(self, query: str, **options) -> dict:
        return self._frame("locate", query=query, **options)

    def changes_since(self, *, revocation_epoch: int, after_seq=0, after_ts=None, **options) -> dict:
        change = dict(revocation_epoch=revocation_epoch, after_seq=after_seq, after_ts=after_ts)
        return self._frame("locate", changes_since=change, **options)

    def collect(self, query: str, **options) -> dict:
        return self._frame("collect", query=query, **options)

    def open(self, witness: int, **options) -> dict:
        _check(_number(witness) and witness > 0)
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
            page_identity = current, row["total_bytes"]
            _check(_number(row["w"]) and row["w"] == w and row["kind"] == 1 and row["derived"] is False
                   and row["offset"] == len(data) and identity in (None, page_identity))
            identity = page_identity
            part = row["text"].encode() if "text" in row else bytes.fromhex(row["bytes_hex"])
            _check(part and len(part) == row["length"] and _sha(part) == row["range_sha256"])
            data.extend(part)
            if len(data) >= row["total_bytes"]:
                _check(len(data) == row["total_bytes"] and _sha(data) == row["quote_sha256"])
                return Evidence(w, *current, data.decode())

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
        sigma = copy.deepcopy(frame.get("read_sigma"))
        if sigma is not None:
            sigma.update(opened=list(originals), delivered=list(originals))
        return Answer(question, text, [originals[w] for w in ids], ids.copy(), sigma)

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

    def forget_confirm(self, logical: str, plan: str) -> dict:
        preview = self.forget_preview(logical)
        if preview["plan"] != plan:
            raise ValueError("Unexpected erasure plan")
        before = self._store()
        seq = int(before["seq"])
        receipt = self._run("forget", "--format", "json", "--logical", logical, "--expected", plan)
        try:
            proof = _wire(receipt)
            after = self._store()
            _check(isinstance(proof, dict))
            location = proof.get("key_location", "legacy")
            kind = location.get("kind") if isinstance(location, dict) else location
            _check(proof["plan"] == plan
                   and all(_number(proof[k]) for k in ("seq", "epoch", "erased_units", "keys_destroyed"))
                   and proof["seq"] == seq + 1 == int(after["seq"]) and after["root"] != before["root"]
                   and proof["epoch"] > 0 and re.fullmatch("[a-f0-9]{64}", proof["journal"])
                   and proof["erased_units"] == proof["keys_destroyed"] == preview["target_count"]
                   == int(after["erased"]) - int(before["erased"]) and proof["projections_purged"] is True
                   and isinstance(kind, str) and kind.strip()
                   and proof.get("prior_copies", "not_addressed") == "not_addressed")
            removed = proof["erased_witness_ids"]
            _check(isinstance(removed, list) and removed and all(_number(w) and w > 0 for w in removed)
                   and all(a < b for a, b in zip(removed, removed[1:]))
                   and len(removed) == int(before["quotes"]) - int(after["quotes"]))
            for w in removed:
                frame = self.open(w, cursor=after["root"], length=4096)
                _check(frame["cursor"] == after["root"] and frame["revocation_epoch"] == proof["epoch"]
                       and frame["searchable_s"] == proof["seq"] and frame["evidence"] == []
                       and frame["pieces"] == frame["metadata_bytes_decrypted"] == frame["body_bytes_decrypted"] == 0)
            return dict(preview, sequence=proof["seq"], epoch=proof["epoch"], journal=proof["journal"],
                        witnesses=removed, key_location=location, bytes_decryptable=0, verified=True)
        except (ShiluError, OSError, ValueError, KeyError, TypeError) as error:
            raise ShiluError(f"Erasure committed but proof incomplete: {receipt}") from error

    def _dependencies(self, op, **fields):
        data = json.dumps(dict(protocol=1, op=op, **fields))
        frame = _wire(self._run("verify", "--dependencies", data=data))
        _check(type(frame["protocol"]) is int and frame["protocol"] == 1)
        if "error" in frame:
            raise ShiluError(frame["error"])
        _prefix(frame["head"])
        _check(_number(frame["checked_at_us"]) and frame["checked_at_us"] > 0)
        return frame

    def issue_receipt(self, conclusion: str, premises: Sequence[dict], *, coverage_scope=None) -> dict:
        frame = self._dependencies("issue", conclusion=conclusion, premises=list(premises), coverage_scope=coverage_scope)
        receipt = frame["result"]
        body = dict(receipt)
        _check(body.pop("receipt_sha256") == _receipt_hash(body) and receipt["conclusion"] == conclusion
               and _prefix(receipt) == _prefix(frame["head"]) and set(receipt["grants"]) == set(self._grants))
        return receipt

    def check_receipt(self, receipt: dict, *, coverage_scope=None) -> dict:
        try:
            row = self._dependencies("check", records=[receipt], coverage_scope=coverage_scope)["result"]
            return _checked(row, receipt["receipt_sha256"], receipt["conclusion"])
        except _ERRORS as exc:
            return _blocked(exc)

    def _chain_head(self, watermark_path):
        floor = _wire(Path(watermark_path).read_bytes())
        return _prefix(self._dependencies("prefix", floor=floor)["head"])

    def validate_chain(self, receipts, *, watermark_path=None) -> list[dict]:
        records = copy.deepcopy(list(receipts))
        try:
            expected = {n.get("receipt_id", n.get("receipt_sha256")): n for n in records}
        except (TypeError, AttributeError) as exc:
            raise ShiluError("Invalid envelope") from exc
        _check(len(records) == len(expected) and all(isinstance(k, str) for k in expected))
        if not records:
            return []
        path = Path(watermark_path or self._args[1] + ".dependency.floor")
        try:
            floor = _wire(path.read_bytes()) if watermark_path or path.exists() or any("cursor_seq" in n for n in records) else None
            rows = self._dependencies("chain", records=records, floor=floor)["result"]
            _check(isinstance(rows, list) and len(rows) == len(expected) and {r["receipt_id"] for r in rows} == expected.keys())
            if floor is not None:
                _check(_wire(path.read_bytes()) == floor)
            results = []
            for row in rows:
                key = row["receipt_id"]
                node = expected[key]
                if "receipt" in node:
                    _check(row["dependency_sha256"] == node["dependency_sha256"])
                payload = node.get("receipt", node)
                results.append(dict(_checked(row, key, payload["conclusion"], chain=True), receipt_id=key))
            return results
        except _ERRORS as exc:
            if isinstance(exc, ShiluError) and str(exc) in ("receipt_hash", "missing dependency", "dependency cycle"):
                raise
            return [dict(_blocked(exc), receipt_id=k) for k in expected]

    def affected_receipts(self, receipts, *, watermark_path=None) -> list[dict]:
        return [row for row in self.validate_chain(receipts, watermark_path=watermark_path) if not row["reusable"]]


_ERRORS = (ShiluError, OSError, ValueError, LookupError, TypeError, AttributeError, OverflowError)


def _blocked(exc):
    kind = "waterline_rollback" if str(exc) == "waterline_rollback" else "verification_failed"
    return dict(status="UNVERIFIABLE", reusable=False, conclusion=None, reasons=[dict(kind=kind)])


def _checked(row, key, conclusion, chain=False):
    ok = row["status"] == "VALID"
    reasons = row["reasons"]
    _check(row["receipt_id"] == key and _number(row["topological_depth"])
           and re.fullmatch("[a-f0-9]{64}", row["dependency_sha256"])
           and row["status"] in ("VALID", "INVALIDATED", "MUST_REREAD", "UNVERIFIABLE")
           and row["reusable"] is ok and isinstance(conclusion, str) and row["conclusion"] == (conclusion if ok else None)
           and isinstance(reasons, list) and bool(reasons) != ok
           and all(isinstance(r["kind"], str) and r["kind"] for r in reasons)
           and row["root_causes"] == ([] if row["status"] == "UNVERIFIABLE" else reasons))
    return dict(status=row["status"], reusable=ok, conclusion=row["conclusion"],
                reasons=[dict(kind=r["kind"]) for r in reasons] if chain else reasons)
