"""Live, positive-only decision receipts. Keep the receipt in trusted storage.

The portable SHA-256 detects edits. Issuer authentication belongs to the host.
Use a separate, durable watermark per store outside its backup/restore set.
A check describes one verified root, so recheck immediately before reuse.
"""
import json
import os
import re
import subprocess
import tempfile
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

from ._validation import decode_unique, require
from .decision_receipt import (DecisionReceipt, Domain, Head, Key as AuthorityKey,
                               PositiveRead, State as ReceiptState, validate)
from .operators import lock_fd


def _hash(payload):
    data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(data.encode()).hexdigest()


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


class _Store:
    def __init__(self, binary, db, trust, allow):
        self.allow = allow.split(",") if isinstance(allow, str) else list(allow)
        require(self.allow and all(isinstance(n, str) and n.strip() and "," not in n
                                   for n in self.allow), "missing grants")
        self.command = [binary, "--db", db, "--trust", trust, "--allow", ",".join(self.allow)]
        self.seq, self.root = self.verify()
        self.epoch = None

    def run(self, op, *args, data=None):
        return subprocess.run([*self.command, op, *args], input=data, capture_output=True,
                              timeout=30, check=True, encoding="utf-8").stdout.strip()

    def verify(self):
        result = re.fullmatch(r"PASS seq=(\d+) root=([a-f0-9]{64})(?: [a-z_]+=\d+)+", self.run("verify"))
        require(result and _number(int(result[1])), "unverified store")
        return int(result[1]), result[2]

    def frame(self, op, **request):
        raw = self.run(op, "--json", "-", data=json.dumps(dict(request, cursor=self.root)))
        frame = decode_unique(raw)
        epoch = frame["revocation_epoch"]
        require(frame["cursor"] == self.root and frame["searchable_s"] == self.seq
                and _number(epoch) and self.epoch in (None, epoch), "snapshot changed")
        self.epoch = epoch
        return frame

    def original(self, w, namespace, digest):
        data = bytearray()
        while True:
            page = self.frame("open", witness=w, offset=len(data), length=2048)
            if not data and page["evidence"] == [] and page["body_bytes_decrypted"] == 0:
                return None
            row, = page["evidence"]
            part = row["text"].encode() if "text" in row else bytes.fromhex(row["bytes_hex"])
            require(row["w"] == w and row["namespace"] == namespace and namespace in self.allow
                    and row["kind"] == 1 and row["derived"] is False and row["offset"] == len(data)
                    and row["quote_sha256"] == digest and part and len(part) == row["length"]
                    and sha256(part).hexdigest() == row["range_sha256"], "invalid original")
            data.extend(part)
            if len(data) >= row["total_bytes"]:
                require(len(data) == row["total_bytes"] and sha256(data).hexdigest() == digest,
                        "quote mismatch")
                return data.decode()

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

    def revisit(self, old):
        slot = _slot(old)
        frame = self.frame("resolve", **slot)
        reason = dict(key=slot["key"], old_w=old["witness_id"])
        if frame["unknown_after_erasure"]:
            return dict(reason, kind="premise_erased", revocation_epoch=self.epoch)
        if frame["conflict"] or len(frame["evidence"]) > 1:
            return dict(reason, kind="premise_conflict")
        if not frame["evidence"]:
            require(frame["reason"] == "no_evidence", "denied premise")
            return dict(reason, kind="premise_retired")
        row, = frame["evidence"]
        if row["w"] == old["witness_id"] and row["action"] == old["action_id"]:
            require(row["namespace"] == old["namespace"] and row["quote_sha256"] == old["quote_sha256"]
                    and not row["challenged"] and not frame["reason"]
                    and row["instruction_authority"] == "explicit", "inconsistent premise")
            text = self.original(row["w"], row["namespace"], row["quote_sha256"])
            if text is None:
                return dict(reason, kind="premise_erased", revocation_epoch=self.epoch)
            require(len(text.encode()) == old["length"] == row["total_bytes"], "length mismatch")
            return None
        current, text = self.active(slot, frame)
        return dict(reason, kind="premise_superseded", new_w=current["witness_id"],
                    new_text=text, new_quote_sha256=current["quote_sha256"])


def _floor(store, floor):
    seq, root, epoch = floor["head_seq"], floor["head_root"], floor["revocation_epoch"]
    require(_number(seq) and _number(epoch) and re.fullmatch("[0-9a-f]{64}", root), "invalid floor")
    require(store.seq >= seq and store.epoch >= epoch
            and (store.seq != seq or (store.root == root and store.epoch == epoch)), "waterline_rollback")


def _finish(store, watermark_path, *, issue=False):
    def stable():
        require(store.verify() == (store.seq, store.root), "snapshot changed")

    if watermark_path is None:
        return stable()
    path = Path(watermark_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_name(path.name + ".lock").open("a+b") as lock:
        lock_fd(lock.fileno())
        if path.exists() or not issue:
            _floor(store, decode_unique(path.read_bytes()))
        stable()
        head = dict(head_seq=store.seq, head_root=store.root, revocation_epoch=store.epoch)
        tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
        try:
            with tmp:
                tmp.write(json.dumps(head).encode())
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def _decision(store, payload):
    epoch = payload["revocation_epoch"]
    keys, reads = [], []
    for p in payload["premises"]:
        domain = Domain("native", p["namespace"], p["scope"])
        require(domain.namespace in store.allow and _number(p["action_id"]) and p["action_id"],
                "invalid grant or action")
        keys.append(AuthorityKey(domain, p["subject"], p["key"]))
        reads.append(PositiveRead(domain, p["witness_id"], 0, p["length"], p["quote_sha256"]))
    grants = tuple(dict.fromkeys(k.domain for k in keys))
    snapshot = (payload["head_root"], epoch, payload["head_seq"])
    receipt = DecisionReceipt(snapshot, epoch, grants, tuple(keys), tuple(reads), (),
                              answer_sha256=sha256(payload["conclusion"].encode()).hexdigest())
    issued = Head(snapshot, payload["head_seq"], epoch, payload["head_seq"], grants, snapshot)
    require(validate(receipt, issued) == ReceiptState.VALID, "invalid decision receipt")
    return receipt, issued


def _recheck(store, payload):
    receipt, issued = _decision(store, payload)
    reasons = [reason for p in payload["premises"] if (reason := store.revisit(p))]
    _floor(store, payload)
    live = (store.root, store.epoch, store.seq)
    head = replace(issued, snapshot=live, committed_s=store.seq)
    if store.epoch != receipt.revocation_epoch:
        require(validate(receipt, head) == ReceiptState.INVALIDATED, "invalid epoch transition")
        if not reasons:
            reasons.append(dict(kind="revocation_epoch_changed", revocation_epoch=store.epoch))
    elif not reasons:
        # Native verify supplies no change log. Only a complete, identical reread
        # can establish these positive dependencies again at a newer snapshot.
        refreshed = replace(receipt, snapshot=live)
        require(validate(refreshed, replace(head, base=live)) == ReceiptState.VALID,
                "unverified dependencies")
    return reasons


def issue_premise_receipt(binary, db, trust, allow, *, conclusion, premises, scope=None,
                          subject=None, key=None, watermark_path=None) -> dict:
    """Bind explicit address dictionaries or key strings with shared scope and subject."""
    require(isinstance(conclusion, str) and conclusion.strip() and isinstance(premises, (list, tuple))
            and premises, "conclusion and premises required")
    store = _Store(binary, db, trust, allow)
    bound = []
    for item in premises:
        slot = _slot(item, scope, subject, key)
        premise, _ = store.active(slot, store.frame("resolve", **slot))
        bound.append(premise)
    payload = dict(conclusion=conclusion, head_seq=store.seq, head_root=store.root,
                   revocation_epoch=store.epoch, premises=bound, grants=store.allow)
    _decision(store, payload)
    _finish(store, watermark_path, issue=True)
    return dict(payload, receipt_sha256=_hash(payload))


def check_premise_receipt(binary, db, trust, allow, receipt, *, watermark_path=None) -> dict:
    """Release the conclusion only after all dependencies pass at one live root."""
    try:
        payload = deepcopy(dict(receipt))
        digest = payload.pop("receipt_sha256")
        require(digest == _hash(payload), "receipt_hash")
        store = _Store(binary, db, trust, allow)
        require(payload["premises"] and payload["grants"] and set(payload["grants"]) <= set(store.allow)
                and all(p["namespace"] in store.allow for p in payload["premises"]), "missing grants")
        reasons = _recheck(store, payload)
        _finish(store, watermark_path)
        if reasons:
            return dict(status="INVALIDATED", reusable=False, conclusion=None, reasons=reasons)
        return dict(status="VALID", reusable=True, conclusion=payload["conclusion"], reasons=[])
    except (ValueError, LookupError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as exc:
        kind = str(exc) if str(exc) in ("waterline_rollback", "receipt_hash") else "verification_failed"
        return dict(status="UNVERIFIABLE", reusable=False, conclusion=None, reasons=[dict(kind=kind)])
