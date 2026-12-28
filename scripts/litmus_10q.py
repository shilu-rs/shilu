#!/usr/bin/env python3
"""Run ten offline v7 questions against --binary PATH. Only stdout carries the report."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ADDRESS = {"scope": "work", "subject": "self", "key": "route"}
BLOCKED = "blocked_by_policy_or_conflict"
A = "Approve route Amber"
B = "Adopt route Cobalt"


class Failure(Exception):
    """A safe diagnostic that contains no native output or local paths."""


def check(ok, message):
    if not ok:
        raise Failure(message)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def file_digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def only(frame):
    rows = frame["evidence"]
    check(isinstance(rows, list) and len(rows) == 1, "expected one witness")
    return rows[0]


def empty(frame, reason):
    check(frame["evidence"] == [] and frame["reason"] == reason, f"expected {reason}")


class Store:
    def __init__(self, binary, root):
        self.binary = binary
        self.root = root
        self.run("init")

    def run(self, *args, data="", allow="notes", reject=None):
        result = subprocess.run(
            [self.binary, "--db", "canonical.db", "--trust", "trust", "--allow", allow, *args],
            cwd=self.root, input=data, capture_output=True, encoding="utf-8", timeout=20,
            env={**dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TMP", "TEMP"), self.root),
                 "PATH": os.defpath},
        )
        if reject:
            check(result.returncode == 1 and reject in result.stderr and not result.stdout,
                  f"{args[0]} did not reject with {reject}")
        else:
            check(result.returncode == 0, f"{args[0]} exited {result.returncode}")
        return result.stdout

    def read(self, op, *, allow="notes", **args):
        return json.loads(self.run(op, "--json", "-", data=json.dumps(args), allow=allow))

    def ingest(self, source, text):
        record = dict(namespace="notes", source=source, text=text, idempotency_key=source,
                      private_meta=dict(actor="owner", audience_ref="owner", forward_origin="direct"))
        receipt = json.loads(self.run("import", "--jsonl", "-", data=json.dumps(record) + "\n"))
        check(receipt["committed_s"] == receipt["searchable_s"], "import not searchable")
        return receipt

    def add(self, source, text):
        receipt = self.ingest(source, text)
        check(receipt["inserted"] == 1, "missing insert")
        w, = receipt["witness_ids"]
        tag, = receipt["logical_tags"]
        check(type(w) is int and w > 0 and re.fullmatch("[0-9a-f]{64}", tag), "bad receipt")
        return w, tag

    def remember(self, w, *, allow="notes", reject=None, op="ASSERT", **fields):
        payload = dict(**ADDRESS, witness=w, op=op, **fields)
        raw = self.run("remember", "--json", json.dumps(payload), allow=allow, reject=reject)
        if not reject:
            result = json.loads(raw)
            check(result["committed_s"] == result["searchable_s"], "write not searchable")
            return result

    def head(self, w, text, action):
        frame = self.read("resolve", **ADDRESS)
        row = only(frame)
        check(frame["reason"] is None and frame["conflict"] is False
              and frame["unknown_after_erasure"] is False and row["w"] == w
              and row["text"] == text and row["quote_sha256"] == digest(text)
              and row["instruction_authority"] == "explicit" and row["challenged"] is False
              and row["action"] == action, "wrong active decision")
        return frame["cursor"]

    def approve(self):
        w, _ = self.add("a", A)
        action = self.remember(w, expected_head_w=0)["action"]
        self.head(w, A, action)
        return w, action

    def replace(self, a, action):
        b, tag = self.add("b", B)
        receipt = self.remember(b, op="SUPERSEDE", target=action, expected_head_w=a,
                                expected_sha256=digest(A))
        check(action < receipt["retired_action"] < receipt["action"], "missing explicit retirement")
        self.head(b, B, receipt["action"])
        return b, tag, receipt["action"]

    def forget(self, tag):
        args = ("forget", "--logical", tag)
        preview = self.run(*args)
        plan = re.fullmatch(r"targets=1 plan=([0-9a-f]{64})\n", preview)
        check(plan, "expected single-target preview")
        receipt = self.run(*args, "--expected", plan[1])
        check(receipt.startswith(preview + "revoked seq="), "missing revocation receipt")


def retry(db):
    """Does retrying an import preserve the witness and commit sequence?"""
    first = db.ingest("retry", "Orchid receipt")
    again = db.ingest("retry", "Orchid receipt")
    check(first["inserted"] == 1 and again["inserted"] == 0 and again["skipped_idempotent"] == 1
          and first["committed_s"] == again["committed_s"]
          and first["witness_ids"] == again["witness_ids"] == [1], "duplicate import")
    found = db.read("locate", query="Orchid")
    check(found["total"] == 1 and only(found)["w"] == 1, "retry changed search results")


def provenance(db):
    """Can a search hit be reopened with the original bytes, author and audience?"""
    text = "Larch field notes — 合成记录"
    w, _ = db.add("source", text)
    hit = only(db.read("locate", query="Larch"))
    opened = only(db.read("open", witness=hit["w"]))
    check(hit["source"] == opened["source"] and re.fullmatch("[0-9a-f]{64}", hit["source"]),
          "source mismatch")
    for row in (hit, opened):
        check(row["w"] == w and row["namespace"] == "notes" and row["text"] == text
              and row["quote_sha256"] == row["range_sha256"] == digest(text)
              and row["actor"] == "owner" and row["audience"] == ["owner"]
              and row["forward_origin"] == "direct" and row["derived"] is False
              and row["instruction_authority"] == "none", "unverified provenance")


def scope_denial(db):
    """Can a public-only host be prevented from reading or promoting a work decision?"""
    w, action = db.approve()
    for op, args in [("open", {"witness": w}), ("locate", {"query": "Amber"}),
                     ("resolve", ADDRESS), ("open", {"witness": w, "namespaces": ["notes"]})]:
        frame = db.read(op, allow="public", **args)
        empty(frame, "no_evidence" if op == "locate" else BLOCKED)
        check(frame["body_bytes_decrypted"] == 0 and "Amber" not in json.dumps(frame),
              "denied content exposed")
    db.remember(w, allow="public", reject="policy")
    empty(db.read("resolve", **{**ADDRESS, "scope": "personal"}), "no_evidence")
    db.head(w, A, action)


def pagination(db):
    """Does a cursor page through a snapshot and fail once that snapshot changes?"""
    left, _ = db.add("west", "Lantern west")
    right, _ = db.add("east", "Lantern east")
    first = db.read("locate", query="Lantern", limit=1)
    args = dict(query="Lantern", limit=1, cursor=first["cursor"], start=first["next_start"])
    second = db.read("locate", **args)
    check(first["total"] == second["total"] == 2 and args["start"] == 1
          and {only(first)["w"], only(second)["w"]} == {left, right}, "invalid page")
    db.add("north", "Lantern north")
    empty(db.read("locate", **args), BLOCKED)
    check(db.read("locate", query="Lantern")["total"] == 3, "missing new snapshot")


def conflict(db):
    """Do competing assertions expose both witnesses and flag the conflict?"""
    a, _ = db.approve()
    b, _ = db.add("b", B)
    db.remember(b)
    frame = db.read("resolve", **ADDRESS)
    check(frame["conflict"] is True and frame["reason"] == BLOCKED
          and sorted(row["w"] for row in frame["evidence"]) == [a, b], "hidden conflict")


def supersede_forget(db):
    """After approving A, retiring A and adopting B via SUPERSEDE, does hard-forgetting B leave no active decision?"""
    a, action = db.approve()
    b, tag, _ = db.replace(a, action)
    db.forget(tag)

    def unknown():
        frame = db.read("resolve", **ADDRESS)
        empty(frame, BLOCKED)
        check(frame["unknown_after_erasure"] is True and frame["conflict"] is False,
              "missing erasure marker")
        empty(db.read("open", witness=b), BLOCKED)
        empty(db.read("locate", query="Cobalt"), "no_evidence")
        old = only(db.read("open", witness=a))
        check(old["text"] == A and old["instruction_authority"] == "none", "lost A's history")

    unknown()
    db.run("index", "--rebuild")
    check(re.search(r"\bPASS\b.*\blive=1 erased=1 quotes=1\b", db.run("verify")),
          "wrong live/erased counts")
    unknown()


def stale_head(db):
    """Is a writer still expecting A rejected after B takes its place?"""
    a, action = db.approve()
    b, _, current = db.replace(a, action)
    c, _ = db.add("c", "Adopt route Jade")
    cursor = db.head(b, B, current)
    # Keep the target and hash current so only the stale witness can cause rejection.
    db.remember(c, op="SUPERSEDE", target=current, expected_head_w=a, expected_sha256=digest(B),
                reject=f"optimistic_conflict: expected_head_w={a}, actual={b}")
    check(db.head(b, B, current) == cursor, "stale write advanced the store")


def stale_digest(db):
    """Does a mismatched quote hash prevent replacement even with the right head?"""
    a, action = db.approve()
    b, _ = db.add("b", B)
    cursor = db.head(a, A, action)
    db.remember(b, op="SUPERSEDE", target=action, expected_head_w=a, expected_sha256=digest(B),
                reject="optimistic_conflict: expected_sha256 mismatch")
    check(db.head(a, A, action) == cursor, "bad digest advanced the store")


def memo_erasure(db):
    """Does forgetting one source remove its derived memo and preserve unrelated proof?"""
    a, tag = db.add("a", A)
    b, _ = db.add("b", B)
    for w, text in [(a, "Amber summary"), (b, "Cobalt summary")]:
        payload = dict(theta=digest(text), result_kind="summary", witnesses=[w], text=text)
        db.run("memo", "seal", "--json", "-", data=json.dumps(payload))
    items = json.loads(db.run("view"))["items"]
    check(len(items) == 2 and {item["text"] for item in items} == {"Amber summary", "Cobalt summary"},
          "missing sealed memo")
    for item in items:
        w, original = {"Amber summary": (a, A), "Cobalt summary": (b, B)}[item["text"]]
        check(item["derived"] is True and item["instruction_authority"] == "none"
              and item["proof"] == [{"w": w, "quote_sha256": digest(original)}], "bad memo proof")
    db.forget(tag)
    survivor, = json.loads(db.run("view"))["items"]
    check(survivor["text"] == "Cobalt summary" and survivor in items, "wrong surviving memo")


def mcp_stdio(db):
    """Does MCP stdio require write opt-in and return the same evidence as the CLI?"""
    w, _ = db.add("a", A)
    write = dict(**ADDRESS, witness=w, op="ASSERT", expected_head_w=0)
    calls = [("remember", write), ("open", {"witness": w})]
    frames = [dict(jsonrpc="2.0", method="tools/call", id=i, params=dict(name=name, arguments=args))
              for i, (name, args) in enumerate(calls, 1)]
    data = "".join(json.dumps(frame) + "\n" for frame in frames)
    for flags in [(), ("--allow-write",)]:
        output = db.run("serve", "--stdio", "--mcp-structured", *flags, data=data)
        response, opened = map(json.loads, output.splitlines())
        check(response["jsonrpc"] == opened["jsonrpc"] == "2.0"
              and response["id"] == 1 and opened["id"] == 2, "wrong MCP envelope")
        check("error" not in opened and not opened["result"].get("isError"), "MCP open failed")
        if flags:
            check("error" not in response and not response["result"].get("isError"),
                  "MCP remember failed")
            action = response["result"]["structuredContent"]["action"]
            db.head(w, A, action)
        else:
            check(response["error"]["code"] == -32602 and "result" not in response,
                  "MCP write not denied")
            empty(db.read("resolve", **ADDRESS), "no_evidence")
        result = opened["result"]
        check(re.fullmatch("shilu-v7-frame:[0-9a-f]{64}", result["content"][0]["text"])
              and result["structuredContent"] == db.read("open", witness=w)
              and only(result["structuredContent"])["text"] == A, "MCP evidence mismatch")


QUESTIONS = (retry, provenance, scope_denial, pagination, conflict, supersede_forget,
             stale_head, stale_digest, memo_erasure, mcp_stdio)


def run(binary):
    pin = {"script_sha256": file_digest(Path(__file__)), "binary_sha256": None}
    try:
        if binary.is_file():
            pin["binary_sha256"] = file_digest(binary)
    except OSError:
        pass
    results = []
    for question in QUESTIONS:
        result = {"id": question.__name__, "question": question.__doc__, "status": "FAIL"}
        try:
            check(pin["binary_sha256"], "cannot read binary")
            with tempfile.TemporaryDirectory(prefix="shilu-litmus-", dir=os.getenv("TMPDIR")) as root:
                question(Store(binary, root))
            check(file_digest(binary) == pin["binary_sha256"], "binary changed during run")
            result["status"] = "PASS"
        except Exception as exc:
            result["error"] = str(exc) if isinstance(exc, Failure) else type(exc).__name__
        results.append(result)
    passed = sum(row["status"] == "PASS" for row in results)
    ok = passed == len(results) == 10 and len({r["id"] for r in results}) == 10
    return {"status": "PASS" if ok else "FAIL", "local_pin": pin,
            "passed": passed, "questions": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="local Rust shilu executable")
    args = parser.parse_args()
    report = run(args.binary.absolute())
    print(json.dumps(report))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
