# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit synthetic bindings. Graph persistence belongs to the public Python host."""
import hashlib
import json
import sqlite3
import subprocess
import sys
from contextlib import closing, contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "packages/shilu-rightbrain/src"))
from shilu_rightbrain.dependency_graph import DependencyGraph
from shilu_rightbrain.dependency_graph import issue_premise_receipt

NS = "work"


class Failure(Exception):
    """Only static, public diagnostic labels may be passed here."""


def need(ok, label):
    if not ok:
        raise Failure(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def item(source, text, **extra):
    return dict(namespace=NS, source=source, text=text, **extra)


def slot(name):
    return dict(scope=NS, subject=name, key="dispatch")


def head(row):
    need(row["committed_s"] == row["searchable_s"], "read index lag")
    return row["committed_s"]


def exact(frame, witness, text):
    rows = frame["evidence"]
    return (len(rows) == 1 and rows[0]["w"] == witness and rows[0]["text"] == text
            and rows[0]["quote_sha256"] == digest(text.encode())
            and not frame["conflict"] and not frame["unknown_after_erasure"] and not frame["reason"])


def hidden(frame):
    return frame["evidence"] == [] and frame["body_bytes_decrypted"] == 0


class Store:
    def __init__(self, binary, root, *, create=False):
        self.binary, self.root = binary, root
        self.db, self.trust = root / "canonical.db", root / "trust"
        self.cmd = [binary, "--db", self.db, "--trust", self.trust, "--allow", NS]
        if create:
            root.mkdir(parents=True)
            self.run("init")
        self.binding = (binary, self.db, self.trust, [NS])
        self.graph = DependencyGraph(*self.binding)

    def run(self, *args, data=""):
        result = subprocess.run([*self.cmd, *args], input=data, text=True, capture_output=True)
        need(result.returncode == 0, "native " + args[0] + " failed")
        return result.stdout.strip()

    def verify(self, seq):
        need(self.run("verify").startswith(f"PASS seq={seq} "), "unexpected audit head")
        need(not any(self.root.rglob("*dependency.db")), "legacy graph database")

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute(statement, args).fetchall()

    def ingest(self, rows):
        data = "".join(json.dumps(row) + "\n" for row in rows)
        ack = json.loads(self.run("import", "--jsonl", "-", data=data))
        need(ack["inserted"] == len(rows) == len(set(ack["witness_ids"])), "import coverage")
        head(ack)
        return ack

    def remember(self, address, witness, **extra):
        action = dict(address, witness=witness, **extra)
        ack = json.loads(self.run("remember", "--json", json.dumps(action)))
        head(ack)
        return ack

    def issue(self, address, conclusion, parents=(), kind="synthetic.plan"):
        receipt = issue_premise_receipt(*self.binding, conclusion=conclusion, premises=[address])
        node = self.graph.register(receipt, depends_on=parents, action_kind=kind)
        return node["receipt_id"]

    def validate(self, key):
        row = self.graph.validate(key, grants=[NS])
        need(row.get("receipt_id") == key, "dependency identity")
        return row

    @contextmanager
    def session(self):
        # Use one inherited, sandboxed stdio process per immutable read phase.
        with subprocess.Popen([*self.cmd, "serve", "--stdio", "--mcp-structured"], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            serial = 0

            def read(name, **arguments):
                nonlocal serial
                serial += 1
                payload = dict(jsonrpc="2.0", id=serial, method="tools/call",
                               params=dict(name=name, arguments=arguments))
                child.stdin.write(json.dumps(payload).encode() + b"\n")
                child.stdin.flush()
                reply = json.loads(child.stdout.readline(65537))
                need(reply["id"] == serial and reply["jsonrpc"] == "2.0"
                     and not reply["result"].get("isError"), "stdio read failed")
                return reply["result"]["structuredContent"]

            try:
                yield read
            finally:
                child.stdin.close()
            need(child.wait() == 0, "stdio exit")
