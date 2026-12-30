import json
import os
import subprocess

from shilu_rightbrain.native_reader import NativeReader

T = 1_710_000_000_000_000


def event(text, at=T, actor="author", observed=0, namespace="test"):
    return dict(namespace=namespace, text=text, occurred_from=at, observed_us=observed,
                private_meta=dict(actor=actor))


class Corpus:
    def __init__(self, binary, root, rows):
        self.binary, self.db, self.trust = binary, root / "canonical.db", root / "trust"
        self.run("init")
        data = "".join(json.dumps(dict(row, source=f"chat-{i}", version="v1")) + "\n"
                       for i, row in enumerate(rows))
        receipt = json.loads(self.run("import", "--jsonl", "-", data=data))
        self.tags = receipt["logical_tags"]
        self.run("index")

    def run(self, *args, data=None):
        return subprocess.run([self.binary, "--db", self.db, "--trust", self.trust,
                               "--allow", "test,other", *args], input=data, text=True, check=True,
                              capture_output=True, env={"PATH": os.defpath}, timeout=30).stdout

    def reader(self):
        return NativeReader(self.binary, self.db, self.trust, ["test", "other"])

    def forget(self, i=0):
        args = ("forget", "--logical", self.tags[i])
        plan = self.run(*args).split("plan=")[1].strip()
        assert "revoked seq=" in self.run(*args, "--expected", plan)
