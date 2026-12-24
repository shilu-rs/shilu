"""Only disposable stores under pytest's temporary directory are used here."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from contextlib import closing

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from shilu_rightbrain.memo import MemoClient


@pytest.fixture
def binary():
    default = Path(__file__).resolve().parents[3] / "target/release/shilu"
    path = Path(os.environ.get("SHILU_TEST_BINARY", default))
    assert path.is_file(), "build the release binary or supply SHILU_TEST_BINARY"
    return path.resolve()


class SyntheticStore:
    def __init__(self, binary, root):
        self.binary = binary
        self.db = root / "canonical.db"
        self.trust = root / "trust"
        self.memo = root / "memo.db"
        self.run("init")
        self.client = self.scoped("public", "work")
        self.tags = {}
        for w, namespace in enumerate(("public", "work", "public"), start=1):
            output = self.run(
                "clip", f"synthetic source {w}", "--namespace", namespace, "--source", f"source-{w}"
            )
            self.tags[w] = output.split("logical=")[1].strip()

    def scoped(self, *namespaces):
        return MemoClient(self.binary, self.db, self.trust, namespaces)

    def run(self, *args):
        result = subprocess.run(
            [self.binary, "--db", self.db, "--trust", self.trust, "--allow=public,work", *args],
            check=True,
            capture_output=True,
            text=True,
            env={"PATH": os.defpath},
            timeout=30,
        )
        return result.stdout

    def forget(self, w):
        command = ["forget", "--logical", self.tags[w]]
        plan = self.run(*command).split("plan=")[1].strip()
        assert "revoked" in self.run(*command, "--expected", plan)
        self.run("verify")

    def evidence(self, w):
        return json.loads(self.run("open", str(w)))["evidence"][0]

    def rows(self, sql, *params):
        with closing(sqlite3.connect(self.memo.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute(sql, params).fetchall()


@pytest.fixture
def store(binary, tmp_path):
    return SyntheticStore(binary, tmp_path)
