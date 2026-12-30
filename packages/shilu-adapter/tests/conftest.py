import json
import os
import subprocess
from pathlib import Path

import pytest

from shilu_adapter import Adapter, LocalProtocolClient, ReaderCapability


BINARY = Path(os.environ.get("SHILU_TEST_BINARY", Path(__file__).resolve().parents[3] / "target/release/shilu"))


class Fixture:
    def __init__(self, root):
        root.mkdir(mode=0o700)
        self.root = root
        self.paths = BINARY, root / "canonical.db", root / "trust"
        self.args = [BINARY, "--db", self.paths[1], "--trust", self.paths[2],
                     "--allow", "file,clip"]
        subprocess.run([*self.args, "init"], check=True)
        self.client = self.connect()
        self.domain = self.client.capabilities["domain_id"]
        self.cap = ReaderCapability(8192, ("text",), False, .9, .8, 1000, ("file",))

    def connect(self, mode="serve", writable=True):
        return LocalProtocolClient(*self.paths, allow=["file", "clip"], mode=mode,
                                   writable=writable)

    def add(self, text, ns="file", **metadata):
        request = dict(namespace=ns, text=text, source=text[:100], auto_parent=True, observed_us=9, private_meta=metadata)
        result = subprocess.run([*self.args, "import", "--jsonl", "-"], check=True,
                                input=json.dumps(request) + "\n", text=True, capture_output=True)
        return json.loads(result.stdout)["witness_ids"][0]

    def adapter(self, **kwargs):
        return Adapter(self.client, self.cap, domain_id=self.domain, **kwargs)

    def erase(self, w):
        plan = self.client.forget(witness=w)["plan"]
        return self.client.forget(witness=w, expected=plan)


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    fixture = Fixture(tmp_path / "alpha")
    with fixture.client:
        yield fixture
