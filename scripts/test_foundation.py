"""Public Wave 1 contracts. Run against a built, isolated binary."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = os.getenv("SHILU_TEST_BINARY", ROOT / "target/debug/shilu")


class Foundation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = [BIN, "--db", tmp.name + "/db", "--trust", tmp.name + "/trust"]
        self.cli("init")

    def cli(self, *args, data=None, reject=False):
        result = subprocess.run([*self.base, *args], input=data, text=True, capture_output=True)
        self.assertEqual(bool(result.returncode), reject, (args, result.stderr))
        return result.stdout

    def test_ratchet(self):
        from v7_arch_ratchet import production_total, PRODUCTION_CRATES

        sizes = dict.fromkeys(sorted(PRODUCTION_CRATES), 4000)
        self.assertEqual(production_total(sizes), 20000)
        sizes["shilu-store"] += 1
        with self.assertRaises(SystemExit):
            production_total(sizes)

    def test_import_boundaries(self):
        from v7_arch_ratchet import ADAPTER, check_imports

        for root in ("dt_core", "dt_readers", "dt_adapters", "shilu_rightbrain"):
            path = ADAPTER / "candidate.py" if root == "shilu_rightbrain" else Path("tools/example.py")
            for code in (
                f"import os, {root}.helper as helper",
                f"def late():\n    from {root} import helper",
                f'__import__("{root}")',
                f'from importlib import import_module as load\nload(name="{root}.x")',
                f'import importlib as lib\nloader = lib.import_module\nloader("{root}")',
                f'importlib.import_module("{root[:3]}" + "{root[3:]}")',
                f'getattr(importlib, "import_module")("{root}")',
                f'load = getattr(importlib, "import_module")\nsecond = load\nsecond("{root}")',
            ):
                with self.subTest(code=code), self.assertRaises(SystemExit):
                    check_imports(path, code)
        check_imports(ADAPTER / "ok.py", "from . import guard\nimport json")
        check_imports(Path("example.py"), 'import dt_core_example\n# import dt_core')

    def test_docs(self):
        def write(*pages):
            row = dict(
                namespace="file",
                source="a.pdf",
                mode="document",
                records=[dict(logical="a.pdf", text=s) for s in pages],
            )
            return json.loads(self.cli("import", "--jsonl", "-", data=json.dumps(row)))

        a = write("ABC", "DEF")
        self.assertEqual(write("AB", "CDEF")["inserted"], 1)
        self.assertEqual(write("ABC", "DEF")["inserted"], 1)
        self.assertEqual(write("ABC", "DEF")["inserted"], 0)
        self.assertEqual(len(set(a["logical_tags"])), 1)

    def test_witness(self):
        self.cli("clip", "a" * 4096 + "surviving needle")
        self.cli("forget", reject=True)
        args = ("forget", "--witness", "1", "--format", "json")
        self.cli(*args, "--logical", "0" * 64, reject=True)
        p = json.loads(self.cli(*args))
        self.cli(*args, "--expected", "0" * 64, reject=True)
        self.cli("forget", "--witness", "2", "--expected", p["plan"], reject=True)
        r = json.loads(self.cli(*args, "--expected", p["plan"]))
        self.assertEqual(r["erased_witness_ids"], [1, 2])
        self.assertEqual(json.loads(self.cli("open", "3"))["evidence"][0]["text"], "surviving needle")
        self.cli("verify")

    def test_export(self):
        self.cli("clip", "one")
        a = json.loads(
            self.cli("remember", "--json", json.dumps(dict(scope="x", subject="y", key="z", text="two")))
        )
        args = ("forget", "--witness", str(a["witness"]), "--format", "json")
        p = json.loads(self.cli(*args))
        self.assertEqual(p["retired_action_ids"], [a["action"]])
        self.cli(*args, "--expected", p["plan"])

        def query(**kwargs):
            return json.loads(self.cli("export", data=json.dumps(kwargs)))

        r = query(op="visibility", witnesses=[1, 2])
        self.assertEqual((r["epoch"], r["seq"]), (1, 4))
        self.assertEqual([w["destroyed"] for w in r["rows"]], [False, True])
        self.assertEqual(query(op="authority", scope="x")["rows"][0]["erased"], True)
        erasures = query(op="erasures")
        self.assertRegex(erasures["domain_id"], "^[0-9a-f]{64}$")
        erasure = erasures["rows"][0]
        self.assertEqual(erasure["epoch"], 1)
        self.assertRegex(erasure["effects"][0]["witness"]["family"], "^[0-9a-f]{64}$")
        self.assertEqual(
            json.loads(self.cli("--allow", "file", "export", data='{"op":"visibility","witnesses":[1,2]}'))[
                "rows"
            ],
            [],
        )
        self.cli("export", data='{"op":"visibility","sql":"select 1"}', reject=True)

    def test_authority_scope_and_cut(self):
        slot = dict(scope="team", subject="orchid", key="day")

        def query(allow, **fields):
            return json.loads(
                self.cli("--allow", allow, "export", data=json.dumps(dict(op="authority", **fields)))
            )

        for ns in ("clip", "file"):
            self.cli("remember", "--json", json.dumps(dict(slot, text=ns, namespace=ns)))
        self.assertEqual(query("clip,file", as_of=2)["heads"][0]["active"], [1])
        self.assertTrue(query("clip,file")["heads"][0]["conflict"])
        restricted = query("clip")
        self.assertEqual(len(restricted["rows"]), 1)
        self.assertTrue(restricted["heads"][0]["incomplete"])
        self.assertFalse(restricted["heads"][0]["active"])
        self.assertEqual(query("file", key="other")["rows"], [])
        self.assertEqual(query("file", scope="other")["rows"], [])

    def test_derived_erasure(self):
        rows = [dict(logical="doc", kind=k, text=str(k)) for k in (1, 2, 3, 1)]
        self.cli(
            "import", "--jsonl", "-", data=json.dumps(dict(namespace="file", source="doc", records=rows))
        )
        args = ("forget", "--witness", "1", "--format", "json")
        p = json.loads(self.cli(*args))
        r = json.loads(self.cli(*args, "--expected", p["plan"]))
        self.assertEqual(r["erased_witness_ids"], [1, 2, 3])
        self.assertEqual(json.loads(self.cli("open", "4"))["evidence"][0]["w"], 4)
        self.cli("verify")

    def test_beacon(self):
        self.cli(
            "serve",
            "--stdio",
            data=json.dumps(
                dict(jsonrpc="2.0", id=1, method="initialize", params=dict(clientInfo=dict(name="A")))
            )
            + "\n",
        )

        def status(name, allow="clip,file", write=False):
            return json.loads(
                self.cli(
                    "--allow",
                    allow,
                    "export",
                    data=json.dumps(dict(op="diagnostics", client_name=name, allow_write=write)),
                )
            )["beacon"]

        self.assertTrue(status("A")["handshake"])
        self.assertFalse(status("A")["first_read"])
        self.assertFalse(status("A", write=True)["handshake"])
        self.assertFalse(status("B")["handshake"])
        self.assertFalse(status("A", "file")["handshake"])
        init = dict(jsonrpc="2.0", id=1, method="initialize", params=dict(clientInfo=dict(name="A")))
        read = dict(
            jsonrpc="2.0",
            id=2,
            method="tools/call",
            params=dict(name="locate", arguments=dict(query="probe")),
        )
        self.cli("serve", "--stdio", data="".join(json.dumps(x) + "\n" for x in (init, read)))
        self.assertTrue(status("A")["first_read"])
        self.assertFalse(status("B")["first_read"])
        self.assertFalse(status("A", write=True)["first_read"])
        self.assertFalse(status("A", "clip")["first_read"])

    def test_execute(self):
        import hashlib

        slot = dict(scope="team", subject="orchid", key="release")
        self.cli("remember", "--json", json.dumps(dict(slot, text="approved", valid_at=1)))

        def verifier(**request):
            return json.loads(
                self.cli("verify", "--dependencies", data=json.dumps(dict(protocol=1, **request)))
            )

        receipt = verifier(op="issue", premises=[slot], conclusion="deploy")["result"]

        def binding(argv):
            raw = json.dumps(argv, separators=(",", ":"), ensure_ascii=False).encode()
            return dict(
                action_sha256=hashlib.sha256(raw).hexdigest(),
                authorization_version="deploy/v1",
                valid_at=1,
                known_at=receipt["head_seq"],
            )

        action = ["deploy", "A"]
        registered = verifier(op="register", receipt=receipt, binding=binding(action))
        target = registered["result"]["receipt_id"]
        pin = registered["head"]["dependency_versions"][target]
        request = dict(
            protocol=1,
            op="execute",
            stored=True,
            records=registered["records"],
            floor=registered["head"],
            target=target,
            binding=binding(action),
            expected_dependency_sha256=pin,
        )
        self.assertEqual(
            json.loads(self.cli("execute", data=json.dumps(request)))["result"]["status"], "VALID"
        )
        recipe = (ROOT / "docs/recipes/G5_GATEHOOKS.md").read_text().split("```python\n")[1].split("```")[0]
        helpers = {}
        exec(compile(recipe, "G5_GATEHOOKS.md", "exec"), helpers)
        check = helpers["check_action"]
        base = [
            BIN,
            self.base[2],
            self.base[4],
            registered["records"],
            registered["head"],
            registered["result"],
        ]
        check(*base, action)
        with self.assertRaises(subprocess.CalledProcessError):
            check(*base, ["deploy", "B"])
        for patch in [
            dict(binding=binding(["deploy", "B"])),
            dict(expected_dependency_sha256="0" * 64),
            dict(op="chain"),
        ]:
            failure = self.cli("execute", data=json.dumps({**request, **patch}), reject=True)
            self.assertEqual(json.loads(failure)["error"], "authorization_mismatch")

    def test_release(self):
        self.assertNotIn("--with-cli", (ROOT / "scripts/install.sh").read_text())
        self.assertIn('"op":"execute"', (ROOT / "docs/recipes/G5_GATEHOOKS.md").read_text())


if __name__ == "__main__":
    unittest.main()
