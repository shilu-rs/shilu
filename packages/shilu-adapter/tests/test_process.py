import ast
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from shilu_adapter import OpenAITransport, ReaderCapability


SOURCE = Path(__file__).resolve().parents[1] / "src"


def test_import_boundary():
    for path in SOURCE.rglob("*.py"):
        code = path.read_text()
        assert "shilu_rightbrain" not in code and "shilu-rightbrain" not in code
        for node in ast.walk(ast.parse(code)):
            if isinstance(node, ast.Import):
                assert all(a.name.split(".")[0] in sys.stdlib_module_names for a in node.names)
            if isinstance(node, ast.ImportFrom) and not node.level:
                assert node.module.split(".")[0] in sys.stdlib_module_names
            if isinstance(node, ast.Call):
                assert getattr(node.func, "id", "") not in {"exec", "eval", "__import__"}
                assert getattr(node.func, "attr", "") != "import_module"


def test_standalone_jsonl_without_optional_layers(store, tmp_path):
    store.add("Orchid original")
    standalone = tmp_path / "standalone"
    shutil.copytree(SOURCE, standalone, ignore=shutil.ignore_patterns("guard.py", "layers.py", "__pycache__"))
    binary, db, trust = store.paths
    cmd = [sys.executable, "-S", "-m", "shilu_adapter", "--binary", binary, "--db", db,
           "--trust", trust, "--domain-id", store.domain, "--allow", "file",
           "--capability", store.cap.calibrated(long_context_stability=0, counter_evidence_habit=0).to_json()]
    rows = [dict(protocol=2, question="untrusted"), dict(protocol=1, question="Orchid", allow=["clip"]),
            dict(protocol=1, question="Orchid", slot=dict(scope="team", subject="Orchid", key="plan"))]
    proc = subprocess.run(cmd, input="".join(json.dumps(r) + "\n" for r in rows),
                          text=True, capture_output=True, check=True, cwd=tmp_path,
                          env=dict(os.environ, PYTHONPATH=str(standalone)))
    bad, grant, result = map(json.loads, proc.stdout.splitlines())
    assert not proc.stderr and bad == grant == dict(protocol=1, error="request_refused")
    assert result["evidence"][0]["text"] == "Orchid original"
    assert result["guard_calls"] == result["layer_calls"] == 0
    assert store.client.open(1)["evidence"][0]["text"] == "Orchid original"


def test_capability_round_trip_and_validation(store):
    cap = store.cap.calibrated(long_context_stability=.2, effective_window_tokens=512)
    assert ReaderCapability.from_json(cap.to_json()) == cap
    assert len(json.loads(cap.to_json())) == 7
    assert store.cap.effective_window_tokens != cap.effective_window_tokens
    for bad in (dict(latency_budget_ms=0), dict(counter_evidence_habit=float("nan")),
                dict(modalities="text"), dict(tool_use=1), dict(auth_clearance="file")):
        with pytest.raises(ValueError):
            cap.calibrated(**bad)


@pytest.mark.parametrize("stream", [True, False])
def test_openai_http_offline(monkeypatch, stream):
    tokens = []
    requests = []
    messages = [dict(role="user", content="兰")]

    class Fake:
        status = 200

        def __init__(self, host, port, timeout):
            assert host == "127.0.0.1" and port == 12345

        def request(self, method, path, body, headers):
            assert method == "POST" and path == "/v1/chat/completions"
            requests.append(json.loads(body))

        def getresponse(self):
            return self

        def read(self):
            return b'{"choices":[{"message":{"content":"AB"}}]}'

        def __iter__(self):
            yield b': comment\n'
            yield b'data: {"choices":[{"delta":{"content":"A"}}]}\n'
            assert tokens == ["A"]
            yield b'data: {"choices":[{"delta":{"content":"B"}}]}\n'
            yield b'data: [DONE]\n'

        def close(self):
            pass

    monkeypatch.setattr("http.client.HTTPConnection", Fake)
    send = OpenAITransport("http://127.0.0.1:12345/v1/chat/completions", "offline", stream=stream)
    assert send(messages, tokens.append) == "AB"
    assert requests == [dict(messages=messages, stream=stream, model="offline")]
    assert tokens == (["A", "B"] if stream else ["AB"])
