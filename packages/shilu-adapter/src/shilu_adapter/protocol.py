"""Local evidence v1. Native CLI and MCP share one read request vocabulary."""
import hashlib
import json
import re
import subprocess
import threading
from pathlib import Path

VERSION = 1
MCP = "2025-06-18"
READ = ("locate", "collect", "open", "resolve")
OPERATIONS = (*READ, "status", "verify", "remember", "forget", "waterline", "index",
              "export", "doctor")


class ProtocolError(RuntimeError):
    """No native payload or stderr in errors passed to the host."""
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def require(condition):
    if not condition:
        raise ProtocolError("invalid or unavailable local evidence")


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class LocalProtocolClient:
    def __init__(self, binary, db, trust, *, allow, mode="serve", version=VERSION,
                 writable=False, timeout=120):
        require(isinstance(timeout, (int, float)) and 0 < timeout <= threading.TIMEOUT_MAX)
        self.timeout = timeout
        require(type(version) is int and version == VERSION and mode in ("cli", "serve"))
        require(isinstance(allow, (list, tuple)) and allow and all(
            isinstance(ns, str) and ns.strip() == ns and ns and "," not in ns for ns in allow))
        self.allow = frozenset(allow)
        self.mode = mode
        self.writable = writable
        self.args = [str(Path(binary).absolute()), "--db", str(Path(db).absolute()),
                     "--trust", str(Path(trust).resolve()), "--allow", ",".join(allow)]
        self._lock = threading.RLock()
        self._process = None
        self._id = 0
        self.capabilities = self.negotiate()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with self._lock:
            child, self._process = self._process, None
            if child:
                try:
                    child.stdin.close()
                    child.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    child.kill()
                    child.wait()
                finally:
                    child.stdout.close()

    def _cli(self, command, *args, data=None, plain=False, dependencies=False):
        proc = subprocess.run([*self.args, command, *args], encoding="utf-8",
                              input=encode(data) if data is not None else "",
                              capture_output=True, timeout=self.timeout)
        if dependencies and proc.returncode == 3:
            try:
                denial = json.loads(proc.stdout)
            except ValueError:
                denial = None
            if (isinstance(denial, dict) and denial.get("protocol") == VERSION
                    and denial.get("error") == "waterline_rollback"):
                raise ProtocolError("waterline_rollback")
        require(proc.returncode == 0 or dependencies and proc.returncode == 1)
        if plain:
            return proc.stdout.strip()
        frame = json.loads(proc.stdout)
        require(isinstance(frame, dict) and "error" not in frame)
        if dependencies:
            require(frame.get("protocol") == VERSION)
            if data["op"] == "check":
                result = frame["result"]
                require(result["status"] in ("VALID", "MUST_REREAD", "INVALIDATED")
                        and result["reusable"] is (result["status"] == "VALID")
                        and proc.returncode == int(not result["reusable"]))
        return frame

    def _rpc(self, method, **params):
        self._id += 1
        msg = dict(jsonrpc="2.0", method=method, params=params, id=self._id)
        child = self._process
        expired = threading.Event()

        def abort():
            expired.set()
            child.kill()

        timer = threading.Timer(self.timeout, abort)
        timer.start()
        try:
            child.stdin.write(encode(msg) + "\n")
            child.stdin.flush()
            line = child.stdout.readline()
        finally:
            timer.cancel()
            timer.join()
            if expired.is_set():
                raise ProtocolError("MCP timeout") from None
        require(line.endswith("\n"))
        reply = json.loads(line)
        require(reply.get("jsonrpc") == "2.0" and reply.get("id") == self._id
                and isinstance(reply.get("result"), dict) and not reply["result"].get("isError"))
        return reply["result"]

    def _start(self, version):
        self._process = subprocess.Popen(
            [*self.args, "serve", "--stdio", "--mcp-text-only"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8")
        try:
            hello = self._rpc("initialize", protocolVersion=MCP, capabilities={},
                              clientInfo=dict(name="shilu-adapter", version=str(VERSION)))
            require(hello["protocolVersion"] == MCP and hello["serverInfo"]["name"] == "shilu"
                    and hello["serverInfo"]["version"] == version)
            self._process.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            tools = {t["name"]: t["inputSchema"]["properties"]
                     for t in self._rpc("tools/list")["tools"]}
            require(set(READ) <= tools.keys() and "changes_since" in tools["open"]
                    and {"anchor_kind", "anchor_value", "changes_since"} <= tools["locate"].keys())
        except BaseException:
            self.close()
            raise

    def negotiate(self):
        with self._lock:
            info = self.export(op="diagnostics")
            require(info["schema"] == 7 and set(info["allow"]) == self.allow
                    and "visibility" in info["capabilities"])
            help_text = self._cli("--help", plain=True)
            commands = set(re.findall(r"^  ([a-z]+)\s", help_text, re.M))
            require(set(OPERATIONS) <= commands)
            if self.mode == "serve" and not self._process:
                self._start(info["version"])
            return dict(protocol=VERSION, kernel=info["version"], mode=self.mode,
                        operations=list(OPERATIONS), native=info["capabilities"],
                        store_id=info["store_id"], domain_id=info["domain_id"],
                        mcp=MCP if self.mode == "serve" else None, writable=self.writable)

    def _read(self, op, request):
        with self._lock:
            if self.mode == "cli":
                frame = self._cli(op, "--json", "-", data=request)
            else:
                if not self._process:
                    self.negotiate()
                try:
                    result = self._rpc("tools/call", name=op, arguments=request)
                    item, = result["content"]
                    require(item["type"] == "text")
                    frame = json.loads(item["text"])
                except BaseException:
                    self.close()
                    raise
        require(isinstance(frame["evidence"], list) and len(frame["cursor"]) == 64)
        receipt = frame["read_sigma"]
        for key in ("requested", "located", "authorized", "selected", "delivered"):
            if receipt.get(key) == "=opened":
                receipt[key] = list(receipt["opened"])
        require(receipt["delivered"] == [r["w"] for r in frame["evidence"]])
        for row in frame["evidence"]:
            require(type(row["w"]) is int and row["w"] > 0)
            if "namespace" in row:
                require(row["namespace"] in self.allow)
            if row.get("event") != "revoked":
                require(row["w"] in receipt["authorized"])
        if "changes_since" in request:
            require(frame["revocation_epoch"] == request["changes_since"]["revocation_epoch"]
                    and frame["derived_bytes_to_reader"] == 0)
        return frame

    def locate(self, **request):
        return self._read("locate", request)

    def collect(self, **request):
        return self._read("collect", request)

    def resolve(self, **request):
        return self._read("resolve", request)

    def open(self, witness=None, **request):
        if witness is not None:
            request["witness"] = witness
        return self._read("open", request)

    def export(self, **request):
        frame = self._cli("export", data=request)
        require(frame["protocol"] == VERSION)
        return frame

    def status(self):
        return self._cli("status", "--json")

    def waterline(self):
        return self._cli("waterline", "--format", "json")

    def doctor(self):
        return self._cli("doctor")

    def verify(self, **request):
        if not request:
            return self._cli("verify", plain=True)
        require(request.get("op") in ("issue", "prefix", "check") and "protocol" not in request)
        return self._cli("verify", "--dependencies", data=dict(protocol=VERSION, **request),
                         dependencies=True)

    def index(self, *, rebuild=False):
        require(self.writable)
        return self._cli("index", *(["--rebuild"] if rebuild else []), plain=True)

    def remember(self, *, agent=True, **action):
        require(self.writable and type(agent) is bool)
        return self._cli("remember", *(["--agent"] if agent else []), "--json", encode(action))

    def forget(self, *, witness=None, logical=None, expected=None):
        require((witness is None) != (logical is None))
        args = ["--witness", str(witness)] if witness is not None else ["--logical", logical]
        if expected is not None:
            require(self.writable)
            args.extend(["--expected", expected])
        return self._cli("forget", *args, "--format", "json")
