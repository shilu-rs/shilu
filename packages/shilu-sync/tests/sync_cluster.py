import datetime as dt
import ipaddress
import json
import os
import queue
import socket
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from shilu_sync.common import encode
from shilu_sync.primary import NS, identity, readonly
from shilu_sync.wire import Device


def certificates(home):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    (home / "tls.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (home / "tls.key").chmod(0o600)
    (home / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def cli(home, command):
    return [sys.executable, "-m", "shilu_sync", "--home", str(home), command]


def invoke(home, command, data=None):
    return json.loads(
        subprocess.run(
            cli(home, command),
            input=encode(data),
            check=True,
            capture_output=True,
            timeout=20,
        ).stdout
    )


@contextmanager
def process(home, command):
    proc = subprocess.Popen(
        cli(home, command), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE
    )
    try:
        if command == "serve":
            ready = queue.Queue()
            threading.Thread(
                target=lambda: ready.put(proc.stdout.readline()), daemon=True
            ).start()
            address = json.loads(ready.get(timeout=10))["listening"][0]
            assert address[0] == "127.0.0.1"
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=10)
        proc.stdout.close()


class Cluster:
    def __init__(self, root):
        self.binary = Path(os.environ["SHILU_MEMO_BIN"])
        assert self.binary.is_absolute() and self.binary.is_file()
        self.host, self.a, self.b = [root / x for x in ("primary", "air", "windows")]
        for home in (self.host, self.a, self.b):
            home.mkdir(mode=0o700)
            Device.load(home, create=True)
        self.db = self.host / "canonical.db"
        self.rust("init")
        with readonly(self.db) as db:
            self.owner = identity(db)
        certificates(self.host)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        common = {
            "sync_url": f"https://127.0.0.1:{port}/v1/sync",
            "domain": "owner",
            "owner_id": self.owner,
        }
        self.server = dict(
            common,
            role="primary",
            owner_root=str(self.host),
            binary=str(self.binary),
            devices=[Device.load(x).public for x in (self.a, self.b)],
        )
        self.client = dict(
            common, role="satellite", primary=Device.load(self.host).public
        )
        (self.host / "sync.json").write_bytes(encode(self.server))
        for home in (self.a, self.b):
            (home / "ca.pem").write_bytes((self.host / "cert.pem").read_bytes())
            (home / "sync.json").write_bytes(encode(self.client))

    def rust(self, *args, data=None, allow=NS):
        cmd = [
            self.binary,
            "--db",
            self.db,
            "--trust",
            self.host / "trust",
            "--allow",
            allow,
            *args,
        ]
        return subprocess.run(
            cmd, input=encode(data), check=True, capture_output=True, timeout=30
        ).stdout.decode()
