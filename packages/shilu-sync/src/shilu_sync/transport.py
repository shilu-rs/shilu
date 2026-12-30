import asyncio
import http.client
import inspect
import json
import os
import secrets
import sqlite3
import ssl
import time
from urllib.parse import urlsplit

from aiohttp import web
from nacl.exceptions import CryptoError

from .common import local, number, private_home, require, token, transaction
from .primary import LOCK_TIMEOUT, Primary, anchor, epoch, erased, identity, readonly
from .wire import LIMIT, WINDOW, Device, public_key

CONNECT_TIMEOUT = 3
REPLY_TIMEOUT = 30


def role_home(root, config, role):
    require(config.get("domain") == "owner" and config.get("role") == role)
    root = private_home(root)
    other = "requests.sqlite" if role == "satellite" else "satellite.sqlite"
    require(not local(root / other, optional=True).exists())
    return root


def endpoint(url):
    require(
        isinstance(url, str) and url.isascii() and all(32 < ord(c) < 127 for c in url)
    )
    parsed = urlsplit(url)
    require(
        parsed.scheme == "https"
        and parsed.hostname
        and parsed.username is None
        and not parsed.query
        and not parsed.fragment
        and parsed.port != 0
        and not parsed.path.startswith("//")
        and "{" not in url
        and "}" not in url
    )
    return parsed


class Remote:
    def __init__(self, root, config):
        root = role_home(root, config, "satellite")
        self.device = Device.load(root)
        self.peer = public_key(config["primary"])
        self.url = endpoint(config["sync_url"])
        self.ssl = ssl.create_default_context(cafile=local(root / "ca.pem"))
        self.ssl.minimum_version = ssl.TLSVersion.TLSv1_2

    def call(self, request):
        nonce, packet = self.device.seal(self.peer, request)
        client = http.client.HTTPSConnection(
            self.url.hostname, self.url.port, timeout=CONNECT_TIMEOUT, context=self.ssl
        )
        try:
            client.request(
                "POST",
                self.url.path or "/",
                packet,
                {"Content-Type": "application/json"},
            )
            # Pull may open an entire page of witnesses on the primary.
            if client.sock is not None:
                client.sock.settimeout(REPLY_TIMEOUT)
            response = client.getresponse()
            if response.status != 200:
                raise ConnectionError("sync rejected")
            try:
                _, _, body = self.device.open(
                    response.read(LIMIT + 1), {self.peer}, nonce
                )
            except (
                CryptoError,
                ValueError,
                TypeError,
                AttributeError,
                KeyError,
                RecursionError,
            ):
                raise ConnectionError("unverified sync response") from None
            return body
        finally:
            client.close()


class Service:
    def __init__(self, root, config, *, post_forget=None):
        root = role_home(root, config, "primary")
        if post_forget is not None:
            require(callable(post_forget) and not inspect.iscoroutinefunction(post_forget))
        self.post_forget = post_forget
        self.device = Device.load(root)
        self.peers = {public_key(key) for key in config["devices"]}
        require(self.peers and self.device.public not in self.peers)
        self.state = root / "requests.sqlite"
        with transaction(self.state) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS binding(id INTEGER PRIMARY KEY, "
                "device, owner, cleaned_s INTEGER NOT NULL DEFAULT 0)"
            )
            binding = self.device.public, token(config["owner_id"], 128)
            db.execute(
                "INSERT OR IGNORE INTO binding(id,device,owner) VALUES(1,?,?)", binding
            )
            pinned = db.execute(
                "SELECT device,owner FROM binding WHERE id=1"
            ).fetchone()
            require(pinned == binding)
            # Legacy tables without cleaned_s need reconciliation of all
            # earlier erasures once; keep the pinned identity and replay state.
            if "cleaned_s" not in {r[1] for r in db.execute("PRAGMA table_info(binding)")}:
                db.execute("ALTER TABLE binding ADD COLUMN cleaned_s INTEGER NOT NULL DEFAULT 0")
            # Reject a rebound home before opening a different canonical store.
            self.primary = Primary(
                config["binary"],
                config["owner_root"],
                config["owner_id"],
                config.get("trust"),
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS seen(peer,nonce,expires,PRIMARY KEY(peer,nonce))"
            )
            db.execute("CREATE INDEX IF NOT EXISTS expiry ON seen(expires)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS permits(id PRIMARY KEY,peer,epoch,expires)"
            )

    def handle(self, packet):
        peer, nonce, request = self.device.open(packet, self.peers)
        # Serialize across service processes too. Rust idempotency covers a crash
        # after import but before this transaction commits.
        with transaction(self.state) as state:
            now = time.time()
            state.execute("DELETE FROM seen WHERE expires<?", (now,))
            state.execute("DELETE FROM permits WHERE expires<?", (now,))
            state.execute(
                "INSERT INTO seen VALUES(?,?,?)", (peer, nonce, now + 2 * WINDOW)
            )
            with self.primary.writer_gate(), readonly(self.primary.path) as db:
                reply, current = self._respond(state, db, peer, nonce, request)
                # Preserve the existing cleanup sequence across upgrades. Wire
                # epochs count revocations, while cleaned_s is a batch anchor.
                cleaned_through = db.execute(
                    "SELECT s FROM revocation WHERE v=?", (current,)
                ).fetchone()[0] if current else 0
            if self.post_forget is not None:
                # Rust can commit before a timeout, crash or callback failure.
                # Reconcile all revocations on the next request, even a purge
                # that will remove the original forget from the peer's outbox.
                (cleaned,) = state.execute(
                    "SELECT cleaned_s FROM binding WHERE id=1"
                ).fetchone()
                require(cleaned_through >= cleaned)
                if cleaned_through > cleaned:
                    outcome = self.post_forget()
                    if outcome is False or inspect.isawaitable(outcome):
                        raise RuntimeError("post-forget cleanup incomplete")
                    state.execute(
                        "UPDATE binding SET cleaned_s=? WHERE id=1", (cleaned_through,)
                    )
            return reply

    def _respond(self, state, db, peer, nonce, request):
        with self.primary.checked_head(db) as initial:
            owner = identity(db)
            require(owner == self.primary.owner_id == request["owner_id"])
            previous = request.get("anchor")
            if previous is not None:
                require(previous == anchor(db, previous["committed_s"]))
            before = epoch(db)
            if request["action"] not in ("push", "pull"):
                result = self.dispatch(state, db, peer, before, request)
                result.update(anchor=initial, epoch=before, owner_id=owner)
                return self.device.seal(peer, result, nonce)[1], before

        # Both push and pull run Rust. Never hold a shared journal lock here.
        result = self.dispatch(state, db, peer, before, request)
        with self.primary.checked_head(db) as head:
            current = epoch(db)
            if request["action"] == "pull" and (head != initial or current != before):
                result = {"retry": True}
            result.update(anchor=head, epoch=current, owner_id=owner)
            return self.device.seal(peer, result, nonce)[1], current

    def dispatch(self, state, db, peer, current, req):
        match req["action"]:
            case "purge":
                page = erased(db, req["after"])
                if not page["more"]:
                    permit = secrets.token_hex(16)
                    state.execute(
                        "INSERT INTO permits VALUES(?,?,?,?)",
                        (permit, peer, current, time.time() + WINDOW),
                    )
                    page["permit"] = permit
                return page
            case "push":
                used = state.execute(
                    "DELETE FROM permits WHERE id=? AND peer=? AND epoch=?",
                    (token(req["permit"], 32), peer, current),
                )
                if not used.rowcount:
                    return {"retry": True}
                return self.primary.apply(db, req["operation"])
            case "pull" | "memos":
                if current != number(req["epoch"]):
                    return {"retry": True}
                if req["action"] == "pull":
                    return self.primary.records(db, req["after"])
                return self.primary.memos(db, req["after"], req["known"])
            case _:
                raise ValueError("unknown action")


async def serve(root, config, *, post_forget=None):
    root = role_home(root, config, "primary")
    url = endpoint(config["sync_url"])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_key = local(root / "tls.key")
    require(os.name == "nt" or not tls_key.stat().st_mode & 0o077)
    if "port" in config:
        require(type(config["port"]) is int and 1 <= config["port"] <= 65535)
    context.load_cert_chain(local(root / "cert.pem"), tls_key)
    service = Service(root, config, post_forget=post_forget)
    lock = asyncio.Lock()

    async def post(request):
        if request.content_type != "application/json" or request.headers.get(
            "Content-Encoding"
        ):
            raise web.HTTPBadRequest()
        try:
            async with asyncio.timeout(5):
                packet = await request.read()
            async with asyncio.timeout(LOCK_TIMEOUT):
                await lock.acquire()
            try:
                result = await asyncio.to_thread(service.handle, packet)
            finally:
                lock.release()
        except (
            CryptoError,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
            OverflowError,
            RecursionError,
            sqlite3.IntegrityError,
        ):
            raise web.HTTPForbidden() from None
        except Exception:  # noqa: BLE001 - never expose local failure details
            # No request, witness or local diagnostics in HTTP errors or logs.
            raise web.HTTPServiceUnavailable() from None
        return web.Response(
            body=result,
            content_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    app = web.Application(
        client_max_size=LIMIT, handler_args={"auto_decompress": False}
    )
    app.router.add_post(url.path or "/", post)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    try:
        site = web.TCPSite(
            runner,
            config.get("bind", "127.0.0.1"),
            config.get("port", url.port or 443),
            ssl_context=context,
        )
        await site.start()
        print(json.dumps({"listening": runner.addresses}), flush=True)
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
