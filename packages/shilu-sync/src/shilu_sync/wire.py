"""Only public device IDs and authenticated ciphertext cross the relay."""

import base64
import json
import os
import secrets
import time
from dataclasses import dataclass

from nacl.bindings import crypto_core_ed25519_is_valid_point
from nacl.public import SealedBox
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey

from .common import encode, local, number, private_home, require, token

LIMIT = 4 * 1024 * 1024
WINDOW = 90


def public_key(value):
    require(crypto_core_ed25519_is_valid_point(bytes.fromhex(token(value))))
    return value


@dataclass(frozen=True, repr=False)
class Device:
    signer: SigningKey
    vault: SecretBox

    @classmethod
    def load(cls, root, *, create=False):
        path = private_home(root) / "device.key"
        if create:
            with os.fdopen(
                os.open(
                    path,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                    0o600,
                ),
                "wb",
            ) as f:
                f.write(secrets.token_bytes(64))
                f.flush()
                os.fsync(f.fileno())
        local(path)
        require(os.name == "nt" or path.stat().st_mode & 0o077 == 0)
        raw = path.read_bytes()
        require(len(raw) == 64)
        return cls(SigningKey(raw[:32]), SecretBox(raw[32:]))

    @property
    def public(self):
        return bytes(self.signer.verify_key).hex()

    def seal(self, recipient, body, reply_to=None):
        recipient = token(recipient)
        require(recipient != self.public)
        nonce = secrets.token_hex(16)
        inside = encode(
            {
                "protocol": "shilu-sync/1",
                "to": recipient,
                "sender": self.public,
                "nonce": nonce,
                "at": int(time.time()),
                "reply_to": reply_to,
                "body": body,
            }
        )
        box = SealedBox(VerifyKey(bytes.fromhex(recipient)).to_curve25519_public_key())
        signed = self.signer.sign(box.encrypt(inside))
        packet = encode(
            {"device": self.public, "sealed": base64.b64encode(signed).decode()}
        )
        require(len(packet) <= LIMIT)
        return nonce, packet

    def open(self, packet, allowed, reply_to=None):
        require(len(packet) <= LIMIT)
        obj = json.loads(packet)
        require(isinstance(obj, dict) and obj.keys() == {"device", "sealed"})
        peer = token(obj["device"])
        require(peer in allowed and peer != self.public)
        signed = base64.b64decode(obj["sealed"], validate=True)
        ciphertext = VerifyKey(bytes.fromhex(peer)).verify(signed)
        box = SealedBox(self.signer.to_curve25519_private_key())
        msg = json.loads(box.decrypt(ciphertext))
        require(
            msg["protocol"] == "shilu-sync/1"
            and msg["sender"] == peer
            and msg["to"] == self.public
            and msg["reply_to"] == reply_to
            and abs(time.time() - number(msg["at"])) <= WINDOW
        )
        return peer, token(msg["nonce"], 32), msg["body"]
