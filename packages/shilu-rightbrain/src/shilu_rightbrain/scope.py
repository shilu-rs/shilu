"""Scope resolution and the public repository firewall."""

from __future__ import annotations

import fnmatch
import hashlib
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

from .config import RightBrainConfig, load_config


class ScopeFirewallError(PermissionError):
    """A requested right-brain scope is too broad for the repository origin."""


def _git(cwd: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            text=True,
            timeout=0.25,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return ""
    return result.stdout if result.returncode == 0 else ""


def normalize_remote(remote: str) -> str:
    """Return a host/path only. Never copy raw URL or local-path text into a scope."""
    value = remote.strip()
    if not value or not value.isprintable() or "\\" in value:
        return ""
    if "://" not in value:
        # Git's scp syntax uses a colon, while policies use canonical host/path.
        value = re.sub(r"^((?:[^/@:]+@)?[^/:@]+):/?", r"\1/", value, count=1)
        value = "//" + value
    try:
        url = urlsplit(value)
        if url.scheme not in ("", "git", "ssh", "http", "https"):
            return ""
        host = (url.hostname or "").lower().removesuffix(".")
        if url.port == 0 or not re.fullmatch(r"[a-z0-9._-]+", host):
            return ""
    except ValueError:
        return ""
    if host == "ssh.github.com":
        host = "github.com"
    path = url.path.rstrip("/").lower().removesuffix(".git")
    if not path or "@" in path or any(part in ("", ".", "..") for part in path[1:].split("/")):
        return ""
    return host + path


def is_public_oss_remote(remote: str | None, config: RightBrainConfig | None = None) -> bool:
    if not remote:
        return False
    cfg = config or load_config()
    normalized = normalize_remote(remote)
    return _public(normalized, cfg)


def _public(normalized: str, cfg: RightBrainConfig) -> bool:
    if not normalized or any(fnmatch.fnmatch(normalized, p.casefold()) for p in cfg.private_remotes):
        return False
    return any(fnmatch.fnmatch(normalized, p.casefold()) for p in cfg.public_oss_remotes)


def resolve_scope(cwd: str | Path, config: RightBrainConfig | None = None) -> dict[str, str | bool]:
    cfg = config or load_config()
    path = Path(cwd).expanduser()
    top = _git(path, "rev-parse", "--show-toplevel").rstrip("\n")
    root = Path(top).resolve() if top else path
    root_id = hashlib.sha256(str(root).encode()).hexdigest()[:20]
    remotes = set()
    public = False
    listing = _git(root, "remote", "-v") if top else ""
    for line in listing.splitlines():
        # Include push URLs and non-origin remotes. A malformed entry or a
        # second repository invalidates the single private origin attestation.
        _, _, entry = line.partition("\t")
        raw, _, direction = entry.rpartition(" ")
        remote = normalize_remote(raw)
        public |= _public(remote, cfg)
        if direction not in ("(fetch)", "(push)") or ("://" not in raw and ":" not in raw.split("/")[0]):
            remote = ""
        remotes.add(remote)
    remote = remotes.pop() if len(remotes) == 1 else ""
    return {
        "scope": f"eng:{remote or root_id}",
        "repo_root_id": root_id,
        "remote": remote,
        "is_public_oss": public,
    }


def _requested(values: str | Iterable[str]) -> tuple[str, ...]:
    if isinstance(values, str):
        return (values,)
    return tuple(str(value) for value in values)


def allowed_card_scopes(
    request_scope: str | Iterable[str], is_public_oss: bool, config: RightBrainConfig | None = None
) -> tuple[str, ...]:
    cfg = config or load_config()
    values = _requested(request_scope)
    if any(not value or "\0" in value for value in values):
        raise ScopeFirewallError("invalid card scope")
    if is_public_oss:
        blocked = [value for value in values if value.startswith(("work:", "person:"))]
        if blocked:
            raise ScopeFirewallError("public OSS scopes cannot include private work or person scopes")
        permitted = tuple(value for value in values if value.startswith("eng:") or value == "owner:style")
        if len(permitted) != len(values):
            raise ScopeFirewallError("scope is outside public OSS firewall")
        return permitted
    permitted = tuple(
        value
        for value in values
        if any(fnmatch.fnmatch(value, pattern) for pattern in cfg.local_scopes)
        or value.startswith("eng:")
    )
    if len(permitted) != len(values):
        raise ScopeFirewallError("scope is outside local firewall")
    return permitted
