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
        result = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=0.25, check=False)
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
    host = "github.com" if host == "ssh.github.com" else host
    path = url.path.rstrip("/").lower().removesuffix(".git")
    if not path or "@" in path or any(part in ("", ".", "..") for part in path[1:].split("/")):
        return ""
    return host + path

def is_public_oss_remote(remote: str | None, config: RightBrainConfig | None = None) -> bool:
    return bool(remote and _public(normalize_remote(remote), config or load_config()))

def _public(normalized: str, cfg: RightBrainConfig) -> bool:
    if not normalized or any(fnmatch.fnmatch(normalized, p.casefold()) for p in cfg.private_remotes):
        return False
    return any(fnmatch.fnmatch(normalized, p.casefold()) for p in cfg.public_oss_remotes)

def resolve_scope(cwd: str | Path, config: RightBrainConfig | None = None) -> dict[str, str | bool]:
    cfg, path = config or load_config(), Path(cwd).expanduser()
    top = _git(path, "rev-parse", "--show-toplevel").rstrip("\n")
    root = Path(top).resolve() if top else path
    root_id, remotes = hashlib.sha256(str(root).encode()).hexdigest()[:20], set()
    public = False
    listing = _git(root, "remote", "-v") if top else ""
    for line in listing.splitlines():
        # Push and non-origin remotes must also attest the same single private repository.
        _, _, entry = line.partition("\t")
        raw, _, direction = entry.rpartition(" ")
        remote = normalize_remote(raw)
        public |= _public(remote, cfg)
        if direction not in ("(fetch)", "(push)") or ("://" not in raw and ":" not in raw.split("/")[0]):
            remote = ""
        remotes.add(remote)
    remote = remotes.pop() if len(remotes) == 1 else ""
    return {"scope": f"eng:{remote or root_id}", "repo_root_id": root_id, "remote": remote, "is_public_oss": public}

def allowed_card_scopes(
    request_scope: str | Iterable[str], is_public_oss: bool, config: RightBrainConfig | None = None
) -> tuple[str, ...]:
    cfg = config or load_config()
    values = (request_scope,) if isinstance(request_scope, str) else tuple(map(str, request_scope))
    if any(not value or "\0" in value for value in values):
        raise ScopeFirewallError("invalid card scope")
    if is_public_oss and any(v.startswith(("work:", "person:")) for v in values):
        raise ScopeFirewallError("public OSS scopes cannot include private work or person scopes")
    for value in values:
        if value.startswith("eng:"):
            continue
        if is_public_oss and value != "owner:style":
            raise ScopeFirewallError("scope is outside public OSS firewall")
        if not is_public_oss and not any(fnmatch.fnmatch(value, p) for p in cfg.local_scopes):
            raise ScopeFirewallError("scope is outside local firewall")
    return values
