"""Explicit Python CLI for advisory checks and workspace-bound native Stop hooks."""

import json
import sys
from pathlib import Path
from time import monotonic

from .process import require_success, run_shilu


def parsers(sub):
    check = sub.add_parser("precedents")
    check.add_argument("proposal")
    check.add_argument("--mechanism", action="append", default=[])
    check.add_argument("--failure", action="append", default=[])
    check.add_argument("--subject")
    check.add_argument("--key")
    hook = sub.add_parser("hook")
    hook.add_argument("event", choices=["stop"])
    hook.add_argument("--host", choices=["agy", "claude", "codex"], required=True)
    hook.add_argument("--workspace", type=Path, required=True)
    hook.add_argument("--transcripts", type=Path)
    for cmd in (check, hook):
        cmd.add_argument("--scope", default="work")
    return check, hook


class Native:
    def __init__(self, binary, db, trust, grants, deadline=None):
        self.paths = (binary, db, trust)
        self.grants = grants
        self.deadline = deadline
        self.identity = self.binding()

    def binding(self):
        return tuple((s.st_dev, s.st_ino) for s in (Path(p).stat() for p in self.paths))

    def internal(self, tool, **kwargs):
        if tool not in ("locate", "open", "resolve") or self.binding() != self.identity:
            raise PermissionError()
        timeout = 30 if self.deadline is None else self.deadline - monotonic()
        if timeout <= 0:
            raise TimeoutError()
        response = run_shilu(
            *self.paths,
            ["--allow", ",".join(self.grants), tool, "--json", "-"],
            input_text=json.dumps(kwargs),
            timeout=timeout,
        )
        return json.loads(require_success(response))


def execute(args, binary, db, trust, grants):
    from shilu_rightbrain.precedents import Candidate, check_precedents

    def access(deadline=None):
        host = Native(binary, db, trust, grants, deadline)
        return host, dict(namespaces=grants, scope=args.scope, binding=host.binding)

    if args.command == "precedents":
        host, options = access()
        c = Candidate(args.proposal, tuple(args.mechanism), tuple(args.failure))
        addresses = {c.digest: (args.scope, args.subject, args.key)} if args.subject or args.key else {}
        return check_precedents(host, [c], addresses=addresses, **options)

    from shilu_rightbrain.memo import _unique_object
    from shilu_rightbrain.scope import resolve_scope
    from shilu_rightbrain.stop_gate import stop

    def admit(name, payload, deadline):
        root = args.workspace
        if not root.is_absolute() or root.resolve(strict=True) != root or (name!="agy" and Path.cwd()!=root):
            return None
        if resolve_scope(root).get("is_public_oss") is not False:
            return None
        if not payload.get("conversationId" if name == "agy" else "session_id"):
            return None
        paths = [
            payload["cwd"],
            *(payload.get("workspacePaths") or ()),
            *(payload.get("workspace_roots") or ()),
        ]
        if any(Path(p) != root for p in paths):
            return None
        # A CLI grant binds a dedicated private store to this directory.
        host, options = access(deadline)
        return dict(host=host, options=options, transcript_root=args.transcripts)

    payload = json.loads(sys.stdin.read(262145), object_pairs_hook=_unique_object)
    return stop(args.host, payload, admit=admit)
