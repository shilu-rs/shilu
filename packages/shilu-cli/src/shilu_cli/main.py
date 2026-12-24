from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .init import bootstrap
from .process import discover_binary
from .ui import serve


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="shilu-cli")
    sub = p.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init")
    init.add_argument("--binary")
    init.add_argument("--db", required=True)
    init.add_argument("--trust", required=True)
    init.add_argument("--rightbrain")
    init.add_argument("--openai-base-url")
    init.add_argument("--hosts", default="claude,codex,cursor,opencode")
    init.add_argument("--home")
    init.add_argument("--dry-run", action="store_true")
    init.add_argument("--import", dest="import_kind", choices=["obsidian", "sessions", "decisions", "all"])
    init.add_argument("--obsidian")
    init.add_argument("--sessions", nargs="*")
    init.add_argument("--decisions", nargs="*")
    view = sub.add_parser("view", help="Read scoped derived memos in memory")
    ui = sub.add_parser("ui")
    for command in (view, ui):
        command.add_argument("--binary")
        command.add_argument("--db", required=True)
        command.add_argument("--trust", required=True)
        command.add_argument("--allow", required=True, help="Comma-separated namespace grants")
    view.add_argument("--query", default="")
    view.add_argument("--limit", type=int, default=20)
    ui.add_argument("--host", default="127.0.0.1")
    ui.add_argument("--port", type=int, default=8765)
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    if args.command == "init":
        print(json.dumps(bootstrap(args), ensure_ascii=False, indent=2))
        return 0
    try:
        from shilu_rightbrain.memo import MemoClient, MemoError
    except ImportError:
        print("Install shilu-cli[view] to use view or ui.", file=sys.stderr)
        return 2
    try:
        binary = str(pathlib.Path(args.binary).expanduser().resolve()) if args.binary else discover_binary()
        db = pathlib.Path(args.db).expanduser().resolve()
        trust = pathlib.Path(args.trust).expanduser().resolve()
        grants = tuple(args.allow.split(","))
        if args.command == "view":
            client = MemoClient(binary, db, trust, grants)
            print(json.dumps(client.view(args.query, args.limit), ensure_ascii=False))
            return 0
        server = serve(binary, db, trust, args.host, args.port, namespaces=grants)
    except (OSError, ValueError, MemoError):
        print("Shilu view unavailable. Check the command, scope and store.", file=sys.stderr)
        return 2
    print(json.dumps({"host": args.host, "port": server.server_port}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
