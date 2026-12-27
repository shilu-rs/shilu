from __future__ import annotations

import argparse
import json
import pathlib
import sys
from subprocess import SubprocessError

from . import drop, precedents
from .demo import demo
from .init import IMPORTERS, bootstrap, import_assets
from .process import discover_binary


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="shilu-cli")
    sub = p.add_subparsers(dest="command", required=True)
    from . import litmus
    litmus.configure(sub.add_parser("litmus", help="Run five independent memory probes"))
    sub.add_parser("demo", help="Try a disposable offline store").add_argument("--binary")
    init = sub.add_parser("init")
    ingest = sub.add_parser("import")
    ingest.set_defaults(import_kind="all")
    capture = sub.add_parser("drop")
    drop.add_inputs(capture)
    init.add_argument("--rightbrain")
    init.add_argument("--openai-base-url")
    init.add_argument("--hosts", default="claude,codex,cursor,opencode",
                      help="Automatic: claude-code (claude), codex, cursor, windsurf, opencode. Snippet: openclaw.")
    init.add_argument("--home")
    init.add_argument("--dry-run", action="store_true")
    init.add_argument("--import", dest="import_kind", choices=[*IMPORTERS, "all"])
    for command in (init, ingest):
        for kind in IMPORTERS:
            command.add_argument("--" + kind, nargs="+" if kind in ("sessions", "decisions") else None)
    view = sub.add_parser("view", help="Read scoped derived memos in memory")
    ui = sub.add_parser("ui")
    check, hook = precedents.parsers(sub)
    for command in (init, ingest, capture, view, ui, check, hook):
        command.add_argument("--binary")
        command.add_argument("--db", required=True)
        command.add_argument("--trust", required=True)
    for command in (view, ui, check, hook):
        command.add_argument("--allow", required=True, help="Comma-separated namespace grants")
    view.add_argument("--query", default="")
    view.add_argument("--limit", type=int, default=20)
    ui.add_argument("--host", default="127.0.0.1")
    ui.add_argument("--signal-state", type=pathlib.Path)
    ui.add_argument("--port", type=int, default=8765)
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    if args.command == "litmus":
        return args.run_litmus(args)
    if args.command in ("precedents","hook"):
        try:
            data = precedents.execute(args,discover_binary(args.binary),pathlib.Path(args.db),
                                       pathlib.Path(args.trust),tuple(args.allow.split(",")))
        except ImportError:
            print("Install shilu-cli[precedents] with Python 3.11+.",file=sys.stderr)
            if args.command=="precedents":
                return 2
            data={}
        except Exception:
            if args.command=="precedents":
                print("Precedent check unavailable",file=sys.stderr)
                return 2
            data={}
        print(json.dumps(data,ensure_ascii=False))
        return 0
    if args.command in ("demo", "init", "import", "drop"):
        try:
            if args.command == "demo":
                demo(discover_binary(args.binary))
                return 0
            if args.command == "init":
                result = bootstrap(args)
            else:
                binary = discover_binary(args.binary)
                db = pathlib.Path(args.db).expanduser().resolve()
                trust = pathlib.Path(args.trust).expanduser().resolve()
                if args.command == "drop":
                    return drop.capture(args, binary, db, trust)
                result = import_assets(args, binary, db, trust)
                if not result:
                    raise ValueError("missing input")
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except (OSError, ValueError, RuntimeError, SubprocessError, LookupError):
            print("Shilu operation failed. Check the input and store.", file=sys.stderr)
            return 2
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
        from .ui import serve
        server = serve(binary, db, trust, args.host, args.port, namespaces=grants, signal_state=args.signal_state)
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
