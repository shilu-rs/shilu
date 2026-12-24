import argparse
import asyncio
import json
import sys
from pathlib import Path

from .common import encode, local, private_home, require
from .primary import identity, readonly
from .satellite import Satellite
from .transport import endpoint, serve
from .wire import Device


def execute(root, command):
    root = private_home(root)
    if command == "keygen":
        return {"public": Device.load(root, create=True).public}
    if command == "identity":
        with readonly(root / "canonical.db") as db:
            return {"owner_id": identity(db)}
    config = json.loads(local(root / "sync.json").read_bytes())
    require(config["domain"] == "owner")
    endpoint(config["sync_url"])
    if command == "serve":
        require(config["role"] == "primary")
        return asyncio.run(serve(root, config))
    require(config["role"] == "satellite")
    client = Satellite(root, config)
    match command:
        case "run":
            client.run()
        case "once":
            client.cycle()
            return client.status()
        case "status":
            return client.status()
        case "query":
            return client.query(json.load(sys.stdin.buffer)["query"])
        case "put" | "forget":
            return client.enqueue(command, **json.load(sys.stdin.buffer))


def main():
    parser = argparse.ArgumentParser(prog="shilu-sync")
    parser.add_argument("--home", required=True, type=Path)
    parser.add_argument(
        "command",
        choices=(
            "identity",
            "keygen",
            "serve",
            "run",
            "once",
            "status",
            "query",
            "put",
            "forget",
        ),
    )
    args = parser.parse_args()
    try:
        result = execute(args.home, args.command)
        if result is not None:
            sys.stdout.buffer.write(encode(result) + b"\n")
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - suppress sensitive inputs
        parser.exit(1, f"sync failed ({type(exc).__name__})\n")


if __name__ == "__main__":
    sys.exit(main())
