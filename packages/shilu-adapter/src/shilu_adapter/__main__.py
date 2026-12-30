"""Only the host configures store, grants, reader and network destination."""
import argparse
import json
import os
import sys

from . import Adapter, LocalProtocolClient, OpenAITransport, ReaderCapability
from .protocol import VERSION, encode, require


def main():
    parser = argparse.ArgumentParser()
    for key in ("binary", "db", "trust", "domain-id", "allow", "capability"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--mode", choices=("cli", "serve"), default="serve")
    parser.add_argument("--endpoint")
    parser.add_argument("--model")
    parser.add_argument("--stream", action="store_true")
    args = parser.parse_args()
    cap = ReaderCapability.from_json(args.capability)
    require(bool(args.endpoint) == bool(args.model))
    transport = None
    if args.endpoint:
        transport = OpenAITransport(args.endpoint, args.model, api_key=os.getenv("SHILU_ADAPTER_API_KEY"),
                                    timeout=cap.latency_budget_ms / 1000, stream=args.stream)
    with LocalProtocolClient(args.binary, args.db, args.trust, mode=args.mode,
                             allow=args.allow.split(",")) as client:
        require(client.capabilities["domain_id"] == args.domain_id)
        adapter = Adapter(client, cap, domain_id=args.domain_id, transport=transport)
        for line in sys.stdin:
            try:
                request = json.loads(line)
                require(type(request["protocol"]) is int and request.pop("protocol") == VERSION)
                require("on_token" not in request)
                result = adapter.read(**request, on_token=emit if args.stream else None)
                print(encode(result), flush=True)
            except Exception:
                print(encode(dict(protocol=VERSION, error="request_refused")), flush=True)


def emit(token):
    print(encode(dict(protocol=VERSION, token=token)), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("adapter configuration or protocol refused")
