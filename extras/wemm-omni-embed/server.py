#!/usr/bin/env python3
"""Local WeMM inference. Only load model code from a reviewed local snapshot."""
import argparse
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path

MAX_BODY = 4 * 1024 * 1024
MAX_BATCH = 16


def sample(item):
    if isinstance(item, str) and 0 < len(item.encode()) <= 16384:
        return {"text": item}
    if isinstance(item, dict) and set(item) == {"image_base64"}:
        from PIL import Image
        raw = base64.b64decode(item["image_base64"], validate=True)
        with Image.open(io.BytesIO(raw), formats=["PNG", "JPEG"]) as image:
            if image.width * image.height > 4_000_000:
                raise ValueError("Image too large")
            return {"image": image.convert("RGB")}
    raise ValueError("Expected text or an inline image")


def embeddings(payload, model, encode):
    if not isinstance(payload, dict) or payload.get("model", model) != model:
        raise ValueError("Wrong model")
    items = payload.get("input")
    if isinstance(items, str):
        items = [items]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH:
        raise ValueError("Invalid batch")
    data = [{"object": "embedding", "index": i, "embedding": encode(**sample(item))}
            for i, item in enumerate(items)]
    return {"object": "list", "model": model, "data": data}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Never log requests or inputs.

    def do_POST(self):
        if self.path != "/v1/embeddings":
            return self.send_error(404)
        if (self.headers.get_content_type() != "application/json"
                or self.headers.get("Origin") or self.headers.get("Transfer-Encoding")):
            return self.send_error(400)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY:
                return self.send_error(413)
            payload = json.loads(self.rfile.read(size))
            reply = embeddings(payload, self.server.model, self.server.encode)
            body = json.dumps(reply, allow_nan=False).encode()
        except (ValueError, TypeError, OSError, RecursionError):
            return self.send_error(400)
        except Exception:
            return self.send_error(500)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def load(snapshot, device, dtype):
    config = json.loads((snapshot / "config.json").read_bytes())
    if ("wemm_embedding_stage3_fp8" in config) != (dtype == "fp8"):
        raise ValueError("Checkpoint and --dtype disagree")
    os.environ["HF_HUB_OFFLINE"] = "1"
    import torch
    from transformers import AutoModel, AutoProcessor

    if device == "mps" and dtype == "fp8":
        raise ValueError("FP8 requires compatible CUDA hardware")
    options = dict(trust_remote_code=True, local_files_only=True)
    processor = AutoProcessor.from_pretrained(snapshot, **options)
    model = AutoModel.from_pretrained(
        snapshot, dtype=torch.bfloat16, attn_implementation="sdpa", **options
    ).eval().to(device)

    @torch.inference_mode()
    def encode(**item):
        inputs = {k: v.to(device) for k, v in processor(**item).items()}
        return model(**inputs, dimension=2048).embeddings[0].float().cpu().tolist()

    return encode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", choices=["cuda", "mps"], required=True)
    parser.add_argument("--dtype", choices=["bf16", "fp8"], default="bf16")
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not args.snapshot.is_dir():
        parser.error("Provide the reviewed local checkpoint directory")
    encode = load(args.snapshot.resolve(), args.device, args.dtype)
    with HTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.model = "wemm-omni-3b-" + args.dtype
        server.encode = encode
        print(f"{server.model} listening on 127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
