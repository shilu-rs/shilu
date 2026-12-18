# WeMM local embeddings

This example uses Tencent's Apache-2.0
[WeMM-Embedding-Omni-3B](https://huggingface.co/tencent/WeMM-Embedding-Omni-3B)
or the [FP8 checkpoint](https://huggingface.co/tencent/WeMM-Embedding-Omni-3B-FP8).
The checkpoint license covers the upstream model. Shilu ships no weights.
The server returns 2,048-dimensional embeddings for text or inline images.
The CLI bridge indexes stored text only.

## Prepare the encoder

Work in this directory in an isolated Python environment. Install matching
PyTorch, TorchVision and TorchAudio builds for your device and FFmpeg shared
libraries. Use the upstream model card for platform requirements. Then run
`python -m pip install -r requirements.txt`. The model card gives a CUDA
reference setup. MPS and native Windows compatibility depend on local builds
and available operators. The offline tests exercise the protocol without
loading weights.

Download a pinned snapshot of the desired checkpoint, including its Python
files, and review its code before starting. The loader uses
`trust_remote_code=True` on the local snapshot with offline loading enabled.
This executes Python with your account's privileges. Use only trusted code.
Replace the example snapshot directories with the reviewed directories.

| Platform | Start one encoder |
| --- | --- |
| Apple Silicon | `python server.py --snapshot ./bf16 --device mps --dtype bf16` |
| NVIDIA on Windows or Linux | `python server.py --snapshot ./bf16 --device cuda --dtype bf16` |
| NVIDIA with FP8 matrix multiplication | `python server.py --snapshot ./fp8 --device cuda --dtype fp8` |

FP8 uses the quantized checkpoint's own kernels with BF16 for remaining
weights. Changing the flag alone cannot quantize a BF16 snapshot.
The service binds to `127.0.0.1:8765` without authentication. Use it on a
trusted single-user machine. Do not expose or forward the port. Stop it
with Ctrl+C when finished.

## Index and query

With a populated store at the connector defaults, use another terminal.

```sh
python shilu_embed.py --vector-profile wemm-omni-3b-bf16 --batch-size 1
```

Override `--db`, `--trust`, `--shilu`, `--allow` or `--port` as needed.
For FP8 use `--dtype fp8 --vector-profile wemm-omni-3b-fp8` on a fresh vector
index. Choose a distinct profile for each checkpoint revision and precision.
Shilu fixes the profile and dimension on first feed. Never mix encoders.
Each batch commits separately. Rerun after interruption or new imports.
The client keeps pending coordinates in memory and reads text in small ranges.

For a hybrid query, save this example in the same directory and run it
with Python. The vector goes through stdin to avoid shell argument limits.

```python
import json
from pathlib import Path
import subprocess
from shilu_embed import request_vectors

store = Path.home() / ".shilu"
query = "When do we ship?"
vector, = request_vectors([query], "wemm-omni-3b-bf16", 8765)
subprocess.run(
    ["shilu", "--db", store / "canonical.db", "--trust", store / "trust",
     "locate", "--json", "-"],
    input=json.dumps({"query": query, "vector": vector}), text=True, check=True,
)
```

## Protocol

Send `POST /v1/embeddings` with `Content-Type: application/json` and a body
like `{"model":"wemm-omni-3b-bf16","input":["one","二"]}`. Input accepts a
string or up to 16 items. Each item is a string or an object with one
`image_base64` field containing raw base64 PNG or JPEG data. Maximum request
size is 4 MiB, with up to 4 million pixels per image. Clients cannot specify
media URLs or file paths. Responses expose `data[].index` and
`data[].embedding`. The bridge connects directly to loopback with no proxy
or redirects. Use `python test_protocol.py` for mocked checks, or append a
Shilu executable path for a full disposable-store round trip.
