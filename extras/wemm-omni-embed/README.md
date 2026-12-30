# WeMM local embeddings

This example uses Tencent's Apache-2.0
[WeMM-Embedding-Omni-3B](https://huggingface.co/tencent/WeMM-Embedding-Omni-3B)
or the [FP8 checkpoint](https://huggingface.co/tencent/WeMM-Embedding-Omni-3B-FP8).
The checkpoint license covers the upstream model. Shilu ships no weights.
The server returns 2,048-dimensional embeddings for text or inline images.
The native index has no text embedding feed.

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
