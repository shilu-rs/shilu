# Optional local bridges

The v0.2.0 Rust binary opens no network connections and requires no model.
Use the CLI as the boundary between a private store and optional tools.

1. [OCR](ocr-bridge/README.md) turns images or PDF pages into reviewable
   UTF-8 text. Send one revision per line to `import --jsonl -`. The OCR
   transcript becomes the stored evidence. Keep originals for visual checks.
2. [WeMM](wemm-omni-embed/README.md) adds local vectors. The Python client
   reads `index --pending-vectors`, requests the authorized bytes with
   `open`, posts them to a loopback encoder, and sends NDJSON to
   `index --vectors -`. The same profile must encode queries.
3. Supply a query and vector to `locate --json -` for hybrid retrieval.
   Continue using lexical queries when the encoder is stopped.

Only the encoder needs inference packages. Python handles the network call.
Trust the local process receiving plaintext and protect vectors as sensitive
data. Store erasure cannot reach OCR intermediates, third-party services or
other copies. Limit `--allow` to the namespaces you intend to encode.

Small rerankers would add inference time and another model to validate.
The [published evaluation](../docs/BENCHMARKS.md) provides no isolated
reranker gain. Multi-node proxies introduce remote plaintext transfer,
authentication and service management beyond a single-machine example.
Neither is required for this workflow. See the
[hardware guide](../docs/HARDWARE_AND_PLATFORM_GUIDE.md) for sizing.
