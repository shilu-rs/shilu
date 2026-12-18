# Optional local bridges

The v0.2.1 Rust binary opens no network connections and requires no model.
Use the CLI as the boundary between a private store and optional tools.

1. [External OCR](ocr-bridge/README.md) produces UTF-8 review text. If you
   import a transcript with `import --jsonl -`, the transcript bytes become
   ordinary stored text. Keep the original page for visual checks. Separately,
   the core `Media<Ocr>` projection is disposable retrieval data marked
   `derived=true`, `instruction_authority=none`. Rebuilding that projection
   does not erase an imported transcript. Neither path approves a decision.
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
