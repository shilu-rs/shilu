# Hardware and platform guide for Shilu v0.2.0

Start with Tier 0. Run representative queries containing names, exact errors
and dates, then try paraphrases. If the right evidence is missing from the
first page, test Tier 2 against the same questions before buying hardware.

## Where the work runs

| Configuration | Mac | Windows / Linux | Planning allowance |
| --- | --- | --- | --- |
| Tier 0 · lexical (default) | Intel or Apple Silicon | Windows x64, Linux x64 or Arm64 with glibc | CPU only, 8–16 GB RAM |
| Tier 2 · local BF16 on Apple Silicon | PyTorch MPS | — | 24–32 GB unified memory |
| Tier 2 · local NVIDIA | — | CUDA BF16, or FP8 with compatible hardware and checkpoint | 12–16 GB VRAM plus host RAM |
| Tier 2 · remote encoder | User-managed client | User-managed client | CPU host plus provider charges, non-sensitive corpora only |

These ranges are starting estimates. The evaluation measured answer quality
and retrieval time, without a device-by-device memory survey. Available memory
depends on OS usage, context length, media resolution, drivers and other
models sharing the device. Start with a batch of one. Validate MPS operator
support and CUDA precision support on your own setup. The local example
processes inputs serially, so reducing batch size limits request size but
may leave peak model memory unchanged.

Allow disk space for the database, trust material, read indexes, rebuilds
and backups. A 2,048-component float32 vector requires 8,192 bytes before
metadata or indexing. A million such vectors alone would take about 7.63 GiB.
Budget separately for checkpoint files. Keep the trust directory private
and retain it independently of your database.

## What the December 17 evaluation found

| Public task | T0 correct | T2 correct | T0 → T2 Hit@10 | T0 → T2 first retrieval P50 (ms) |
| --- | ---: | ---: | ---: | ---: |
| LoCoMo | 1299/1540 (84.35%) | 1322/1540 (85.84%) | 67.19% → 74.67% | 31.01 → 48.7 |
| LongMemEval-S | 451/500 (90.20%) | 454/500 (90.80%) | 88.52% → 94.78% | 40.07 → 68.88 |
| PerLTQA-ZH | 450/500 (90.00%) | 448/500 (89.60%) | 95.20% → 94.20% | 11.15 → 15.12 |

Hit@10 counts any annotated evidence among the first ten central hits.
The annotated denominators were 1,536, 479 and 500 respectively. Accuracy
includes the reader. Both configurations tied on LongMemEval-S multi-session
questions (109/133) and PerLTQA-ZH dialogues (144/165). T2 helped on LoCoMo
overall, yet T0 answered two more temporal questions correctly. T0 also led
on PerLTQA-ZH overall and had lower median retrieval time on all three tasks.
Small differences may be noise. See [scoring and limits](BENCHMARKS.md).

## Enabling vectors

Use the [local bridge](../extras/wemm-omni-embed/README.md) to encode pending
witnesses. Encode queries with the same profile and pass the vector explicitly.
Plain text queries stay lexical. If local inference is impractical, stay on
Tier 0 or write a client for an approved provider. Sending text to a provider
requires a separate disclosure decision for both documents and queries.
Review retention, location and price first. The supplied bridge only calls
loopback. A connected MCP host can independently send evidence to its model.
