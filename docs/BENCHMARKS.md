# Shilu Benchmarks & Reproducibility Ledger

This document separates three independent layers of evidence so every number can be verified under its exact protocol:

1. **v0.4.0 native speed & concurrency benchmarks** (`bench_v040.py`, reproducible offline in seconds)
2. **v0.4.0 3-pillar strict offline litmus suite** (`benchmarks/litmus/run_litmus.py`, reproducible offline in under 5 minutes)
3. **v0.3.2 public 8-suite QA evaluation** (`shilu-v7@e702c12`, 5,406 runs, 3-family blind judge) plus the **v0.4.0 160-question paired parity check** confirming zero delivery or routing regressions across all 8 suites.

---

## 1. v0.4.0 Native Speed & Concurrency (Offline Reproducible)

See also the [scoped export benchmark and compatibility checks](EXPORT_ACCEPTANCE.md).

Measured on macOS ARM64 with locked offline release builds (`scripts/bench_v040.py`). Each run initializes a fresh store with 300 Markdown files plus 10,000 or 50,000 JSONL records. Values are wall-clock milliseconds including process or stdio transport; no OS page cache flush.

- **Baseline binary:** `756c8462` (`SHA-256: c92a1a39ea5fc58cffdf76683334cbd4d31f0e53c81849ee539c1b6eb989ef74`)
- **v0.4.0 candidate binary:** `733c5bf7` (`SHA-256: 36e96a1348311496abfc5e2d3d7a868da8909acca73a0fa885d9ab90d2c9d2f9`)

| Operation (ms) | 10k Baseline | 10k v0.4.0 | 50k Baseline | 50k v0.4.0 | 50k Change |
| --- | ---: | ---: | ---: | ---: | ---: |
| `import_dir_300` (300 Markdown files) | 7,826.65 | **101.57** | 7,093.14 | **87.49** | **81.1× faster** |
| `import_jsonl` (10k / 50k records) | 3,057.47 | **750.78** | 58,166.44 | **3,688.22** | **15.8× faster** |
| `waterline` | 1,206.21 | **31.84** | 5,869.44 | **168.63** | **34.8× faster** |
| `mcp_locate_rare` *(median / p95, n=20)* | 0.46 / 0.52 | 0.49 / 0.63 | 0.48 / 0.60 | **0.46 / 0.55** | sub-ms |
| `mcp_locate_crowded` *(median / p95, n=20)* | 5.84 / 6.10 | **0.64 / 0.78** | 26.00 / 26.95 | **0.61 / 0.70** | **42.5× faster** |
| `mcp_locate_cjk` *(median / p95, n=20)* | 0.89 / 1.14 | **0.68 / 0.80** | 1.41 / 1.51 | **0.63 / 0.67** | **2.2× faster** |
| `mcp_locate_multilingual` *(median / p95, n=20)* | 0.74 / 1.16 | **0.67 / 0.81** | 1.04 / 1.11 | **0.64 / 0.70** | **1.6× faster** |
| `mcp_open` *(median / p95, n=20)* | 0.44 / 0.57 | 0.46 / 0.57 | 0.45 / 0.54 | **0.44 / 0.46** | sub-ms |
| `mcp_resolve` *(median / p95, n=20)* | 0.47 / 0.50 | 0.50 / 0.55 | 0.48 / 0.51 | 0.49 / 0.56 | sub-ms |
| `mcp_collect` *(median / p95, n=20)* | 0.46 / 0.62 | 0.48 / 0.63 | 0.46 / 0.59 | 0.47 / 0.49 | sub-ms |
| `read_stall_over_idle` *(during index rebuild)* | 108.32 | **2.11** | 503.35 | **6.88** | **73.2× lower stall** |

Reproduce on your own hardware:

```sh
cargo build --release --locked -p shilu
python3 scripts/bench_v040.py --binary ./target/release/shilu --scale 50000
```

Latency and throughput depend on CPU, disk speed, corpus shape, and OS cache state. Measure on your own machine before comparing builds.

---

## 2. v0.4.0 Three-Pillar Strict Offline Litmus Suite

Run offline with zero API keys and zero network access (see [benchmarks/litmus/README.md](../benchmarks/litmus/README.md)):

```sh
python3 -B benchmarks/litmus/run_litmus.py --binary ./target/release/shilu --rounds 2 --strict
```

| Pillar | Deterministic Conformance Check (per round, verified across 2 identical rounds) | Negative Control |
| --- | --- | --- |
| **L1 · Two Clocks** | `0/180` future leaks · `0/60` stale vetoes · `420/420` explicit rule slices | Removing cutoffs leaks `180/180`; any-deny blocks `60/60` valid grants |
| **L2 · Erasure & Restore** | `500/500` shredded key slots · `0` decrypted body bytes across `1,000` opens · `0` sentinel bytes before/after rebuild · `16/16` independent rollback rejections | Unmanaged copy retains `19,000` sentinel bytes; direct native read on full old DB+trust snapshot reveals old body (disclosed boundary) |
| **L3 · Dependency Replay** | `4/4` valid after `1,100` unrelated batches · `3/3` precise invalidations after transient conflict · `1/1` independent receipt unaffected | Only 1 of 4 action processes mutates the fixture counter |

---

## 3. Public 8-Suite QA Evaluation (`v0.3.2` + `v0.4.0` Parity)

### Protocol & Versioning Scope

- **Evaluated QA build:** `v0.3.2` (`shilu-v7@e702c12`), Schema 7, `0` write-time LLM tokens, `0` text vectors, 3 universal prompt templates (`STANDARD`, `SIEVE`, `REDUCE`) with zero per-benchmark prompt branches.
- **v0.4.0 parity check:** A 160-question paired verification spanning all 8 suites (`30 BEAM-100K`, `24 HaluMem-Medium`, `36 LoCoMo-10`, `24 LongMemEval-S`, `14 MemoryAgentBench`, `10 MMLongBench-Doc`, `12 PerLTQA-ZH`, `10 PersonaMem-v2`) confirmed `160/160` identical delivered evidence and routing between `v0.3.2` and `v0.4.0` (`0` changes, `0` invariant failures, `0` derived-byte leaks), alongside `10/10` destructive erasure probes.
- **Judging:** 5,406 total evaluation runs (`2,670 × 2 + 50 text-only + 16 hidden A/A controls`). Every disagreement between `J1` and `J2` went to an isolated third model family (`J3`, `227/227` resolved) using native benchmark templates with zero manual overrides.
- **Model names:** `Sol` denotes `gpt-6.2-sol (medium)`; `Astra` denotes `gpt-6.3-astra (medium)`.

### A. Same-Model 1:1 Aligned Suites (`gpt-6.2-sol medium`, 5 Completed Suites · 1,880 Identical Questions)

Both Shilu (`v0.3.2`) and Hindsight (`1.4.0`) completed 100% of the 1,880 locked questions across these 5 suites (LoCoMo-10 is full Cat 1–4; the other 4 are locked stratified slices) with the same model and judge:

| Public Benchmark | Scope / `N` | Hindsight `1.4.0` *(P95)* | Shilu `v0.3.2` *(P95)* | Delta & Query Speedup |
| --- | ---: | ---: | ---: | --- |
| **LoCoMo-10** | Full Cat 1–4 · 1,540 *(text-only)* | 84.09% *(58.3s)* | **87.73%** *(8.8s)* | **+3.64 pp** · **6.6×** faster |
| **PerLTQA-ZH** | 100/100 locked slice *(Chinese)* | 59.00% *(36.3s)* | **91.00%** *(14.4s)* | **+32.00 pp** · **2.5×** faster |
| **HaluMem-Medium** | 90/90 locked slice *(strict `as_of`)* | 81.11% *(35.0s)* | **92.22%** *(20.0s)* | **+11.11 pp** · **1.7×** faster *(bleed `1/90`)* |
| **PersonaMem-v2** | 100/100 locked slice *(no ext profile)* | 44.00% *(50.3s)* | **48.00%** *(25.9s)* | **+4.00 pp** · **1.9×** faster |
| **MMLongBench-Doc** | 50/50 locked slice *(38 of 135 PDFs)* | 42.00%\* *(57.9s)* | **74.00%** *(15.1s)* | **+32.00 pp** · **3.8×** faster *(`0` OOMs)* |
| **5-Suite Complete Aligned Macro** | **1,880** | **62.04%** | **78.59%** | **+16.55 pp** · `0` vs `88.55M` write tokens (`27.35 h` saved) |

- **Accounting separation (5 completed suites, 1,880q):**
  - **Shilu:** `0` write-time LLM tokens (local ingest takes local CPU time) + `71.4M` reader tokens.
  - **Hindsight 1.4.0:** `88.55M` write-time ingest tokens (`27.35 h` wall time) + `78.17M` query/J1 tokens (`166.7M` combined; ~`160M` excluding ~`7M` J1 grading tokens).
- **Note (\*):** On `MMLongBench-Doc`, Hindsight's Docling ingest took `6.14 h`, peaked at `11.34 GiB` RAM, and hit 3 OOMs + 1 timeout (`43.75%` across 48/50 completed items; `42.00%` over all 50).

### B. Remaining 3 Suites (Reported Separately Where Scope Differs)

| Public Benchmark | Scope | Hindsight `1.4.0` (`Sol`) | Shilu `v0.3.2` (`Sol`) | Notes |
| --- | --- | ---: | ---: | --- |
| **MemoryAgentBench** | Aligned 100 *(AR + CR)* | 70.00% *(28.5s)* | **87.00%** *(10.9s)* | `+17.00 pp` · `2.6×` faster; omits TTL/LRU competencies |
| **BEAM-100K** | Hindsight 20q slice / Shilu 100q | 50.00% *(55.1s)* | 59.00% *(23.8s)* | Different sample sizes; not merged into paired head-to-head delta |
| **LongMemEval-S** | Full 500 | Incomplete *(1/500 wall)* | **92.80%** *(9.4s)* | Hindsight took `58.4 min` and `4.41M` tokens to ingest 1 item; Shilu used `0` write tokens |

### C. Full 8-Suite Reader Upgrade Table (Same Frozen 0-LLM Store, Zero Re-Ingestion)

Swapping the reader model from `Sol (medium)` to `Astra (medium)` reuses the exact same Schema 7 store without re-ingesting. New readers still require evaluation:

| Suite | `N` | `Sol (medium)` | `Astra (medium)` | Write Tokens | `Astra` P95 · Avg Tok | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **LongMemEval-S** | 500 | 92.80% | **95.20%** | `0` | 98.8s · 160.8K | `+2.40 pp` on upgrade |
| **HaluMem-Medium** | 180 | 92.22% | **95.00%** | `0` | 96.9s · 123.6K | Bleed `0.56%` (`1/180`) · no-evidence FMR `2/30` |
| **MemoryAgentBench** | 100 | 87.00% | **90.00%** | `0` | 137.0s · 136.8K | AR + CR stratified across 30 contexts |
| **LoCoMo-10** | 1,540 | 87.73% *(text-only)* | **89.94%** | `0` | 11.3s · 34.1K | C1 `83.69%` · C2 `86.60%` · C3 `70.83%` · C4 `95.48%` |
| **PerLTQA-ZH** | 100 | **91.00%** | 89.00% | `0` | 31.0s · 17.8K | Chinese long-term QA |
| **PersonaMem-v2** | 100 | 48.00%\* | **72.00%**\* | `0` | 139.3s · 40.5K | *`Sol` stripped `expanded_persona` for Hindsight parity; `Astra` used native `expanded_persona`* |
| **MMLongBench-Doc** | 50 | **74.00%** | 72.00% | `0` | 34.0s · 30.9K | Raw-page vision vs `56.00%` text-only (`+16–18 pp`) |
| **BEAM-100K** | 100 | 59.00% | **63.00%** | `0` | 315.8s · 249.6K | 20-conversation stratified sample |
| **8-Suite Weighted / Macro** | **2,670** | **86.25% / 78.97%** | **89.21% / 83.27%** | **`0`** | — | `derived_bytes_to_reader = 0` |

### D. Audited Disclosures & Known Caveats

- **Upstream label errors (28 items, raw scores unchanged):** `12` LoCoMo Cat 2, `4` HaluMem, `4` MemoryAgentBench CR, `4` PerLTQA-ZH, `3` LongMemEval-S, `1` MMLongBench-Doc.
- **Input asymmetries in Hindsight comparison:** All input differences favored Hindsight (`expanded_persona` loaded on PersonaMem-v2, no `as_of` temporal cutoff on HaluMem-Medium). The `790` non-5-suite `Sol` items reused the sealed `Sol` Map sieve cache from the same locked build.
- **Observed `v0.3.2` limitations:** `HaluMem` no-evidence false-memory rate `2/30` (`6.67%`) and `MMLongBench-Doc` visual out-of-range page citations `4/50` (`8%`, addressed by the default visual page gate added in `v0.3.3`).
- **Anonymized private case (`owner_Q02-now`)**. The original question, identifying context and source records are withheld. The public fixtures cannot independently reproduce this current-state check. Do not infer current-state accuracy from the aggregate scores.
- **No inferred industry rank:** Benchmarks across external papers often use different subsets, prompts, and judges. Only same-question, same-model, same-judge tables above are paired comparisons.

Licensed under GNU AGPL-3.0-only.

## Paired Wave 2 checks

Use two local release binaries and a disposable build directory. The Python
comparison creates its own stores under `target`, checks both verifiers on
each erased copy and compares raw read frames. Run it without other heavy
writers for meaningful wall times. The Rust test restores the same projection
before each incremental run with 1,000 and 2,000 revisions in one batch.

```sh
cargo build --release --locked
python3 -B scripts/bench_wave2.py "$SHILU_BASELINE_BINARY" target/release/shilu --count 10000
SHILU_BASELINE_BINARY="$SHILU_BASELINE_BINARY" cargo test --release -p shilu --test wave2 -- --nocapture --test-threads=1
```

Set `SHILU_TIMING_STDERR=1` for one JSON line on standard error per
`verify`, `index`, `forget` or hot read. Fields ending in `_ms` use a
monotonic clock. `total_ms` includes lock waits and publication work outside
the individual stages. Timings begin at command dispatch or hot request
handling. A zero phase can mean the operation skipped it, such as physical
purge during a preview. `doc_fts_ms` excludes unit decoding and
`purge_sql_ms` excludes FTS optimization. `decrypt_units` counts full unit
opens during page preparation, including attempted rows removed by frame
fitting. `emitted` counts rows in the resulting page. Prefix admission and
final disclosure still check authorization and lineage.

JSONL continuation uses a store-bound checkpoint, a verified newline-terminated
UTF-8 prefix and the same exclusion policy. The watcher saves ordinal and
mirror counters by digest and stores byte ranges for context values. This
adds cursor storage proportional to the number of distinct anchors. The
watcher still reads and hashes the prefix. Rewritten, truncated or incompatible
inputs replay through the full decoder. The metadata shortcut is restricted
to local filesystems with known timestamp semantics and a matching live
source revision.
