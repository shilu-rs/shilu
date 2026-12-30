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

- **Evaluated QA build:** `v0.3.2` (`shilu-v7@e702c12`), Schema 7, `0` write-time LLM tokens, `0` text vectors, 3 universal SDK prompt templates (`STANDARD`, `SIEVE`, `REDUCE`); the evaluation harness adds a `PersonaMem-v2` task-guidance prefix and recall suffix (`m45_scoring.py`).
- **v0.4.0 parity check:** A 160-question paired verification spanning all 8 suites (`30 BEAM-100K`, `24 HaluMem`, `36 LoCoMo-10`, `24 LongMemEval-S`, `14 MemoryAgentBench`, `10 MMLongBench-Doc`, `12 PerLTQA-ZH`, `10 PersonaMem-v2`) confirmed `160/160` identical delivered evidence and routing between `v0.3.2` and `v0.4.0` (`0` changes, `0` invariant failures, `0` derived-byte leaks), alongside `10/10` destructive erasure probes.
- **Judging:** 5,406 total evaluation runs (`2,670 × 2 + 50 text-only + 16 hidden A/A controls`). Every disagreement between `J1` and `J2` went to an isolated third model family (`J3`, `227/227` resolved) using native benchmark templates with zero manual overrides.
- **Model names:** `Sol` denotes `gpt-6.2-sol (medium)`; `Astra` denotes `gpt-6.3-astra (medium)`.

### A. Same-Model 1:1 Aligned Suites (`gpt-6.2-sol medium`, 5 Locked Matched Suites · 1,880 Questions)

Across these 5 locked question sets (LoCoMo-10 covers full Cat 1–4; the other 4 are locked stratified slices, with `MMLongBench-Doc` aligned via explicit cross-system item-ID mapping), both systems were evaluated with the same `gpt-6.2-sol (medium)` reader and 3-family blind judge. Shilu (`v0.3.2`) completed all `1,880/1,880` questions; Hindsight (`1.4.0`, single-shot `recall + Reader` path) completed `1,878/1,880` (`48/50` questions across `37/38` PDFs on `MMLongBench-Doc`, where `1` permanently failed PDF caused `2` unanswered questions scored as `0` under the strict 50-question denominator):

| Public Benchmark | Scope / `N` | Hindsight `1.4.0` *(Ex-Judge P95†)* | Shilu `v0.3.2` *(Reader-Path P95†)* | Delta & Recorded Ratio† |
| --- | ---: | ---: | ---: | --- |
| **LoCoMo-10** | Full Cat 1–4 · 1,540 *(text-only)* | 84.09% *(57.0s)* | **87.73%** *(8.8s)* | **+3.64 pp** · **6.5×** lower |
| **PerLTQA-ZH** | 100/100 locked slice *(Chinese)* | 59.00% *(30.8s)* | **91.00%** *(14.4s)* | **+32.00 pp** · **2.1×** lower |
| **HaluMem-Medium** | 90/90 locked slice *(strict `as_of`)* | 81.11% *(30.1s)* | **92.22%** *(20.0s)* | **+11.11 pp** · **1.5×** lower *(bleed `1/90`)* |
| **PersonaMem-v2** | 100/100 locked slice *(native profile)* | 44.00% *(45.8s)* | **48.00%** *(25.9s)* | **+4.00 pp** · **1.8×** lower |
| **MMLongBench-Doc** | 50/50 locked slice *(38 of 135 PDFs)* | 42.00%\* *(40.2s)* | **74.00%** *(15.1s)* | **+32.00 pp** · **2.7×** lower *(`0` OOMs)* |
| **5-Suite Locked Macro** | **1,880** | **62.04%** | **78.59%** | **+16.55 pp** · `0` vs `88.55M` write tokens (`27.35 h` ingest wall) |
| **5-Suite Locked Item-Weighted** | **1,880** | **79.36%** *(1,492/1,880)* | **85.64%** *(1,610/1,880)* | **+6.28 pp** · ex-judge P95 `8.8s–25.9s` vs `30.1s–57.0s` |

- **Accounting separation (5 locked suites, 1,880q):**
  - **Shilu:** `0` write-time LLM tokens (local ingest takes local CPU time) + **`66.43M`** recorded reader tokens (`66,426,478` including replayed Map events; `63.76M` / `63,755,167` uncached reader calls; paired `HaluMem-Medium` reused `115/117` warm Map calls from the sealed `Sol` sieve cache).
  - **Hindsight 1.4.0:** **`88.55M`** write-time ingest tokens (`88,553,880`; `27.35 h` ingest wall time, before accounting for Shilu's local CPU ingest time) + **`66.46M`** completed reader tokens (`66,458,971`, excluding `11.11M` / `11,109,884` identifiable `J1` grading tokens) = **`155.01M`** recorded ingest + completed reader tokens (`166.73M` aggregate including `J1`; `155.62M` aggregate less identifiable `J1`, with `604,771` tokens unreconciled against completed reader events).
- **Note (\*):** On `MMLongBench-Doc`, Hindsight's Docling ingest took `6.14 h`, peaked at `11.34 GiB` RAM, and hit 3 OOMs + 1 timeout (`37/38` PDFs and `48/50` questions completed: `43.75%` completed accuracy, `42.00%` strict over all 50; `1` failed PDF accounted for the `2` unanswered questions).
- **Note (†):** Latency columns measure **recorded reader-path P95 excluding grading** under nearest-rank P95, with different timer boundaries: Hindsight's `query_engine_ms + reader_ms` includes its recall call (`LoCoMo-10` `n=1,540`; `MMLongBench-Doc` `n=48` completed), whereas Shilu's `wall_ms` begins inside `unified_read` after store preparation, initial evidence selection, and visual page selection (and includes warm Map reuse on paired `HaluMem-Medium`). Under consistent nearest-rank P95 including `J1` grading (`query_ms`), Hindsight totals are `60.2s` (all `1,540q`; `58.3s` source-reported on `1,388q`), `36.3s`, `35.0s`, `48.8s` (`50.3s` source-reported), and `57.9s`.

### B. Remaining 3 Suites (Reported Separately Where Scope or Sampling Differs)

| Public Benchmark | Scope | Hindsight `1.4.0` (`Sol`) | Shilu `v0.3.2` (`Sol`) | Notes |
| --- | --- | ---: | ---: | --- |
| **MemoryAgentBench** | Unmatched 100q samples *(Hindsight: 2 banks `AR07+CR00`; Shilu: 30 contexts; 8 overlapping IDs)* | 70.00% *(26.2s ex-judge / 28.5s incl. J1)* | 87.00% *(10.9s)* | Different sampling scopes (only `8/100` item IDs overlap; Hindsight `6/8` vs Shilu `7/8` on overlap); not a paired head-to-head delta; omits TTL/LRU competencies |
| **BEAM-100K** | Hindsight 20q slice / Shilu 100q | 50.00% *(51.7s nearest-rank / 55.1s source incl. J1)* | 59.00% *(23.8s)* | Different sample sizes; not merged into paired head-to-head delta |
| **LongMemEval-S** | Full 500 | Incomplete *(1/500 wall)* | **92.80%** *(9.4s)* | Hindsight took `58.4 min` and `4.41M` tokens to ingest 1 item; Shilu used `0` write tokens |

### C. Full 8-Suite Reader Upgrade Table (0-LLM Storage Architecture, Evaluated Across Reader Models)

Because Shilu writes `0` LLM tokens at ingest, changing the reader model from `Sol (medium)` to `Astra (medium)` requires zero write-time migration in production. In this evaluation harness, runs built fresh per-run temporary stores over the exact same frozen source histories on 7 of the 8 suites (`1,130` identical-input questions), while `LoCoMo-10` (`1,540` questions) differed at load time (`Sol` ran plain text without BLIP captions for Hindsight parity; `Astra` included `1,226` BLIP image captions). New readers still require evaluation:

| Suite | `N` | `Sol (medium)` | `Astra (medium)` | Write Tokens | `Astra` P95 · Avg Tok | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **LongMemEval-S** | 500 | 92.80% | **95.20%** | `0` | 98.8s · 160.8K | `+2.40 pp` on upgrade |
| **HaluMem (90 Medium + 90 Long)** | 180 | 92.22% | **95.00%** | `0` | 96.9s · 123.6K | `Astra` bleed `0.56%` (`1/180`), no-ev FMR `2/30`; `Sol` bleed `2/180`, no-ev FMR `3/30` |
| **MemoryAgentBench** | 100 | 87.00% | **90.00%** | `0` | 137.0s · 136.8K | AR + CR stratified across 30 contexts |
| **LoCoMo-10**\* | 1,540 | 87.73%\* *(plain text)* | **89.94%**\* *(+BLIP captions)* | `0` | 11.3s · 34.1K | *Input differs (`0/1,540` identical histories)* · C1 `83.69%` · C2 `86.60%` · C3 `70.83%` · C4 `95.48%` |
| **PerLTQA-ZH** | 100 | **91.00%** | 89.00% | `0` | 31.0s · 17.8K | Chinese long-term QA (`-2.00 pp` dip) |
| **PersonaMem-v2** | 100 | 48.00% | **72.00%** | `0` | 139.3s · 40.5K | Both `Sol` and `Astra` loaded native `expanded_persona` (`100/100` identical inputs) |
| **MMLongBench-Doc** | 50 | **74.00%** | 72.00% | `0` | 34.0s · 30.9K | Raw-page vision vs `56.00%` text-only (`+16–18 pp`; `-2.00 pp` dip) |
| **BEAM-100K** | 100 | 59.00% | **63.00%** | `0` | 315.8s · 249.6K | 20-conversation stratified sample |
| **7-Suite Input-Matched Weighted / Macro** *(excl. `LoCoMo-10`)* | **1,130** | **84.25% / 77.72%** *(952/1,130)* | **88.23% / 82.31%** *(997/1,130)* | **`0`** | — | `+3.98 pp` weighted on identical inputs (`1,130/1,130` matched receipts) |
| **8-Suite Raw Weighted / Macro** *(incl. `LoCoMo-10` caption diff)* | **2,670** | **86.25% / 78.97%** *(2,303/2,670)* | **89.21% / 83.27%** *(2,382/2,670)* | **`0`** | — | `derived_bytes_to_reader = 0` |

Zero write-time LLM storage eliminates write-time migration debt, not read-time cost or per-suite variance: two smaller suites dipped slightly (`PerLTQA-ZH` `91.00% → 89.00%`, `MMLongBench-Doc` `74.00% → 72.00%`), and `Astra` recorded high P95 read latency on long-horizon suites (`98.8s` on `LongMemEval-S`, `315.8s` on `BEAM-100K`). Note that cross-model latency differences are confounded by asymmetric Map-cache replay (`Sol` replayed `3,031/3,031` cached Map calls on `LongMemEval-S` and `912/912` on `BEAM-100K`, whereas `Astra` ran mostly cold at `43/3,031` and `0/912`), so the `Sol → Astra` latency jump cannot be attributed solely to the model swap.

### D. Audited Disclosures & Known Caveats

- **Hindsight comparison scope:** Paired scores evaluate Hindsight `1.4.0`'s single-shot `recall + Reader` path under the same `gpt-6.2-sol (medium)` model and 3-family judge; they do not represent Hindsight's full reflection or continual-learning workflows, and Hindsight's official `recall` API also supports returning raw text chunks directly.
- **Audited upstream label & protocol issues (28 items, raw scores unchanged):** `25` hard conflicts plus `3` semantic ambiguities across `12` LoCoMo Cat 2, `4` HaluMem, `4` MemoryAgentBench CR, `4` PerLTQA-ZH, `3` LongMemEval-S, and `1` MMLongBench-Doc.
- **Protocol asymmetries & warm-cache reuse:** On `HaluMem-Medium`, Shilu enforced strict `as_of` temporal cutoffs while Hindsight did not (causal effect not isolated). On `PersonaMem-v2`, both Shilu (`Sol` and `Astra`) and Hindsight loaded native `expanded_persona` profiles. In the `Sol` cohort, paired `HaluMem-Medium` reused `115/117` cached Map calls, and among the `790` non-5-suite `Sol` items, `722` reused cached Map calls from the sealed `Sol` Map sieve cache (including `3,031/3,031` Map calls on `LongMemEval-S` and `912/912` on `BEAM-100K`) while `68` required no Map calls; by contrast, `Astra` ran mostly cold (`43/3,031` cached Map calls on `LongMemEval-S`, `0/912` on `BEAM-100K`).
- **Observed `v0.3.2` limitations:** On `HaluMem` (90 Medium + 90 Long), no-evidence false-memory rate was `2/30` (`6.67%`) on `Astra` and `3/30` (`10.00%`) on `Sol` (`1/15` on paired `Sol` 90q). On `MMLongBench-Doc`, visual out-of-range page citations were `4/50` (`8%`, addressed by the default visual page gate added in `v0.3.3`).
- **Public reproducibility boundary:** Sections 1 and 2 (`bench_v040.py` and `benchmarks/litmus/run_litmus.py`) are directly reproducible offline from this repository. Section 3 publishes the audited QA evaluation ledger and methodology; the locked external benchmark manifests, evaluation harness, and per-item run receipts are not bundled in this public mirror.
- **Anonymized private current-state check:** An internal current-state evaluation case is withheld along with its identifying context and source records. Public fixtures cannot independently reproduce it; do not infer current-state accuracy from aggregate QA scores.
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
