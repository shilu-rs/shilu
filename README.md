<div align="center">
<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="60" height="60" alt="Shilu">
  </picture>
</p>

# Shilu

**Stop letting LLMs rewrite your memory — let them read the originals directly.**

Local AI memory in a single 5.9 MB Rust + SQLite binary: **1 kernel + 3 universal prompt lines (0 per-benchmark tuning · 0 vector DB · 0 write-time LLM tokens · cryptographic forgetting)** — **#1 on 6 of 8 suites**, **7:0** against write-time summarization, **~2.2×–27× cheaper** end-to-end, and **1.7×–6.6× faster** queries on the **accuracy × total cost × total speed Pareto frontier**.

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg?style=flat-square" alt="License: GNU AGPL-3.0-only"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.3.3-10b981.svg?style=flat-square" alt="Release v0.3.3"></a>
  <img src="https://img.shields.io/badge/binary-5.9%20MB%20%C2%B7%2011%2C284%20LOC-1f2937.svg?style=flat-square" alt="5.9 MB · 11,284 LOC">
  <img src="https://img.shields.io/badge/write%20cost-0%20LLM%20tokens-b45309.svg?style=flat-square" alt="0 Write LLM Tokens">
  <img src="https://img.shields.io/badge/text%20vectors-0%20required-0284c7.svg?style=flat-square" alt="0 Text Vectors">
</p>
</div>

## Install and try the offline demo

Prebuilt `v0.3.3` release archives bundle both the verified native `shilu` binary and `shilu-cli` (requires Python 3.11+). The demo uses a disposable store and leaves host settings alone.

**macOS / Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.sh | sh && export PATH="$HOME/.local/bin:$PATH" && shilu-cli demo
```

**Windows x64 · PowerShell**

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.ps1 | iex
$env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
shilu-cli demo
```

The demo opens the original, approves A, replaces it with B, erases B and rebuilds the index. Look for `B decrypted 0 bytes` and `unknown_after_erasure`. A is still history and stays retired. Also explore the 5-line [Python SDK](packages/shilu-sdk-py/README.md) &amp; [TypeScript SDK](packages/shilu-sdk-ts/README.md), interactive Evidence Workbench (`shilu-cli ui`), live premise-invalidation receipts (`shilu-cli receipt`), vendor-neutral 5-axis [Litmus protocol](docs/LITMUS_PROTOCOL.md) (`shilu-cli litmus`), community [RFCs](docs/rfcs/RFC-001-long-range-understanding.md), and the [licensing FAQ](LICENSING_FAQ.md).

<p>
  <strong><a href="#60-second-zero-compile-setup">Connect a host</a></strong> ·
  <strong><a href="#auditable-benchmarks">Auditable Benchmarks</a></strong> ·
  <strong><a href="#hardware--setup-recommendations">Hardware &amp; Config</a></strong> ·
  <strong><a href="#why-zero-vectors-and-zero-summaries-win">How It Works</a></strong> ·
  <strong><a href="docs/SETUP.md">Setup Guide</a></strong> ·
  <strong><a href="README.zh-CN.md">简体中文</a></strong>
</p>

<p align="center">
  <img src="docs/assets/shilu-v032-story-en.svg" alt="Shilu v0.3.2 5-second proof: Mon approve A, Tue retire A and adopt B, Thu hard-erase B, Fri new session blocks DELETE FROM tenants and retired Plan A never resurrects" width="900" />
</p>

Most AI memory tools burn tens of millions of tokens rewriting your conversations into lossy summaries and graphs. They take hours to ingest, silently drop exact constraints, drift when plans change, and revive deleted facts from derived caches or old backups.

**Shilu takes the opposite bet: store verbatim, read originals directly.** Writing uses **0 LLM calls**, keeping your conversations and files byte-for-byte in local SQLite (`12` strict tables). When you ask a question, Shilu never feeds lossy summaries — its local Rust kernel pinpoints SHA-256-verified raw byte windows (and raw document pages) so the model **reads the originals directly**. Explicit state transitions (`ASSERT` / `RETIRE`) track every decision across time, and forgetting destroys per-unit keys so even restoring yesterday's backup decrypts **0 bytes**. Speaks standard stdio MCP with **Claude Code, Codex, Cursor, Windsurf, Hermes, DeepSeek Harness, OpenClaw, OpenCode, Cherry Studio, Cline**, and any other MCP client.

---

## Why not another summary DB or `CLAUDE.md`?

| Dimension | Summary / Graph Memory *(Mem0, Hindsight, Graphiti)* | Flat Verbatim / Markdown *(CLAUDE.md, RAG)* | **Shilu** |
| --- | --- | --- | --- |
| **Write cost** | Tens of millions of LLM tokens · hours of ingest | Manual upkeep or continuous re-embedding | **0 LLM tokens · milliseconds** |
| **Total cost & speed** | ~2.2×–27× higher end-to-end cost · 28–58 s query P95 | Manual search or vector drift | **~2.2×–27× cheaper end-to-end · `1.7×–6.6×` faster queries** |
| **Model compounding** | Old memories locked in yesterday's lossy summary | Plain text with no structure | **Same store, zero re-ingest — smarter models lift scores for free** |
| **Real forgetting** | Soft-delete or app-layer cleanup; backups revive | Manual grep across files | **Explicit `ASSERT/RETIRE` + key destruction (`0` bytes)** |
| **Local footprint** | Docker + Postgres/Neo4j + vector DB + GPU/API bills | Vector DB or manual files | **One 5.9 MB binary · 0 vector DB · 108–142 ms @ 1.09M** |

---

## Auditable Benchmarks

Self-reported 95% scores are everywhere in AI memory — usually backed by a lenient single judge and hidden ingest bills. **Shilu audits its benchmarks the same way it audits memory:**

- **1 kernel · 3 universal prompt lines · blind 3-family arbitration**: `5,406` public evaluations on one locked build (**`shilu-v7@e702c12`**). All 8 diverse benchmarks share the exact same 5.9 MB Rust kernel and **3 universal prompt lines** (`STANDARD` + `SIEVE` + `REDUCE`, **zero per-benchmark branches or tuning**). Every `J1`/`J2` disagreement goes to an isolated third model family (`J3`; `227/227` resolved), with zero score overrides (28 audited upstream label errors disclosed separately).
- **Four counter-intuitive Pareto results**:
  1. **#1 on `6 / 8` suites with zero tuning + `7:0` head-to-head sweep**: Achieves **4 category #1 positions** (`HaluMem 95.0%` World #1, `PerLTQA-ZH 91.0%` Chinese #1, `PersonaMem-v2 72.0%` OSS #1, `MMLongBench-Doc 74.0%` memory-system #1) + **2 reproducible OSS SOTA crowns** (`LongMemEval-S 95.2%`, `LoCoMo-10 89.94%`). Same-model 1:1 (`gpt-6.2-sol medium`) vs. **Hindsight 1.4.0** sweeps **`7:0`** (**`76.99%` vs. `61.46%`**, `+15.54 pp`); on suite #8 `LongMemEval-S` (500q), Hindsight took **58.4 min / 4.41M tokens to ingest a single item** (~`2.20B` tokens / `20.3 days` projected), while Shilu scored **`92.80%`** (`Astra`: **`95.20%`**) at `0` ingest tokens.
  2. **Total-speed Pareto dominance (`0` ingest wait + `1.7× – 6.6×` faster queries)**: Across all 7 completed suites, Shilu needs zero write-time precomputation yet still delivers faster query P95 (`8.8 s – 25.9 s`) than Hindsight (`28.5 s – 58.3 s` on top of `29.99 h` ingest).
  3. **End-to-end cost (write + read) is `~2.2× – 27×+` cheaper**: Across the 5 full suites (1,880q), Hindsight spent `88.55M` ingest tokens (`27.35 h`) + `78.17M` query/J1 tokens = **`166.7M` total** (~`160M` excl. ~`7M` J1), whereas Shilu spent **`0` write + `71.4M` read** (**`~2.2×` cheaper end-to-end**). On suite #8 `LongMemEval-S` (500q), Shilu's entire **`81.4M`** total bill is **`27×+` cheaper (96%+ less)** than Hindsight's projected write-only **`2.20B`** bill.
  4. **Free model-upgrade compounding**: On the exact same frozen 0-LLM store with zero re-ingestion, upgrading the reader from `Sol` to `Astra` lifts 8-suite weighted accuracy from **`86.25% → 89.21%`** (`LongMemEval-S 95.20%`, `HaluMem 95.00%`, `MemoryAgentBench 90.00%`, `LoCoMo-10 89.94%`).

<p align="center">
  <img src="docs/assets/shilu-v032-benchmarks-en.svg" alt="Shilu v0.3.2 8-benchmark standing (#1 on 6/8), 1 kernel + 3 prompt lines, 7:0 sweep vs Hindsight 1.4.0, ~2.2x-27x lower end-to-end cost, and 1.7x-6.6x faster queries" width="960" />
</p>

### Same-Model 1:1 Across All 8 Suites: `Shilu v0.3.2` vs. `Hindsight 1.4.0` (`gpt-6.2-sol medium`)

| Public Benchmark | Scope / `N` | Hindsight `1.4.0` *(P95)* | **`Shilu v0.3.2`** *(P95)* | Accuracy Delta & Speedup |
| --- | ---: | ---: | ---: | --- |
| **`LoCoMo-10`** | Full 1,540 *(text-only)* | 84.09% *(58.3s)* | **87.73%** *(8.8s)* | **+3.64 pp** · **6.6×** faster |
| **`PerLTQA-ZH`** | Full 100 *(Chinese)* | 59.00% *(36.3s)* | **91.00%** *(14.4s)* | **+32.00 pp** · **2.5×** faster |
| **`HaluMem-Medium`** | Full 90 *(strict `as_of`)* | 81.11% *(35.0s)* | **92.22%** *(20.0s)* | **+11.11 pp** · **1.7×** faster *(bleed `1/90`)* |
| **`PersonaMem-v2`** | Full 100 *(no ext profile)* | 44.00% *(50.3s)* | **48.00%** *(25.9s)* | **+4.00 pp** · **1.9×** faster |
| **`MMLongBench-Doc`** | Full 50 *(38 PDFs)* | 42.00%\* *(57.9s)* | **74.00%** *(15.1s)* | **+32.00 pp** · **3.8×** faster *(`0` OOMs)* |
| **5 Full-Suite Macro** | **1,880** | **62.04%** | **78.59%** (`5:0`) | **+16.55 pp** · **`71.4M`** total vs. **`166.7M`** *(~`160M` excl. J1 ≈ **~2.2× cheaper** + `27.35 h` saved)* |
| **`MemoryAgentBench`** | Full aligned 100 | 70.00% *(28.5s)* | **87.00%** *(10.9s)* | **+17.00 pp** · **2.6×** faster *(HS CR drops to 46%)* |
| **`BEAM-100K`** | HS 20q slice / Shilu 100q | 50.00% *(55.1s)* | **59.00%** *(23.8s)* | **+9.00 pp** · **2.3×** faster |
| **7-Suite Macro** | — | **61.46%** | **76.99%** (**`7:0`**) | **+15.54 pp** · **`0`** vs. **`98.05M` ingest tok / `29.99 h`** |
| **`LongMemEval-S`** | Full 500 | Incomplete *(1/500 wall)* | **92.80%** *(9.4s)* | HS **58.4m / 4.41M tok** per item ingest; Shilu **`0`** write |

> **Note (\*)**: On `MMLongBench-Doc`, Hindsight's native Docling ingest took `6.14 h`, peaked at `11.34 GiB` RAM, and hit 3 OOMs + 1 timeout (`43.75%` across 48/50 completed).

**Reproduce offline locally right now (0 API keys, ~5 seconds):**

```sh
python3 scripts/litmus_10q.py --binary target/release/shilu   # 10/10 decision semantics, provenance & hard erasure
python3 scripts/smoke_180s.py --binary target/release/shilu   # End-to-end offline acceptance (~0.45 s)
```

<details>
<summary><strong>Expand: Zero-Reingest Model Compounding (Full 8-Suite 2,670 × 2 Ledger) &amp; 28-Item Mislabel Disclosure</strong></summary>

| All 8 Suites (Same 0-LLM Store, Zero Re-Ingest) | `N` | `Sol (medium)` | **`Astra (medium)`** | Write Tok | `Astra` P95 · Avg | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **`LongMemEval-S`** | 500 | 92.80% | **95.20%** | `0` | 98.8 s · 160.8K | `+2.40 pp` free gain on upgrade |
| **`HaluMem-Medium`** | 180 | 92.22% | **95.00%** | `0` | 96.9 s · 123.6K | Bleed **`0.56%`** (`1/180`) · no-ev FMR **`2/30`** |
| **`MemoryAgentBench`** | 100 | 87.00% | **90.00%** | `0` | 137.0 s · 136.8K | `+3.00 pp` free gain on upgrade |
| **`LoCoMo-10`** | 1,540 | 87.73% *(text-only)* | **89.94%** | `0` | 11.3 s · 34.1K | C1 `83.69%` · C2 `86.60%` · C3 `70.83%` · C4 `95.48%` |
| **`PerLTQA-ZH`** | 100 | **91.00%** | 89.00% | `0` | 31.0 s · 17.8K | Strong across both models |
| **`PersonaMem-v2`** | 100 | 48.00%\* | **72.00%**\* | `0` | 139.3 s · 40.5K | *`Sol` strips ext profile for parity; `Astra` uses native profile* |
| **`MMLongBench-Doc`** | 50 | **74.00%** | 72.00% | `0` | 34.0 s · 30.9K | Text-only `56%` → raw-page vision `+16 pp` |
| **`BEAM-100K`** | 100 | 59.00% | **63.00%** | `0` | 315.8 s · 249.6K | `+4.00 pp` free gain on upgrade |
| **8-Suite Weighted / Macro** | **2,670** | **86.25% / 78.97%** | **89.21% / 83.27%** | **`0`** | — | `derived_bytes_to_reader = 0` · `10/10` hard erasure |

- **Verified local speed & erasure**: **`108–142 ms`** live queries at 1.09M witnesses; **`0.044 ms`** hot window reads; **`10/10 PASS`** destructive hard-erasure probes (`body_bytes_decrypted = 0`, `0` revivals on old backup restore).
- **Fairness & audit notes**: The `790` symmetric `Sol` companion items reuse the sealed `Sol` Map sieve cache from the same locked revision; Hindsight performs solidly on static fact recall (`MAB-AR 94.0%`) and explicit online `invalidate + delete`, and all input asymmetries favored Hindsight (`expanded_persona` loaded, no `HaluMem as_of` cutoff); `28` objectively verifiable upstream label errors (`12` LoCoMo Cat 2, `4` HaluMem, `4` MAB CR, `4` PerLTQA, `3` LongMemEval, `1` MMLongBench) are disclosed without altering raw scores.

</details>

---

## 60-Second Zero-Compile Setup

<p align="center">
  <img src="docs/assets/shilu-v032-ecosystem-en.svg" alt="Shilu v0.3.2 zero-friction ecosystem: 60-second import, single 5.9 MB binary, standard MCP for every AI client" width="900" />
</p>

**Automatic setup** supports Claude Code (`claude-code`), Codex, Cursor, Windsurf and OpenCode. **OpenClaw is snippet-only.** Merge `mcp.servers.shilu` into your configuration and check Settings → MCP. No file is written and no automatic connection is claimed.

The example uses Codex. Substitute your host and review the preview before applying. Status checks the config, store and stdio handshake. Default read-only access covers `file,clip,obsidian,session,decisions,chatgpt,claude`. Hosts may send retrieved text to their models. To restrict access, add `--allow file,clip` to both preview and write commands.

```sh
connector="$HOME/.local/share/shilu/scripts/connect.py"
python3 "$connector" --list-hosts
python3 "$connector" --host codex
python3 "$connector" --host codex --init --write
python3 "$connector" --host codex --status
```

```powershell
$connector = "$env:USERPROFILE\.local\share\shilu\scripts\connect.py"
python "$connector" --host codex
python "$connector" --host codex --init --write
python "$connector" --host codex --status
```

Print the OpenClaw snippet with `python3 "$connector" --host openclaw`. For an existing store, keep its original `--db` and `--trust`. See the [setup guide](docs/SETUP.md).

### Import chat history

Initialize the store above first. On macOS / Linux, choose the import line you need and use your actual filename. Direct JSON, export directories and ZIPs are supported. Only `conversations.json` and `memories.json` are read from ZIPs, up to 512 MiB combined uncompressed. Pass explicit grants when querying the native CLI directly.

```sh
db="$HOME/.shilu/canonical.db"
trust="$HOME/.shilu/trust"
shilu-cli import --db "$db" --trust "$trust" --chatgpt "$HOME/Downloads/chatgpt-export.zip"
shilu-cli import --db "$db" --trust "$trust" --claude "$HOME/Downloads/claude-export.zip"
shilu-cli import --db "$db" --trust "$trust" --obsidian "$HOME/Documents/Vault"
shilu --db "$db" --trust "$trust" --allow chatgpt,claude,obsidian locate "Orchid"
shilu-cli drop --db "$db" --trust "$trust" --clipboard
shilu-cli ui --db "$db" --trust "$trust" --allow file,clip,obsidian,session,decisions,chatgpt,claude,inbox
```

---

## Hardware & Setup Recommendations

There is only **one unified Shilu**. Start with default plain text — **do not buy a GPU, install Docker, or stand up a vector DB.** Add optional multimodal & OCR extensions on the exact same schema 7 store only if you search scanned PDFs or dense visual charts.

| Dimension | 📝 Plain Text (Default — 90% of users) | 🖼️ + Optional Multimodal Extension (off by default) |
| --- | --- | --- |
| **Hardware** | **CPU only · 8 GB RAM · No GPU** | Text PDF/PPTX/tables stay CPU-only; scanned PDFs run CPU OCR; GPU/large RAM only needed for local visual-chart embedding |
| **Stack** | Single 5.9 MB binary (bundled SQLite). Zero vector DB, zero Docker, zero API key. | `shilu-parsers` streaming extraction + 110 DPI adjacent physical-page visual binding (never auto-downloads weights) |
| **Best Cross-Platform OCR / Vision** | Uses your connected AI client directly (auto-detects local **Ollama / LM Studio**) | **macOS**: Built-in **Apple Vision** (zero download)<br>**Win / Linux**: **RapidOCR** *(ONNX / OpenVINO)* or **PP-OCRv6 small** *(~0.45 s/page)*; **Tesseract 5.5+** for clean English<br>**Visual page lookup**: Optional **`WeMM-Embedding-Omni-3B`** *(24–32 GB Mac / 12–16 GB VRAM)* or any `/v1/embeddings` model (*Qwen3-VL-Embedding-2B*). No GPU? Let your multimodal host inspect 110 DPI page PNGs directly or configure an explicit cloud vision API. |

| Scenario | Recommended Stack | Minimum Hardware | Runtime Requirement |
| --- | --- | --- | --- |
| **Daily cross-tool memory** | `shilu` binary + MCP | CPU · 8 GB RAM · No GPU | None *(Python 3.10+ for helper scripts)* |
| **Import, inbox, UI & deep read** | + `shilu-cli` / `shilu-rightbrain` | CPU · 8–16 GB RAM · No GPU | Python 3.11+ *(3.12+ covers all packages)* |
| **Scanned PDFs / PPTX / big tables** | + `shilu-parsers` + CPU OCR | CPU · 8–16 GB RAM | Apple Vision (macOS) / RapidOCR or Tesseract (Win/Linux) |
| **Visual page lookup (charts/scans)** | + `WeMM-Embedding-Omni-3B` *(or 2B VLM embedder)* | 24–32 GB Apple Silicon or 12–16 GB VRAM *(2B: 16 GB Mac / 8–12 GB VRAM)* | Local loopback `/v1/embeddings` |
| **Encrypted multi-device sync** | + `shilu-sync` | 1 always-on CPU primary (Mac mini / VPS) + laptops | Python 3.12+ · HTTPS + Ed25519 *(LAN / Tailscale / relay)* |

---

## Why Zero Vectors and Zero Summaries Win

<p align="center">
  <img src="docs/assets/shilu-v032-arch-en.svg" alt="Shilu v0.3.2 three structural guarantees and ablation proof: verbatim originals, cryptographic erasure, and scale-invariant reading" width="900" />
</p>

Every piece we deleted was forced out by controlled ablations:
- **Zero write-time summaries**: Adding lightweight summaries on `BEAM-100K` moved coverage by just `+0.08 pp` while adding `+2,570` noise tokens/question. The kernel stays 0-LLM; any optional derived layer is 100% rebuildable with `instruction_authority = none`.
- **Zero plain-text vectors**: In our 160-question ablation, adding local text vectors yielded only **`+4.40 pp`** while adding an extra erasure-leak surface. Dropping text vectors and spending read-time budget on concurrent **ID-only coordinate sieving (`derived_bytes_to_reader = 0`)** + mandatory lexical seeds delivered **`+25.0 pp`**.
- **Raw-page multimodal instead of chart-to-text**: Plain text has exact lexical tokens so it needs `0` vectors; images allow lightweight read-time page lookup, while still refusing lossy write-time chart-to-text conversion — delivering raw 110 DPI page PNGs directly to the vision model (`74% vs. 42%` on `MMLongBench-Doc`, `0` write VLM tokens, `0` OOMs, and free gains as vision models improve).

---

## Honest Limits, Who It's For & Upgrading

- **Built for you if** you bounce between multiple AI coding/writing tools every day, care about exact quotes, retired decisions never reviving, and real deletion, and refuse to run Docker + vector DBs + write-time LLM bills just for memory.
- **Not for you if** you want a hosted cloud SaaS with zero local files, a multi-user team wiki UI, or a black-box agent that rewrites all your chats into automatic long-form summaries.
- **Known limits (planned above the immutable kernel in `v0.3.3`)**: (1) **Book-length global synthesis** over hundreds of sessions (exploring opt-in, rebuildable navigation overlays); (2) **Test-time learning / experience transfer (`TTL`)** across repeated corrections (exploring read-time contrastive reasoning and auditable, revocable rule layers without polluting the 0-LLM core).

<details>
<summary><strong>Lossless upgrade from v0.2.x / v0.3.0 / v0.3.1 &amp; offline source build</strong></summary>

**Upgrade (never re-run `init` on an existing store; keep your original DB and `--trust` paths):**

```sh
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust verify
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust index --rebuild
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust doctor
```

**Offline build & self-check from source (`cargo fetch --locked` once if dependencies are not cached):**

```sh
cargo build --release --locked --offline -p shilu
python3 scripts/litmus_10q.py --binary target/release/shilu
python3 scripts/smoke_180s.py --binary target/release/shilu
```

</details>

[Setup Guide](docs/SETUP.md) · [CLI and MCP](docs/MCP_AND_CLI.md) · [Reader Contract](docs/agentic-read.md) · [Architecture](docs/V7_ARCHITECTURE_SPEC.md) · [Recovery](docs/M1_FORMAT.md) · [Ingestion](docs/M4_PIPE.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
