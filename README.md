<div align="center">

# Shilu / 实录

### Don't let a fresh Codex session ship Monday's killed `DELETE FROM tenants`.

**Summarizers store an AI's lossy recap. Shilu stores the exact source bytes you can reopen.**  
One **5.17 MB** Rust + SQLite binary (**5,145 production LOC**, **0 write-time LLM tokens**, **0 Docker**, **0 GPU by default**) for Codex, Claude Code, Cursor, and WorkBuddy — with bitemporal decision replay, SHA-256 quote anchors, multimodal OCR/vector projections, and irreversible per-unit key erasure.

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg" alt="License: GNU AGPL-3.0-only"></a>
  <a href="RELEASE_NOTES_v0.2.0.md"><img src="https://img.shields.io/badge/release-v0.2.0-10b981.svg" alt="Release v0.2.0"></a>
  <img src="https://img.shields.io/badge/binary-5.17%20MB%20%C2%B7%205%2C145%20LOC-1f2937.svg" alt="5.17 MB 5,145 LOC">
  <img src="https://img.shields.io/badge/write%20cost-0%20LLM%20tokens-b45309.svg" alt="0 Write LLM Tokens">
  <img src="https://img.shields.io/badge/MMEnterprise--Bench-78.2%25%20(1%2C613q)-2563eb.svg" alt="MMEnterprise-Bench 78.2%">
</p>

<p>
  <strong><a href="#60-second-setup-codex--claude-code--cursor--workbuddy">60s Quickstart</a></strong> ·
  <strong><a href="#how-shilu-differs-from-other-ai-memory-systems">Why Shilu vs Others</a></strong> ·
  <strong><a href="#8-benchmark-evidence-text--multimodal-enterprise">8-Benchmark &amp; Multimodal Results</a></strong> ·
  <strong><a href="docs/HARDWARE_AND_PLATFORM_GUIDE.md">Hardware Guide</a></strong> ·
  <strong><a href="README.zh-CN.md">简体中文</a></strong>
</p>

</div>

<p align="center">
  <img src="docs/assets/shilu-v020-hero-en.png" alt="Shilu v0.2.0 catching a retired Monday DELETE FROM tenants draft with Tuesday's SHA-256 verified ruling, alongside the 1,540-question LoCoMo head-to-head bill against Hindsight 1.3.2" width="900" />
</p>

---

## How Shilu Differs From Other AI Memory Systems

Shilu learns from what existing memory systems get right (bitemporal edges, hybrid retrieval, multimodal grounding) while refusing their two biggest traps: **lossy write-time LLM rewriting** and **unverifiable derived state**.

| Dimension | Write-Time Summarizers *(Mem0 · Hindsight · Letta)* | Temporal Graphs *(Zep / Graphiti)* | Static Rules / Plain RAG *(`AGENTS.md` · Vector DB)* | **Shilu `v0.2.0`** |
| --- | --- | --- | --- | --- |
| **Source of truth** | LLM-rewritten recaps & observations | LLM-extracted entities & edges | Manual markdown or unverified chunks | **Immutable original bytes (`quote_sha256`)** |
| **Write-time LLM cost** | High (burns tokens & hours on ingest/consolidation) | High (LLM extraction on every turn) | Zero / manual copy-paste | **Zero (`0` write LLM tokens, ms ingest)** |
| **Bitemporal rulings & overrides** | Summaries blend or overwrite old drafts | Strong (valid / invalidated edges) | None (`AGENTS.md` misses daily overrides) | **Explicit `AuthorityAction` (`ASSERT/RETIRE/CHALLENGE/REINSTATE`) + `valid_at` / `known_at`** |
| **Multimodal (slides, PDFs, charts)** | Text-only or lossy write-time VLM captions | Text-only graph nodes | Separate vector pipeline | **Disposable `Media<Ocr>` (`derived=true`, `instruction_authority=none`) + optional WeMM-3B visual vectors (`78.2%` MMEnterprise-Bench, `86.7%` image-only)** |
| **Hard erasure & anti-rollback** | Soft delete / prune; old backups resurrect | Edge invalidation; old backups resurrect | Manual delete; backups resurrect | **Per-unit 32B ChaCha20-Poly1305 DEK shredded + external Ed25519 anti-rollback journal** |
| **Rebuildability & footprint** | Derived state entangled with DB; Docker/services | Graph DB + LLM stack | Re-embed everything | **100% disposable projections (`index --rebuild`), 5.17 MB binary, 5,145 LOC, 0 Docker/GPU default** |
| **Future model upgrades** | Locked into yesterday's weaker model's recaps | Locked into old extraction ontology | Static | **Original bytes stay intact — tomorrow's stronger model reads primary evidence directly** |
| **Where others still win** | **Cross-book narrative synthesis & multi-hop aggregation** *(BEAM-100K, LoCoMo Cat 1)* | Managed cloud entity graphs & dashboards | Zero-code static team prompts | **Best when fidelity, zero write cost, local privacy, and auditability matter most** |

---

## 60-Second Setup (Codex · Claude Code · Cursor · WorkBuddy)

### 1. Install the prebuilt binary (verifies `SHA256SUMS.txt` directly from GitHub)

```sh
# macOS / Linux (5.17 MB on macOS ARM64; zero Docker, zero GPU, zero API keys)
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.0/scripts/install.sh | sh -s -- v0.2.0
```

```powershell
# Windows x64 (PowerShell)
irm https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.0/scripts/install.ps1 | iex
```

### 2. Connect your AI host (preview first, `.bak` backup on `--write`)

```sh
# Preview exact config changes for Codex (also supports: claude-code, cursor, workbuddy)
python3 scripts/connect.py --host codex --init

# Apply with automatic .bak backup + install the shilu-memory recall skill
python3 scripts/connect.py --host codex --init --write
```

> Default MCP exposure is **read-only** (`locate`, `resolve`, `collect`, `open`) over stdio. Pass `--allow-write` only if you want the agent to record decisions via `remember`. Roll back anytime with `python3 scripts/connect.py --host codex --uninstall --write`.

<details>
<summary><strong>Prefer manual MCP config? Copy JSON / TOML directly</strong></summary>

Initialize a private store once (`umask 077 && shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust init`), then add:

**Codex (`~/.codex/config.toml`)**
```toml
[mcp_servers.shilu]
command = "shilu"
args = ["--db", "/abs/path/to/canonical.db", "--trust", "/abs/path/to/trust", "serve", "--stdio"]
```

**Claude Code / Cursor / WorkBuddy (`mcpServers` JSON)**
```json
{
  "mcpServers": {
    "shilu": {
      "command": "shilu",
      "args": ["--db", "/abs/path/to/canonical.db", "--trust", "/abs/path/to/trust", "serve", "--stdio"]
    }
  }
}
```

</details>

<details>
<summary><strong>30-second offline proof: reproduce the <code>DELETE FROM tenants</code> save + key erasure</strong></summary>

```sh
umask 077
work=$(mktemp -d)
mem() { shilu --db "$work/canonical.db" --trust "$work/trust" "$@"; }

mem init
mem clip 'Monday brainstorm: hard-delete inactive tenant rows after 30 days (DELETE FROM tenants).' --source mon-design
mem clip 'Tuesday legal review: NEVER hard-delete tenant rows; soft-archive only (archived_at) for 7-year compliance.' --source tue-legal

# Record Monday's draft, then explicitly retire it with Tuesday's legal ruling
mem remember --json '{"scope":"eng","subject":"tenant-cleanup","key":"retention-policy","witness":1,"valid_at":1000}'
mem remember --json '{"scope":"eng","subject":"tenant-cleanup","key":"retention-policy","witness":2,"op":"RETIRE","target":1,"valid_at":2000}'
mem remember --json '{"scope":"eng","subject":"tenant-cleanup","key":"retention-policy","witness":2,"valid_at":2000}'

# Friday session asks what rules today -> returns Tuesday's exact verbatim quote + quote_sha256
mem resolve tenant-cleanup --scope eng --key retention-policy
mem verify
```

To test irreversible local erasure, take the `logical=<TAG>` printed by `clip`, preview targets with `mem forget --logical <TAG>`, confirm with `--expected <PLAN_DIGEST>`, then re-run `mem verify` and `mem index --rebuild`.

</details>

---

## 8-Benchmark Evidence (Text + Multimodal Enterprise)

<p align="center">
  <img src="docs/assets/shilu-v020-benchmarks-en.png" alt="Shilu v0.2.0 across MMEnterprise-Bench (1,613 multimodal enterprise questions, 78.2% full / 68.8% zero-vector) and 7 public text benchmarks (6,176 scored runs)" width="900" />
</p>

### 1. Multimodal Evolving Workspace: `MMEnterprise-Bench` (1,613q · 7,140 Records)

Most memory engines only test text chat logs. Real work lives across **Slack, email, Notion, slides, PDFs, and charts that contradict each other over time**. On full [MMEnterprise-Bench](https://arxiv.org/abs/2610.27911) (1,613 questions · 1,415 visual assets · official `mmeb score` & `validate.py`, `0 missing`, zero OCR text leaked to the reader, same `GPT-5.6 Luna` reader/judge):

| System (full 1,613q · official `mmeb score`) | Depth `k` | Evidence Recall | Cross-Source (212) | Temporal (212) | Image-Only (563) | Unanswerable (87) | **Overall Accuracy** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Paper `GPT-5.6 Luna` + `2B` retriever | 10 | 41.3% | 35.4% | 33.5% | — | 63.2% | 51.3% |
| Paper `GPT-5.6 Luna` + `8B` retriever | 10 | 43.0% | — | — | — | — | 52.2% |
| Paper `GPT-5.6 Luna` + `8B` retriever | 100 | 67.3% | — | — | — | — | 71.2% |
| Paper top baseline: `GPT-5.6 Sol` + `8B` | 100 | 67.3% | — | — | — | — | 77.2% |
| **Shilu Tier 0 · 0 vectors** *(5MB Rust + local OCR)* | **10** | 62.7% | 58.0% | 54.2% | 79.8% | 67.8% | **68.8%** (`1,110`) |
| **Shilu Full** *(+ WeMM multimodal vectors)* | **10** | 67.0% | 59.9% | 59.4% | 83.8% | 63.2% | **72.5%** (`1,170`) |
| **Shilu Full** *(+ WeMM multimodal vectors)* | **20** | **76.9%** | **68.4%** | **67.0%** | **86.7%** | **73.6%** | **78.2%** (`1,261`) |

- **Zero-vector Tier 0 (`68.8%` @ `k=10`)** ingests all 7,140 records in **2.73s** (`10.48 MB` store, `0.01s` index sync) and beats the paper's `8B (k=10)` baseline (`52.2%`) by **`+16.6 pp`**.
- **Full Shilu (`78.2%` @ `k=20`)** beats same-model `GPT-5.6 Luna + 8B (k=100)` (`71.2%`) by **`+7.0 pp`** using **1/5 the context**, and edges the overall paper leaderboard top baseline `GPT-5.6 Sol + 8B (k=100)` (`77.2%`) by **`+1.0 pp`** (with **86.7%** on image-only questions).
- **How Shilu handles multimodal without corrupting truth**: OCR text is indexed strictly in disposable `Media<Ocr>` projections (`derived=true`, `instruction_authority=none`) so OCR hallucinations can never pose as user rulings, and original images/pages are routed cleanly via optional Apache-2.0 WeMM-3B embeddings (`extras/wemm-omni-embed/`).

### 2. Head-to-Head vs Hindsight 1.3.2 (LoCoMo-10 · All 1,540 Questions)

Hindsight 1.3.2 is a strong write-time consolidation memory system (`85.65%` on full LoCoMo). On the exact same **1,540 questions** with the same reader (`DeepSeek V4.1 Flash`, 3-judge majority + blind `Gemini 4 Neon` tiebreak, `77/77` A/A zero-flip stability):

| Metric (LoCoMo-10 · 1,540 questions) | **Shilu `v0.2.0` T0** *(0 vectors · CPU)* | **Shilu `v0.2.0` T2** *(+local vectors)* | Hindsight 1.3.2 *(`recall_reader`)* |
| --- | ---: | ---: | ---: |
| **Reader accuracy (1,540q)** | 84.35% (`1,299`) | **85.84%** (`1,322`) | 85.65% (`1,319`) |
| **Write-time LLM tokens** | **0** | **0** | 8,098,391+ *(Retain 2.51M + Consol 5.59M)* |
| **Write-time wall clock** | **milliseconds** | **milliseconds** | Retain 30.9m · **Consol 3.89h** |
| **End-to-end total tokens (write + read)** | 21.24M | **20.19M** | 51.69M+ *(**2.56×**)* |
| **Uncached full-price net tokens** | 12.33M | **11.61M** | 48.07M+ *(**4.14×**, lower bound)* |
| **Retrieval P50 / P95 latency** | **31.0 / 42.1 ms** | **48.7 / 62.0 ms** | 18,225 / 26,735 ms *(**374×**)* |

### 3. Complete Text Suite & Honest Weak Spots (6,176 Scored Runs)

- **Zero-vector `T0` shines out of the box**: **LongMemEval-S** `90.20%` (`T2 90.80%`, `knowledge-update 96.15%`), **PerLTQA-ZH** `90.00%` (`11.15 ms` P50), **LoCoMo Cat 5 adversarial refusal** `91.26%` (`407/446`).
- **Honest weak spots (nothing hidden)**:
  - **BEAM-100K (`T2`)**: `55.25%` (`221/400`) — cross-book contradiction resolution (`3/40`), event ordering (`7/40`), and global summarization (`9/40`) remain weak without write-time synthesis.
  - **MemoryAgentBench CR (`T0`)**: `58.00%` (`58/100` Sub-EM); **STALE (`T0`)**: `79.33%` (`119/150`).
  - **Multimodal 3+ evidence synthesis**: `53.5%` (`151/282` on `MMEnterprise-Bench` `k=20`), and `full k=10` dipped slightly on unanswerables (`63.2%` vs Tier 0 `67.8%`) before recovering to `73.6%` at `k=20`.
  - **LoCoMo Cat 1 multi-hop**: Hindsight (`75.89%`) still edges Shilu T2 (`74.47%`) by 4 questions; pure-lexical T0 trails T2 by `-1.49pp` overall on LoCoMo.

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for every per-category, per-task, and per-modality breakdown, token tables, A/A calibration, and methodology limits.

---

## Why `v0.2.0` Was Rewritten from Scratch

`v0.2.0` is a deliberate clean-slate rewrite from `0.1.x` (~27 MB / >110k LOC down to **5.17 MB / 5,145 production LOC**, enforced by [scripts/arch_ratchet.py](scripts/arch_ratchet.py)):

<p align="center">
  <img src="docs/assets/shilu-v020-arch-en.png" alt="Shilu v0.2.0 architecture: 5 primitives, single durable state root, independent Ed25519 anti-rollback trust directory, 100% disposable projections, and verified read-only MCP delivery" width="900" />
</p>

- **5 primitives, 12 `STRICT` SQLite tables, 12 CLI commands**: `SourceRevision`, `Witness`, `AuthorityAction`, `Dependency`, `Revocation`.
- **100% disposable projections**: Delete `canonical.db.read/` anytime and rebuild cleanly with `shilu index --rebuild`.
- **Cryptographic integrity & anti-rollback**: RFC 9162 Merkle chain + external Ed25519 trust directory + per-unit zstd + ChaCha20-Poly1305 encryption.
- **Breaking storage change**: `v0.2.0` requires a fresh store (no in-place migration from `0.1.x`). Heavy optional shells (built-in Web UI, background discovery daemon, write-time LLM reflection) were intentionally stripped out of the Rust kernel so the core stays small, fast, and auditable.

## Optional Local Vectors (`T2`), Multimodal OCR & Hardware Guide

- **Hardware & Mac/Windows sizing guide**: [docs/HARDWARE_AND_PLATFORM_GUIDE.md](docs/HARDWARE_AND_PLATFORM_GUIDE.md)
- **Apache-2.0 WeMM-3B multimodal vector bridge (`Mac MPS BF16` / `Win CUDA FP8|BF16`) & OCR ingestion**: [extras/README.md](extras/README.md)
- **Architecture, cryptography & trust model**: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Complete CLI, JSONL pipeline & MCP reference**: [docs/MCP_AND_CLI.md](docs/MCP_AND_CLI.md)

---

## Build from Source

Requires stable Rust (2024 edition), a native C toolchain, and Python 3.10+ (for gate scripts).

```sh
cargo build --release --locked -p shilu
./target/release/shilu --version   # shilu 0.2.0
python3 scripts/arch_ratchet.py
python3 scripts/smoke.py target/release/shilu
```

## License & Security

[GNU AGPL-3.0-only](LICENSE) · [Security & Trust Boundary](SECURITY.md) · [Contributing (DCO)](CONTRIBUTING.md) · [Trademarks](TRADEMARKS.md) · [Release Notes](RELEASE_NOTES_v0.2.0.md)
