<div align="center">

# Shilu / 实录

### Don't let a fresh Codex session ship Monday's killed `DELETE FROM tenants`.

**Summarizers store an AI's lossy recap. Shilu stores the exact source bytes you can reopen.**  
One **5.17 MB** Rust + SQLite binary (**5,145 production LOC**, **0 write-time LLM tokens**, **0 Docker**, **0 GPU by default**) for Codex, Claude Code, Cursor, and WorkBuddy — with bitemporal decision replay, SHA-256 quote anchors, and irreversible per-unit key erasure.

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg" alt="License: GNU AGPL-3.0-only"></a>
  <a href="RELEASE_NOTES_v0.2.0.md"><img src="https://img.shields.io/badge/release-v0.2.0-10b981.svg" alt="Release v0.2.0"></a>
  <img src="https://img.shields.io/badge/binary-5.17%20MB%20%C2%B7%205%2C145%20LOC-1f2937.svg" alt="5.17 MB 5,145 LOC">
  <img src="https://img.shields.io/badge/write%20cost-0%20LLM%20tokens-b45309.svg" alt="0 Write LLM Tokens">
  <img src="https://img.shields.io/badge/default-0%20Vectors%20%C2%B7%200%20GPU-10b981.svg" alt="0 Vectors 0 GPU">
</p>

<p>
  <strong><a href="#60-second-setup-codex--claude-code--cursor--workbuddy">60s Quickstart</a></strong> ·
  <strong><a href="#shilu-v020-vs-hindsight-132-1540q-locomo">Shilu vs Hindsight</a></strong> ·
  <strong><a href="docs/HARDWARE_AND_PLATFORM_GUIDE.md">Hardware &amp; Mac/Win Guide</a></strong> ·
  <strong><a href="docs/ARCHITECTURE.md">Architecture</a></strong> ·
  <strong><a href="README.zh-CN.md">简体中文</a></strong>
</p>

</div>

<p align="center">
  <img src="docs/assets/shilu-v020-hero-en.png" alt="Shilu v0.2.0 catching a retired Monday DELETE FROM tenants draft with Tuesday's SHA-256 verified ruling, alongside the 1,540-question LoCoMo head-to-head bill against Hindsight 1.3.2" width="900" />
</p>

---

## Why not just `AGENTS.md`?

- **`AGENTS.md` holds static team rules.** Nobody copies every Tuesday legal reversal, pricing floor, or incident decision into `AGENTS.md` by hand across months of chats and docs.
- **Summarize-on-write memory blurs history.** Monday's brainstorm (*"hard-delete inactive tenants after 30 days"*) gets blended with Tuesday's override (*"NEVER hard-delete; soft-archive `archived_at` for 7-year compliance"*). Next Friday, a fresh Codex session pulls the stale note and writes `DELETE FROM tenants`.
- **Shilu keeps original bytes and explicit rulings.** Ask what was valid on Monday (`valid_at`) or what rules today (`resolve`), verify exact `quote_sha256` bytes with `open`, and shred a record's independent 32-byte ChaCha20-Poly1305 key (`forget`) so erased data cannot resurrect from old backups.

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

## Shilu `v0.2.0` vs Hindsight 1.3.2 (1,540q LoCoMo)

Hindsight 1.3.2 is one of the strongest open-source write-time consolidation memory engines (`85.65%` on full LoCoMo). We ran a same-model head-to-head across all **1,540 LoCoMo questions** (same `DeepSeek V4.1 Flash` reader, 3-judge majority with blind `Gemini 4 Neon` tiebreak, `77/77` A/A zero-flip stability) to measure what happens when you strip out write-time LLM summarization completely:

| Metric (LoCoMo-10 · 1,540 questions) | **Shilu `v0.2.0` T0** *(0 vectors · CPU)* | **Shilu `v0.2.0` T2** *(+local vectors)* | Hindsight 1.3.2 *(`recall_reader`)* |
| --- | ---: | ---: | ---: |
| **Reader accuracy (1,540q)** | 84.35% (`1,299`) | **85.84%** (`1,322`) | 85.65% (`1,319`) |
| **Write-time LLM tokens** | **0** | **0** | 8,098,391+ *(Retain 2.51M + Consol 5.59M)* |
| **Write-time wall clock** | **milliseconds** | **milliseconds** | Retain 30.9m · **Consol 3.89h** |
| **End-to-end total tokens (write + read)** | 21.24M | **20.19M** | 51.69M+ *(**2.56×**)* |
| **Uncached full-price net tokens** | 12.33M | **11.61M** | 48.07M+ *(**4.14×**, lower bound)* |
| **Retrieval P50 / P95 latency** | **31.0 / 42.1 ms** | **48.7 / 62.0 ms** | 18,225 / 26,735 ms *(**374×**)* |
| **Original byte proof & hard erasure** | `quote_sha256` + 32B DEK | `quote_sha256` + 32B DEK | LLM-rewritten observations |

### Across all 6,176 scored Shilu runs (and honest weak spots)

- **Strong out of the box with zero vectors (`T0`)**: **LongMemEval-S** `90.20%` (`T2 90.80%`), **PerLTQA-ZH** `90.00%` (`11.15 ms` P50), **LoCoMo Cat 5 adversarial refusal** `91.26%` (`407/446`).
- **Honest weak spots (nothing hidden)**:
  - **BEAM-100K (`T2`)**: `55.25%` (`221/400`) — cross-book contradiction resolution (`3/40`), event ordering (`7/40`), and global summarization (`9/40`) remain weak without write-time synthesis.
  - **MemoryAgentBench CR (`T0`)**: `58.00%` (`58/100`) deterministic Sub-EM.
  - **STALE (`T0`)**: `79.33%` (`119/150`).
  - **LoCoMo Cat 1 multi-hop**: Hindsight (`75.89%`) still edges Shilu T2 (`74.47%`) by 4 questions; pure-lexical T0 trails T2 by `-1.49pp` overall on LoCoMo.

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full category breakdowns, reader/judge setup, A/A calibration, and comparison limits.

---

## Why `v0.2.0` Was Rewritten from Scratch

`v0.2.0` is a deliberate clean-slate rewrite from `0.1.x` (~27 MB / >110k LOC down to **5.17 MB / 5,145 production LOC**, enforced by [scripts/arch_ratchet.py](scripts/arch_ratchet.py)):

- **5 primitives, 12 `STRICT` SQLite tables, 12 CLI commands**: `SourceRevision`, `Witness`, `AuthorityAction`, `Dependency`, `Revocation`.
- **100% disposable projections**: Delete `canonical.db.read/` anytime and rebuild it cleanly with `shilu index --rebuild`.
- **Cryptographic integrity & independent anti-rollback**: RFC 9162 Merkle chain + external Ed25519 trust directory + per-unit zstd + ChaCha20-Poly1305 encryption.
- **Breaking storage change**: `v0.2.0` requires a fresh store (no in-place migration from `0.1.x`). Optional heavy features from `0.1.x` (built-in Web UI, auto-discovery daemon, background LLM reflection) were intentionally stripped out of the Rust kernel so the core stays auditable and fast.

## Optional Local Vectors (`T2`) & Hardware Guide

Start with zero-vector `T0` on any CPU laptop (8–16 GB RAM). When you want local hybrid vector search (`T2`) or OCR ingestion without cloud uploads:

- **Hardware & Mac/Windows guide**: [docs/HARDWARE_AND_PLATFORM_GUIDE.md](docs/HARDWARE_AND_PLATFORM_GUIDE.md)
- **Local Apache-2.0 WeMM-3B vector bridge (`Mac MPS BF16` / `Win CUDA FP8|BF16`) & OCR guide**: [extras/README.md](extras/README.md)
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
