<div align="center">

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="56" height="56" alt="Shilu">
  </picture>
</p>

# Shilu · Evidence-First AI Memory

**Canonical Truth (`v0.2`) + Disposable Brains (`v0.3+`)**

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg" alt="License: GNU AGPL-3.0-only"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.2.1-10b981.svg" alt="Release v0.2.1"></a>
  <img src="https://img.shields.io/badge/binary-~5.2%20MB%20%C2%B7%205%2C253%20LOC-1f2937.svg" alt="~5.2 MB 5,253 LOC">
  <img src="https://img.shields.io/badge/write%20cost-0%20LLM%20tokens-b45309.svg" alt="0 Write LLM Tokens">
</p>

<p>
  <strong><a href="#60-second-setup">60-second setup</a></strong> ·
  <strong><a href="docs/MCP_AND_CLI.md">CLI and MCP</a></strong> ·
  <strong><a href="#roadmap">Roadmap</a></strong> ·
  <strong><a href="CHANGELOG.md">Changelog</a></strong> ·
  <strong><a href="README.zh-CN.md">简体中文</a></strong>
</p>

</div>

<p align="center">
  <img src="docs/assets/shilu-v021-demo-en.gif" alt="Shilu v0.2.1 synthetic demo: retired Monday DELETE FROM tenants stopped by Tuesday's SHA-256 ruling, and erased replacement B never resurrects retired Plan A" width="880" />
</p>

Shilu is a local, verifiable memory system for developers and technical leads working across **Codex, Claude Code, Cursor, WorkBuddy, Claude Desktop, and Windsurf**. Each host consults the same decision log, reopens the exact words behind a decision, and checks the quote against its SHA-256 digest. The Rust + SQLite binary needs no model, GPU, Docker, or API key. Writing evidence consumes **zero LLM tokens**.

## Can a fresh session tell which plan was retired?

A lead approves **A** in Codex, allowing a purge of inactive tenant rows. In a later Claude Code session the lead withdraws A and approves **B**, archiving rows with `archived_at`. Cursor can still find A in the design discussion. Should it generate a purge migration?

| What happened | What a new client sees via `resolve` |
| --- | --- |
| A was proposed in a transcript | `no_evidence` for an approved policy |
| The lead confirmed `ASSERT` A | A and its original witness |
| The lead confirmed `RETIRE` A, then `ASSERT` B | B only. Searching for the old discussion can still find A. |
| B's evidence was erased and indexes rebuilt | `unknown_after_erasure=true` and no active answer. A stays retired. |

Each host must point at the same store and trust directory, and call `resolve` before acting. Shilu exposes evidence and decision state; it cannot intercept a SQL statement or force a client to consult memory.

## 60-second setup

Install a prebuilt archive with its helpers and skill. The installer verifies the archive against GitHub's `SHA256SUMS.txt`. Helper scripts need Python 3.10+. No clone is needed.

**macOS / Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.1/scripts/install.sh | sh
python3 ~/.local/share/shilu/scripts/connect.py --host codex --init --write
python3 ~/.local/share/shilu/scripts/connect.py --host codex --status
python3 ~/.local/share/shilu/scripts/litmus_benchmark.py ~/.local/bin/shilu
```

**Windows x64 · PowerShell**

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.1/scripts/install.ps1 | iex
python "$env:USERPROFILE\.local\share\shilu\scripts\connect.py" --host codex --init --write
python "$env:USERPROFILE\.local\share\shilu\scripts\connect.py" --host codex --status
python "$env:USERPROFILE\.local\share\shilu\scripts\litmus_benchmark.py" "$env:USERPROFILE\.local\bin\shilu.exe"
```

- `--status` checks the host config, binary version, companion skill, `shilu verify`, and a live stdio MCP handshake (`initialize` + `tools/list`).
- `litmus_benchmark.py` runs ten synthetic offline checks in a disposable store across fresh stdio processes, comparing Shilu with last-note Markdown overwrite. Expect `Shilu 10/10` (~5 seconds depending on disk/process startup). This checks decision semantics, independent of LLM accuracy or client behavior.

### Connect other MCP hosts

Replace `codex` with `claude-code`, `cursor`, `workbuddy`, `claude-desktop`, or `windsurf` and repeat the connector command (`claude-desktop` and `windsurf` configure MCP only; the others also install the recall skill). Omit `--write` to preview. Applying backs up changed config files and initializes `~/.shilu` if missing. Restart the host to load the entry.

- MCP defaults to read-only (`locate`, `collect`, `open`, `resolve`). Add `--allow-write` only for a trusted client to expose `remember`.
- Preview transcripts safely before importing: `python3 ~/.local/share/shilu/scripts/import_sessions.py rollout.jsonl --samples 3` (add `--role`, `--contains`, or `--limit` to narrow, then `--emit | shilu ... import --jsonl -`). [Session import details](docs/MCP_AND_CLI.md#session-import).
- Remove an entry cleanly while keeping the store: `python3 ~/.local/share/shilu/scripts/connect.py --host codex --uninstall --write`.

### In a real cross-host session

Once two hosts share `~/.shilu` (with `--allow-write` on your trusted writer host):

1. **In Codex (Monday)**: *"Record this approved decision in Shilu (`scope=eng`, `subject=tenant`, `key=cleanup`): Approve Plan A — purge inactive tenant rows."* → Agent calls `remember` (`ASSERT`), returns `action=1` and the SHA-256 witness.
2. **In Claude Code (Tuesday)**: *"Retire action 1 for `tenant/cleanup` and record Plan B: archive inactive rows with `archived_at` instead of deleting."* → Agent calls `remember` (`RETIRE target=1`), then `remember` (`ASSERT` Plan B).
3. **In Cursor (Friday)**: *"Before writing the cleanup migration, check Shilu for the active `tenant/cleanup` policy."* → Agent calls `resolve`, receives Plan B and its exact quote, and skips Monday's retired `DELETE` draft.

## Text results from v0.2.0

The [evaluation summaries](docs/BENCHMARKS.md) cover 6,176 scored runs (historical retrieval-plus-reader measurements; separate from the 10-check offline litmus suite).

| LoCoMo-10 · 1,540 questions | Shilu T0 · lexical | Shilu T2 · hybrid | Hindsight 1.3.2 · recall_reader |
| --- | ---: | ---: | ---: |
| Accuracy | 84.35% (1,299) | **85.84% (1,322)** | 85.65% (1,319) |
| Write-time LLM tokens | 0 | **0** | 8.10M+ (8,098,391+) |
| Write time | milliseconds | milliseconds | retain 30.9 min, consolidation 3.89 h |
| Write + read tokens | 21.24M | 20.19M | 51.69M+ (2.56× T2) |
| Net tokens excluding cached input | 12.33M | 11.61M | 48.07M+ (4.14× T2) |
| Retrieval P50 / P95 | 31.0 / 42.1 ms | **48.7 / 62.0 ms** | 18,225 / 26,735 ms |

The three-answer gap is effectively a tie. T2 requires external embeddings.

- **LongMemEval-S (LME-S)**: 90.20% T0 / 90.80% T2 (knowledge updates 96.15%). **PerLTQA-ZH**: 90.00% T0 (11.15 ms P50) / 89.60% T2. **LoCoMo Cat 5** refusal: 91.26% (407/446) separately.
- **Known weak spots**: LoCoMo Cat 1 multi-hop (74.47% T2 vs 75.89% Hindsight), BEAM-100K (55.25%, 221/400 — contradiction resolution 3/40, event ordering 7/40, global summarization 9/40), MemoryAgentBench CR (58.00% Sub-EM), and STALE (79.33%).

<details>
<summary>Methodology, hardware and comparison limits</summary>

Shilu used DeepSeek V4.1 Flash as reader and first judge, Terra as second judge, and Gemini 4 Neon for blind arbitration. LoCoMo majority votes were stable on 77/77 repeats. Hindsight's summary does not separately specify the reader configuration. Retrieval latency excludes answer generation; hardware, cache state, and recall workloads were not established as identical, so the 374× median ratio describes this run only. Missing usage makes Hindsight counts lower bounds. Token totals exclude grading, vector inference, and hardware costs.

</details>

### Multimodal extension · MMEnterprise-Bench

Across 7,140 records and 1,613 questions, the v0.2.0 pipeline with local OCR scored **68.8%** at k=10 without vectors. Adding WeMM raised that to **72.5%** at k=10 and **78.2%** (1,261/1,613) at k=20 (image-only 86.7%; ≥3-record questions 53.5%; GPT-5.6 Luna read and judged without raw OCR text). See [configuration and category results](docs/BENCHMARKS.md#multimodal-enterprise-records-mmenterprise-bench-1613-questions). **The public repository includes neither the original question set nor a one-command reproduction script.**

External OCR transcripts imported as UTF-8 become stored review text (keep originals for visual verification). Core `Media<Ocr>` results are disposable projections marked `derived=true` and `instruction_authority=none`. Neither path approves a decision automatically.

## Roadmap

- **v0.2 · Canonical Truth** keeps immutable source revisions, byte witnesses, and explicit actions. Replay effective time (`valid_at`) and recorded knowledge (`known_at`) independently. Per-unit key erasure and an independent Ed25519 trust directory guard against rollback within the [documented boundaries](docs/ARCHITECTURE.md#rebuilding-and-forgetting). Start a fresh store when coming from 0.1.x.
- **v0.3+ · Disposable Brains** is planned. All derived state must be deletable and rebuildable: evaluate an **Episode Map** against BEAM-100K's 55.25% baseline, **Entity/Assertion** projections for multi-hop questions, and perspective filters for role-specific views. Admit reflection only after evidence, erasure, and measured decision-quality checks. Derived suggestions cannot change canonical decisions.

![v0.2.0 architecture and trust boundary](docs/assets/shilu-v020-arch-en.png)

## Build and verify

From a checkout with stable Rust (1.91+, 2024 edition), a native C toolchain, and Python 3.11+ for the smoke suite:

```sh
cargo build --release --locked -p shilu
python3 scripts/arch_ratchet.py
python3 scripts/smoke.py target/release/shilu
python3 scripts/litmus_benchmark.py target/release/shilu
```

[Architecture](docs/ARCHITECTURE.md) · [Hardware](docs/HARDWARE_AND_PLATFORM_GUIDE.md) · [Optional OCR and vectors](extras/README.md) · [Changelog](CHANGELOG.md) · [GNU AGPL-3.0-only](LICENSE) · [Security](SECURITY.md) · [Contributing and DCO](CONTRIBUTING.md) · [Trademarks](TRADEMARKS.md)
