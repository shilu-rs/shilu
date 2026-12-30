<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" width="56" height="56" alt="Shilu">
  </picture>

  <h1>Shilu</h1>

  <p><strong>Your AI doesn't need another summary database. It needs your actual words.</strong></p>

  <p>
    Stop repeating yourself across Claude Code, Codex, Cursor, and ChatGPT — or watching AI act on yesterday's plan.<br>
    Shilu imports your existing chats and notes in 60 seconds into one local memory across <strong>15 AI tools</strong>:
    quotes your exact originals, tracks which decision won, actually forgets when you delete,
    and costs <strong>$0</strong> to remember.
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-GNU%20AGPL--3.0--only-161412.svg?style=flat-square" alt="GNU AGPL-3.0-only"></a>
    <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.4.1-10b981.svg?style=flat-square" alt="v0.4.1"></a>
    <a href="#benchmarks"><img src="https://img.shields.io/badge/LongMemEval--S-95.2%25-0284c7.svg?style=flat-square" alt="LongMemEval-S 95.2%"></a>
    <a href="#benchmarks"><img src="https://img.shields.io/badge/write%20cost-%240%20%C2%B7%200%20tokens-b45309.svg?style=flat-square" alt="$0 write cost"></a>
  </p>

  <p>
    <a href="#try-it-on-your-own-history">60s Quickstart</a> ·
    <a href="#what-changes-on-day-1">Why Shilu</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#hardware-extensions--supported-tools">Hardware &amp; Tools</a> ·
    <a href="#privacy-security--license">Security</a> ·
    <a href="README.zh-CN.md">简体中文</a>
  </p>
</div>

<p align="center">
  <img src="docs/assets/shilu-v040-demo-en.svg" width="900" alt="shilu onboard imports existing local AI chats in seconds and lets Claude Code / Codex quote exact original decisions with SHA-256 verification">
</p>

---

### What changed in v0.4.1

Follow exact replies and threads in `read.db` v8, distinguish when an event happened from when it was observed, and read committed changes with `changes_since`. G5 can check both premises and coverage. A seven-field receipt shows which originals reached the reader and where bytes are missing. The [local evidence v1 adapter](docs/LOCAL_EVIDENCE_PROTOCOL.md) defaults to `thin`. This patch also hardens erasure recovery and speeds up verification, indexing, repeated reads and host sync.

**Upgrading from v0.4.0?** Schema 7 needs no migration. Keep your database and current trust directory. Run `shilu verify`, `shilu index`, then `shilu doctor` with the same paths. For large stores, let the one-time index rebuild finish before switching MCP clients. [Release notes](CHANGELOG.md)

## Try it on your own history

**No Docker. No Python. No vector DB. No API key.** One native binary imports your existing chats and notes so your memory isn't empty on Day 1.

**macOS / Linux** *(copy & run — activates PATH immediately)*

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.sh | sh
export PATH="$HOME/.local/bin:$PATH" && shilu onboard
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.ps1 | iex
& "$env:USERPROFILE\.local\bin\shilu.exe" onboard
```

**Homebrew:** `brew install shilu-rs/tap/shilu` · Preview every change first with `shilu onboard --dry-run` · Remove cleanly anytime with `shilu uninstall`. See [docs/SETUP.md](docs/SETUP.md) for checksum pinning and manual setup.

> **Least-privilege default:** Newly wired hosts start with zero readable namespaces (`--allow ""`) so cloud models cannot accidentally read private history. Explicitly grant each host only the namespaces you want — for example:
> `shilu connect --host codex --allow file,session` *(authorized text returned via MCP may leave this machine unless you verify your host model runs locally).*

> **Don't want to open a terminal?** Paste this into Claude Code or Codex:
> *"Install Shilu from github.com/shilu-rs/shilu, run `shilu onboard --dry-run` for me to review first, then ask me which namespaces to grant each host."*

> **After granting access and restarting your AI tool, test it on your real history:**
> *"Search Shilu for a decision we made last week and quote my exact words."*

---

## What changes on Day 1

1. **Switch AI tools without starting over.** Start a design in Cursor, continue in Claude Code or Codex — your past conversations and notes are already there, no copy-pasting context.
2. **Old plans stay dead.** Replace Plan A with Plan B, then delete Plan B: Shilu returns `unknown_after_erasure` instead of quietly resurrecting Plan A from a stale summary.
3. **Stop stale work before it ships.** Wire `shilu verify --dependencies` with trusted request inputs and serialized execution checks into `git pre-push` or deploy scripts — if an approval was revoked or erased, the gate fails closed ([2-minute recipes](docs/recipes/G5_GATEHOOKS.md)).

| | Write-Time Extraction / Graph Memory *(e.g. Mem0, Hindsight, Graphiti — varies by setup)* | `CLAUDE.md` / Built-in Host Memory | **Shilu** |
| --- | --- | --- | --- |
| **Write-time LLM cost** | Write-time extraction & graph/consolidation calls *(88.55M tok in our Hindsight 1.4 run)* | Manual upkeep or host-managed auto-notes | **$0 · local ingest** *(zero write-time migration on model upgrades)* |
| **Fidelity** | Extracted facts/summaries *(raw chunks optional in some APIs)* | Truncated snippets, usually no byte hash | **Exact original bytes + SHA-256** |
| **Across AI tools** | Implementation-dependent *(often per-stack or hosted)* | Typically tied to one host/editor | **15 AI tools, one local store** |
| **Drift & deletion** | Derived artifacts can lag or resurface unless purged | Manual cleanup across files | **Competing-memory alerts + per-unit key shredding** |
| **Before you push/deploy** | Typically outside memory-layer scope | — | **Fail-closed premise check** *(with host serialization)* |

---

## Benchmarks

**$0 write-time LLM cost. Lower recorded reader-path P95. Higher locked-suite accuracy.** Upgrading to a stronger reader model needs zero write-time re-ingestion (net gains on 7 identical-input suites: `84.25% → 88.23%`, while two smaller suites dipped `-2 pp` and `Astra`'s mostly cold-Map long-horizon P95 reached `98.8s–315.8s`).

| Public Benchmark | Shilu *(Mid · `Sol`)* | Shilu *(Flagship · `Astra`)* | Hindsight 1.4 *(Same `Sol`)* | Ex-Judge P95 Ratio *(Same `Sol`‡)* |
| --- | ---: | ---: | ---: | ---: |
| **LongMemEval-S** *(500q full)* | 92.80% | **95.20%** | *(58 min/item wall — incomplete)* | 9.4s |
| **HaluMem** *(180q Med+Long / 90q paired)* | 92.22% | **95.00%** | 81.11% | **1.5× lower** |
| **LoCoMo-10** *(1,540q Cat 1–4)* | 87.73% *(plain)* | **89.94%** *(+BLIP)* | 84.09% | **6.5× lower** |
| **PerLTQA-ZH** *(100q locked slice)* | **91.00%** | 89.00% | 59.00% | **2.1× lower** |
| **MemoryAgentBench** *(100q, unmatched†)* | 87.00% | **90.00%** | 70.00%† | 10.9s *(unmatched†)* |
| **MMLongBench-Doc** *(50q / 38 PDFs)* | **74.00%** | 72.00% | 42.00%\* | **2.7× lower** |

Across the **5 locked matched suites** (**1,880-question strict denominator**: LoCoMo Cat 1–4 + 4 locked slices, same `gpt-6.2-sol` model, Hindsight `1.4.0` single-shot `recall + Reader` path):
**Macro 78.59% vs. 62.04% (+16.55 pp)** · **Weighted 85.64% vs. 79.36% (+6.28 pp)** · **0 vs. 88.55M write tokens** (`27.35 h` Hindsight ingest wall time; `66.43M` vs. `155.01M` recorded ingest + completed reader tokens).

<sub>QA scores measured on `v0.3.2` (`e702c12`, 5,406 runs, 3-family blind judge); `v0.4.0` passed 160/160 paired delivery & routing parity across all 8 suites with zero regressions. `‡` Recorded reader-path P95 excluding `J1` grading (`8.8s–25.9s` vs. `30.1s–57.0s`); timer boundaries differ (`unified_read` + warm Map reuse on paired HaluMem vs. Hindsight `recall + reader`). `*` Hindsight completed `48/50` questions across `37/38` PDFs (`1` failed PDF; `43.75%` completed, `42.00%` strict). `†` On `MemoryAgentBench`, Hindsight ran 2 banks (100q) vs. Shilu 30 contexts (100q) with only 8 overlapping item IDs; excluded from paired totals. Full 8-suite ledger (`PersonaMem-v2`, `BEAM-100K`), exact timer/cache boundaries, reader-upgrade dips (`PerLTQA-ZH`, `MMLongBench-Doc`) & tail latency, and 28 audited label/protocol issues (25 hard conflicts + 3 semantic ambiguities) in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).</sub>

### `v0.4.0` native local speed (50,000 records · macOS ARM64)

| Metric (50,000-record store) | v0.4.0 | vs. previous native build |
| --- | ---: | ---: |
| **Crowded-term MCP search** *(median)* | **0.61 ms** | **42.5× faster** *(26.00 ms → 0.61 ms)* |
| **Open & verify an original** *(median)* | **0.44 ms** | Sub-millisecond verbatim read |
| **Bulk import 50,000 records** *(300 notes)* | **3.69 s** *(87 ms)* | **15.8× faster** *(58.17 s → 3.69 s)* |
| **Read stall during index rebuild** *(max)* | **6.88 ms** | **73.2× lower** *(503.35 ms → 6.88 ms)* |

**Verify locally offline in 5 minutes (no API key):**

```sh
# 3-pillar strict suite: dual-clock time travel (0/180 future leaks),
# 500-slot key shredding & rollback rejection, and 1,100-batch dependency invalidation
python3 -B benchmarks/litmus/run_litmus.py --binary ./target/release/shilu --rounds 2 --strict

# Reproduce the 50k local speed benchmark on your own machine
python3 scripts/bench_v040.py --binary ./target/release/shilu --scale 50000
```

---

## Hardware, extensions & supported tools

**Runs at full speed on an ordinary 8 GB laptop CPU** — no GPU, no Docker, and no automatic model downloads. Add optional extensions only if you need complex PDFs or visual page search.

| Scenario | What to install | Minimum hardware | Notes |
| --- | --- | --- | --- |
| **Daily cross-tool memory** *(90% of users)* | **`shilu` single binary only** | CPU · 8 GB RAM · no GPU | Zero Python; includes 15 host profiles, 9 session adapters, Obsidian / Markdown / ZIP sync & pre-push checks |
| **PDF / PPTX / DOCX & scanned OCR** | + `shilu-parsers` *(isolated `uv`)* | CPU · 8–16 GB RAM | Zero-LLM table & slide parsing; local OCR via Apple Vision (macOS), Tesseract, or explicit plugin |
| **Visual charts / scanned page search** | + `wemm-omni-embed` *(off by default)* | Apple Silicon ≥24 GB or ≥8 GB VRAM + 20 GB disk | `shilu status` advises based on your hardware & document count; never auto-downloads weights |
| **Long-range synthesis / code integration** | + `shilu-rightbrain` or [Python](packages/shilu-sdk-py/README.md) / [TS SDK](packages/shilu-sdk-ts/README.md) | CPU · no GPU | Persistent stdio sessions; derived synthesis never overrides originals |

- **Auto-configured (11):** Claude Code, Codex, Cursor, Windsurf, Antigravity, Claude Desktop, Gemini CLI, Copilot CLI, Pi, OpenCode, WorkBuddy
- **Guided / generic MCP (4):** OpenClaw, Hermes, DeepSeek Harness, any stdio MCP client
- **Direct imports:** 9 local session formats, Obsidian vaults, Markdown folders, ChatGPT & Claude export ZIPs

---

## Community & upgrading

- **Missing your AI tool or note source?** Open an issue with the tool name — we prioritize adapters by demand.
- **Already using another AI memory system?** Run it against our open 5-minute offline litmus suite and share your comparison in Discussions.

<details>
<summary><strong>Upgrading from v0.2.x / v0.3.x &amp; building offline from source</strong></summary>

Keep your existing `--db` and `--trust` paths — never re-run `init` on an existing store:

```sh
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust verify
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust index --rebuild
shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust doctor
```

Build from source offline (run `cargo fetch --locked` once with network access):

```sh
cargo build --release --locked --offline -p shilu
```

</details>

---

## Privacy, security & license

Everything stays in local SQLite on your machine. `forget` shreds the unit's encryption key in your active database; it cannot reach old backups or host logs you already copied elsewhere — encrypt your backups and keep `trust/` separate. Full threat model in [SECURITY.md](SECURITY.md).

Licensed under [GNU AGPL-3.0-only](LICENSE) · [Licensing FAQ](LICENSING_FAQ.md) · [Setup](docs/SETUP.md) · [Architecture](docs/V7_ARCHITECTURE_SPEC.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)
