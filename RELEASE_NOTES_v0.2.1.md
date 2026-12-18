# Shilu v0.2.1 · Evidence-First AI Memory

For developers and technical leads moving between Codex, Claude Code, Cursor and WorkBuddy, this patch connects installation, source capture and decision replay. Approve A in one session, retire A and approve B in another, then erase B's evidence. A fresh client sees `unknown_after_erasure`. A stays retired.

## Install and check locally

Each of the five macOS, Linux and Windows archives includes the binary, connector, session importer, offline litmus suite and recall skill. Installers check the archive digest against GitHub's `SHA256SUMS.txt`. Helpers use Python 3.10+.

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.1/scripts/install.sh | sh
python3 ~/.local/share/shilu/scripts/connect.py --host codex --init --write
python3 ~/.local/share/shilu/scripts/litmus_benchmark.py ~/.local/bin/shilu
```

On Windows x64, use PowerShell.

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/v0.2.1/scripts/install.ps1 | iex
python "$env:USERPROFILE\.local\share\shilu\scripts\connect.py" --host codex --init --write
python "$env:USERPROFILE\.local\share\shilu\scripts\litmus_benchmark.py" "$env:USERPROFILE\.local\bin\shilu.exe"
```

The ten synthetic checks run in a disposable store and compare decision state with last-note Markdown overwrite. They simulate handoff between stdio processes. They need no inference, network or private data.

## Behavior and compatibility

- The connector supports `codex`, `claude-code`, `cursor` and `workbuddy`. Omit `--write` for a preview. MCP defaults to read-only. Existing different skill files are protected against replacement.
- For a trusted client, opt in with `--allow-write`. Once the user confirms, `remember` accepts either an existing integer `witness` or the exact `text` under a granted namespace. New text and its action commit together. Use `target` with an assertion's action ID to `RETIRE`, `CHALLENGE` or `REINSTATE` it. The receipt includes witness, action, committed and searchable sequence numbers.
- **Default change** for CLI and MCP writes: omitted `valid_at` now uses UTC microseconds at the time of the call. Pass `valid_at: 0` explicitly to retain the old epoch behavior. Existing stored times are unchanged.
- `import_sessions.py` previews Codex or Claude Code JSONL and Markdown notes. Use `--emit` to pipe selected text into `shilu import --jsonl -`. Imports grant no decision authority.
- Imported UTF-8 OCR transcripts are stored review text. Core `Media<Ocr>` results are disposable and have no instruction authority.
- No schema, dependency or CLI command additions. The v0.2 store retains its separate trust directory. The fresh-store requirement for 0.1.x still applies.

## Evaluation context and direction

Historical **v0.2.0** LoCoMo reader accuracy was 85.84% T2 vs 85.65% for Hindsight 1.3.2, within three answers. Write-side LLM usage was 0 vs 8.10M+ tokens. Reported total and uncached token ratios were 2.56× and 4.14×. Retrieval medians of 48.7 ms and 18,225 ms exclude generation and reflect different configurations with no guarantee of matched hardware or caches. LME-S reached 90.20% T0 / 90.80% T2, PerLTQA-ZH 90.00% T0 and LoCoMo Cat 5 91.26% T0.

Separately, the OCR + WeMM pipeline scored 78.2% on MMEnterprise-Bench at k=20. The public repository omits the original question set and one-command reproduction script. See the [evaluation report](https://github.com/shilu-rs/shilu/blob/v0.2.1/docs/BENCHMARKS.md) for reader, judge and cost limits.

**Canonical Truth (v0.2) + Disposable Brains (v0.3+)** keeps source evidence independent of replaceable projections. Episode Map for BEAM-100K (55.25% baseline), Entity/Assertion projections for multi-hop, perspective filters and reflection gated on evidence, erasure and measurable benefit remain roadmap items.
