# Set up Shilu 0.4.1

## Install the native binary

Use one reviewed installer from the [source repository](https://github.com/shilu-rs/shilu).
From a checkout run `sh scripts/install.sh` on macOS or Linux, or
`pwsh -File scripts/install.ps1` on Windows. No Python is required. The six
archive targets cover ARM64 and x64 on macOS, Linux (musl) and Windows (MSVC).
An unpacked, verified archive also works directly. Keep its manifest for the
source commit and binary digest.

- Without a tag the installer selects the latest published GitHub release.
  For a reproducible install use the matching script and `--tag v0.4.1` once
  published. An older release can have a different archive layout.
- `--mirror https://mirror.example.org` or `SHILU_MIRROR` prepends an HTTPS
  prefix to the complete asset URL. The checksum list always comes directly
  from the GitHub release. Stop if verification fails. A mirror cannot supply
  a replacement checksum list. The installer does not verify attestations.
- Add `$HOME/.local/bin` (Windows `%USERPROFILE%\.local\bin`) to the host's
  PATH. Use `shilu --version` in the actual host shell. WSL and Windows have
  separate homes. Homebrew users can run `brew install shilu-rs/tap/shilu`
  once that tap carries the version.
- Before publication, build from the checkout with stable Rust and a C
  compiler using `cargo build --release --locked -p shilu`. Use the binary
  in `target/release`. A source build needs no Python either.
- Public source exports omit the legacy Python CLI. Use the native installer defaults.
  Keep a single sync writer per store. Stop and verify retirement of any
  existing external writer before switching schedules.

## Preview, apply and verify

```sh
shilu onboard --dry-run --json
shilu onboard
shilu status --json
```

Preview before applying. Onboarding initializes `~/.shilu/canonical.db` and
`trust/`, connects detected hosts, imports discovered sessions and configured
sources, then sets up scheduled sync. Use `--no-schedule` for manual refresh
or on a machine without a user scheduler. `--host codex` limits host edits
only. History discovery runs independently. Review the data scope first.

For selective onboarding without automatic history discovery, initialize a
**new** store once and choose sources explicitly. Never replace missing trust
for an existing database. In a POSIX shell run the following after adapting
the host and path.

```sh
umask 077
mkdir -p "$HOME/.shilu"
shilu --db "$HOME/.shilu/canonical.db" --trust "$HOME/.shilu/trust" init
shilu connect --host codex --allow file,clip --dry-run
shilu connect --host codex --allow file,clip
shilu sync --dir "$HOME/Notes" --dry-run
shilu sync --dir "$HOME/Notes"
shilu status
```

Restart the host. Ask it to use `collect` for a known phrase and then
`open` the original. A config entry alone cannot confirm a successful read.
New native connections start with least-privilege grants: `shilu connect`
defaults to an empty grant (`""`, zero readable namespaces) unless you pass
`--allow ...` explicitly. For newly wired hosts, `shilu onboard` grants only
the non-session namespaces mapped from your explicit `--dir` / `--source`
selections (or `--allow`); existing host restrictions are preserved, and broad
`session` history always requires explicit `--allow session`. Each granted
namespace exposes the entire namespace (including prior imports). Inspect each
host's actual `readable_namespaces` and `egress_disclosure` in `shilu status --json`.
Because Shilu cannot verify whether a downstream host model runs locally or in
the cloud, any authorized text returned over MCP may leave this machine—only
grant namespaces you are willing to expose to that host. Check retained grants
and write flags on upgrades. Other processes running as your user can access
the files directly. Keep encrypted backups and protect current trust and host
floors independently of restores. Live keys are stored in the database.

## Hosts, history and competing memory

The 15 profiles include automatic configuration for Codex, Antigravity,
WorkBuddy, Claude Code, Cursor, Claude Desktop, Windsurf, OpenCode, Pi,
Gemini CLI and Copilot CLI. Follow the reported registration instructions
for OpenClaw and Hermes, or use the DeepSeek harness and generic snippets.
Inspect `shilu status --json` for per-host results.

The nine session adapters cover Codex, Claude Code, Cursor, Copilot CLI,
Pi, Gemini CLI, DeepSeek harness, Hermes exports and OpenClaw archives.
Cursor needs a supplied path. Pi, Gemini CLI and DeepSeek use snapshots.
Re-export archives to refresh them. Supported history varies by format.
Use local exports, never point sync at live host databases.

Review competing-memory warnings. Built-in summaries can contradict original
messages. Recognized memory files are skipped during import. Only use
`shilu connect --host codex --disable-competing-memory` with approval after
previewing the change. Save previous settings for restoration. Detection
and disabling vary by host.

## Sync and check gaps

Add only approved paths. Examples are independent.

```sh
shilu sync --source "obsidian:$HOME/Vault"
shilu sync --source "chatgpt:$HOME/Downloads/chatgpt.zip"
shilu sync --source "claude:$HOME/Downloads/claude.zip"
shilu sync
shilu status --json
```

Plain Markdown and text use `--dir`. ChatGPT and Claude also accept exported
conversation JSON. A successful sync retains configured sources. Missing
files do not revoke earlier evidence. The sync waterline expires after one
hour. MCP reads use it for `external_coverage` within the grants. Check
stale or failed namespaces, omitted attachments, unsupported documents,
locked files and cloud-only files even when a query returns matches.

Hardware recommendations are advisory. In an isolated uv environment you
can install the optional Python libraries from a matching source checkout
with `uv venv` followed by
`uv pip install './packages/shilu-parsers[pdf]' ./packages/shilu-rightbrain`.
Wire them into your own ingestion or synthesis process. Native sync does
not automatically run Python libraries. Native OS OCR needs an available
backend such as Apple Vision with its bridges. External `wemm-omni-embed`
visual embeddings require separate setup. The visual recommendation checks
for at least 16 GiB RAM, 20 GiB free disk, five visual documents and either
24 GiB on Apple Silicon or 8 GiB detected VRAM.

## Decisions and removal

MCP reads are the default. Only enable `--allow-write` on a trusted host.
With explicit consent, `remember(text=...)` over MCP saves an
`agent_asserted` note excluded from G5. To promote a decision, have the
owner confirm the exact text via CLI `shilu remember` or record an assertion
against a verified original user witness. Supply the same scope, subject
and key. Never relabel the agent note as a user witness. Check `resolve`
again and reopen compact conflict coordinates before quoting.
Use the [G5 pre-push and deployment gates](recipes/G5_GATEHOOKS.md) before
acting on a saved conclusion.

Use `shilu connect --host codex --disconnect` for one host. Preview
`shilu uninstall --dry-run` then run `shilu uninstall` to disconnect managed
hosts and remove schedules while keeping the store. Review manual entries
separately. Remove the executable with its installer or package manager.
`--purge-data` can destroy the default store directory. It cannot erase
old backups, logs, snapshots or source exports.
