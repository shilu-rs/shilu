---
name: shilu-setup
description: Install a verified prebuilt Shilu binary, connect an agent host via MCP or pure CLI, optionally disable competing built-in auto-memory, and verify the setup.
---

# Set up Shilu

Follow these boundaries strictly:

- For diagnosis or advice, report findings without modifying files.
- Install binaries, edit host configs, or disable built-in memory **only with user permission**.
- Configure only the hosts the user requests. Never delete existing user notes, rules, or databases.
- Never bypass SHA-256 verification. Stop immediately on any missing entry or digest mismatch.

## 1. Check the agent's environment

Run `shilu --version` inside the agent's actual shell (including remote shells, containers, or WSL). If missing, ask before installing.

### macOS and Linux (verified prebuilt install)

Prefer the official verified installer (zero Rust/C compiler required):

```sh
curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.sh | sh
```

- Pass `--cn` if GitHub access is slow (`curl -fsSL https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.sh | sh -s -- --cn`).
- If `shilu-rs/homebrew-tap` is available for the target release, `brew install shilu-rs/tap/shilu` installs the same prebuilt binary (helpers live under `$(brew --prefix shilu)/share/shilu`).
- For manual download, fetch both the platform archive (`shilu-<tag>-<target>.tar.gz`) and `SHA256SUMS.txt` from the same GitHub Release, verify with `shasum -a 256` (macOS) or `sha256sum` (Linux), extract `shilu` into `~/.local/bin`, and ensure `~/.local/bin` is on the agent launcher's persistent `PATH`.

### Windows (PowerShell, x64)

Verify `SHA256SUMS.txt` via the official PowerShell installer:

```powershell
irm https://raw.githubusercontent.com/shilu-rs/shilu/main/scripts/install.ps1 | iex
```

Confirm `Get-Command shilu -All` resolves the installed executable in the agent's PowerShell session.

## 2. Choose connection mode

1. **MCP mode (recommended)** for `codex`, `claude-code`, `claude-desktop`, `cursor`, `workbuddy`, or `windsurf`:
   - Locate `connect.py`:
     - `install.sh`: `~/.local/share/shilu/scripts/connect.py`
     - Homebrew: `"$(brew --prefix shilu)/share/shilu/scripts/connect.py"` (pass `--shilu "$(brew --prefix shilu)/bin/shilu"`)
     - Windows (`install.ps1`): `"$env:USERPROFILE\.local\share\shilu\scripts\connect.py"`
   - Always preview first (`--host <HOST>`), then apply (`--host <HOST> --init --write`), then verify (`--host <HOST> --status`).
2. **Pure CLI mode (no MCP)** for any other harness, container, or minimal setup:
   - First verify whether `~/.shilu/canonical.db` already exists; if not, ask permission and initialize it once without overwriting an existing store:
     - macOS/Linux: `umask 077 && mkdir -p ~/.shilu && shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust init`
     - Windows PowerShell: `New-Item -ItemType Directory -Force "$env:USERPROFILE\.shilu" | Out-Null; shilu --db "$env:USERPROFILE\.shilu\canonical.db" --trust "$env:USERPROFILE\.shilu\trust" init`
   - Check the host's active global instruction file (`docs/SETUP.md`), inspecting symlinks and overrides first:
     - Codex prefers a nonempty `AGENTS.override.md` over `AGENTS.md` (check `CODEX_HOME`).
     - Creating `~/.config/opencode/AGENTS.md` can hide OpenCode's fallback to `~/.claude/CLAUDE.md`.
     - Antigravity and Gemini CLI can share `~/.gemini/GEMINI.md` (avoid duplicates).
   - Append the Shilu CLI instruction block from `docs/SETUP.md` (which includes the mandatory `--db` / `--trust` flags and `remember --json` syntax) once, preserving frontmatter and all unrelated rules.

## 3. Optional: disable competing built-in auto-memory

If the host has built-in auto-memory enabled, offer to disable it so unverified auto-summaries do not contradict authoritative Shilu evidence. Change it only if the user agrees:

- **Claude Code**: `/memory` → Auto memory off, or merge `{"autoMemoryEnabled": false}` into `~/.claude/settings.json`.
- **Codex**: merge `[features] memories = false`, `external_agent_memory_import = false`, `[memories] generate_memories = false`, `use_memories = false` into `$CODEX_HOME/config.toml`.
- **Gemini CLI**: merge `{"experimental": {"autoMemory": false}}` into `~/.gemini/settings.json`.
- **GitHub Copilot CLI**: run `/memory off`, then `/memory show`.
- **Kiro IDE**: Memories → gear → Don't use.
- **Other harnesses**: follow `docs/SETUP.md` and preserve unrelated settings and instruction files.

## 4. Verify without writing memory records

1. Read back every modified file and confirm no duplicate blocks or broken JSON/TOML syntax.
2. Run `shilu --db ~/.shilu/canonical.db --trust ~/.shilu/trust doctor` (in Windows PowerShell: `shilu --db "$env:USERPROFILE\.shilu\canonical.db" --trust "$env:USERPROFILE\.shilu\trust" doctor`) if a store was initialized.
3. Ask the user to verify in a fresh session (or run in a new session if available):
   > What do your instructions say about Shilu memory? Run `shilu --version` (or check Shilu MCP tools) without writing any records.
4. Report: host, connection mode (MCP or CLI), modified paths, `shilu --version`, and whether any check remains unverified.
