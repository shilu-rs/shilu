# Local source sync and coverage

Use `shilu onboard --dry-run --json` to preview automatic history discovery.
A preview can read local transcripts. Review the sources and competing
memory warnings before applying. `--host` limits configuration changes only.
See [selective setup](SETUP.md#preview-apply-and-verify) to initialize a
store without automatic discovery.

## Refresh approved paths

For an initialized default store, preview and apply each addition. Use
`--db PATH --trust DIR` before the command for another store.

```sh
shilu sync --dir ./notes --source obsidian:./vault --dry-run --json
shilu sync --dir ./notes --source obsidian:./vault
shilu sync --source codex:./sessions --dry-run --json
shilu sync --source codex:./sessions
shilu sync
shilu status --json
```

The native writer saves absolute source paths in `sync-sources.json` beside
the database. A later `shilu sync` refreshes the full saved list. Dry runs
report scanned files without committing rows or advancing the cursor.
For an independent one-time import, use `import --dir` instead.

| Source | Read grant |
| --- | --- |
| Markdown or plain text | `--allow file` |
| Obsidian vault | `--allow obsidian` |
| Local session logs | `--allow session` |
| ChatGPT or Claude conversation JSON or ZIP | `--allow chatgpt` or `--allow claude` |

Preview host grants with `shilu connect --host codex --allow file,session --dry-run`.
Each explicit list replaces the prior grant. Apply without `--dry-run`, restart
the host and check a known phrase with `locate` and `open`. Imported evidence
does not create a decision. See [CLI and MCP grants](MCP_AND_CLI.md).

## Session sources

| Source kind | Root or export | Files and refresh |
| --- | --- | --- |
| `antigravity` | `~/.gemini/antigravity/sessions` or an explicit snapshot directory | Direct JSONL children only. One user or assistant message per unit. No database, hidden subtree or attachment scan. |
| `codex` | `$CODEX_HOME/sessions` or `$CODEX_HOME/archived_sessions` | Approve each JSONL root separately |
| `claude-code` | `$CLAUDE_CONFIG_DIR/projects` | JSONL |
| `cursor` | Explicit export directory | Speaker-labelled JSONL only |
| `copilot-cli` | `$COPILOT_HOME/session-state` | Top-level legacy JSONL and `*/events.jsonl` |
| `pi` | `$PI_CODING_AGENT_SESSION_DIR` or Pi agent sessions | Active branch of each JSONL tree |
| `gemini-cli` | `$GEMINI_CLI_HOME/tmp` | `*/chats/session-*.json` and `*/chats/*.jsonl`, applying `$rewindTo` |
| `deepseek-harness` | `$DSH_HOME/sessions` or a separate ZIP directory | Highest plain `session[.vN].jsonl` per session or main log from /export |
| `hermes-export` | Dedicated directory of redacted JSONL or JSON exports | Rerun `hermes sessions export --redact ./sessions.jsonl` there |
| `openclaw-archive` | Individual `$OPENCLAW_HOME/agents/<agent>/sessions` directories | Active branch of each legacy JSONL archive only |

Provide one `--source KIND:PATH` per file or root. Keep live host databases
outside these roots. Supply Cursor exports and Codex archives explicitly.
ChatGPT and Claude conversation exports use `chatgpt:` and `claude:`.
Refresh exported files when new messages arrive.

Codex, Claude Code, Cursor and Copilot CLI can resume from a verified JSONL
prefix. Other adapters replay snapshots. Keep files in place when session
and message IDs are absent. Hidden files, symlinks, sensitive names and
recognized external memory are skipped. Review originals before importing.
Automated filters cannot identify every private passage.

## Scheduling and migration

Use one writer per store. Stop any previous watcher or schedule and verify
it has exited before enabling native scheduling. The first native sync can
read an existing `watch.json` and the database's `.watch.state.json` cursor.
Protect these files locally. The cursor contains content hashes and source
identifiers. Check `unchanged` counts and known witnesses after migration.

`shilu onboard --no-schedule` keeps refresh manual. On a supported system
`shilu sync --install-schedule` refreshes sources and installs a recurring
job. Preview removal with `shilu uninstall --dry-run`. Uninstall also
disconnects managed hosts and keeps the store by default.

## Verify coverage

Check `sync.namespaces` in `shilu status --json`. Compare `scanned`,
`imported`, `unchanged` and `errors`. Investigate missing files, locked
sources, unsupported documents or encodings, omitted attachments and
cloud-only files. A failed pass can leave earlier imports committed.
Correct the problem and rerun. The sync report expires after one hour.
MCP reads expose grant-scoped `external_coverage`. Check the store's
visible counts separately with `waterline --format line` under the same grant.

Deleting a source leaves prior evidence intact. Use the native `forget`
preview and matching confirmation for erasure. Independent copies and
backups remain outside that operation.

## Device replication

Native `shilu sync` reads local sources. For cross-device replication,
the optional [shilu-sync package](../packages/shilu-sync/README.md) has
separate provisioning, device keys, network configuration and a dedicated
`shilu-sync` namespace. Review its trust and erasure boundaries before use.
