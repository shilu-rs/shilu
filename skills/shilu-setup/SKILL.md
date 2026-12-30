---
name: shilu-setup
description: Install the verified native Shilu binary, preview host and source changes, and check local memory coverage.
---

# Set up Shilu

1. Check `shilu --version` in the agent's actual environment. For a missing binary, get permission and use a reviewed `sh scripts/install.sh` or `pwsh -File scripts/install.ps1` from the matching checkout. Optionally pin a published `--tag v0.4.1`. Stop on a missing checksum or digest mismatch. Add the user's .local/bin to PATH. No Python is needed.
2. Run `shilu onboard --dry-run --json`. Explain which profiles, history and scheduler will change. Check competing-memory warnings. Do not disable another memory service, import history or edit configuration without approval. A host filter limits configuration only.
3. After approval run `shilu onboard`, optionally with `--host codex` or `--no-schedule`. If automatic history discovery is unwanted, initialize the store separately and preview `shilu connect --host codex --dry-run` and `shilu sync --dir "/approved/path" --dry-run`. Apply only approved changes without the preview flag. Follow manual host snippets when required.
4. Check `shilu status --json`, inspect modified files, and test `collect` in a fresh host session. Report missing sources, skipped files, stale coverage and unverified connections. Never treat a successful config edit as proof the host read evidence.
5. Keep writes off by default. With explicit approval MCP `remember(text=...)` creates an `agent_asserted` note excluded from G5. Promotion requires owner confirmation through CLI or a verified user witness. Recheck with `resolve`.
6. Preview `shilu uninstall --dry-run` before an approved disconnect. `shilu uninstall` keeps the store. Preserve current trust and user notes. Never purge as part of ordinary setup.
