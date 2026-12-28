# Check decision premises before a push or deployment

A release can depend on an approval that has since been withdrawn. G5 checks
the recorded premises and their dependencies against the current local store.
It cannot check an unrecorded policy change or authorize the action itself.

## Inputs for both recipes

Use a trusted project-specific directory outside the checkout. In these examples
it is `$HOME/.shilu/gates/orchid`. Have the approving host place two files there
as a consistent, protected snapshot for the exact action and revision.

- `records.json` contains a nonempty JSON array of the approved decision receipts
  or unsealed dependency envelopes, including every parent. Use the objects
  returned by the host, without rewriting hashes. A single SDK-issued receipt
  in an array also works.
- `floor.json` contains the current independent JSON floor with `head_seq`,
  `head_root` and `revocation_epoch`. For registered envelopes include the
  host's `dependency_versions` pins. Preserve the latest floor across restores.

Use the same database, trust directory and grants as the issuer. Change the
example paths and `file,clip` grant together if necessary. Restrict write access
to the gate inputs and scripts. Never source these inputs from a pull request.
Keep the verifier on a trusted PATH. The verifier reads one protocol 1 request
on stdin. Both examples discard stdout because it can contain conclusions.

## Git pre-push

Save as the executable `pre-push` in the active Git hooks directory, or merge
it into an existing hook. Do not replace existing checks. The here-document
keeps the verifier separate from Git's ref list on stdin.

```sh
#!/bin/sh
set -eu
store="$HOME/.shilu"
gate="$store/gates/orchid"
records=$(cat "$gate/records.json") || exit 3
floor=$(cat "$gate/floor.json") || exit 3
shilu --db "$store/canonical.db" --trust "$store/trust" --allow file,clip \
  verify --dependencies >/dev/null <<EOF_JSON || exit "$?"
{"protocol":1,"op":"chain","records":$records,"floor":$floor}
EOF_JSON
```

Git stops the push on any nonzero exit, including a revoked or erased premise
(1) or an unverifiable chain (3). Local hooks can be bypassed. Repeat the
check in the protected release job.

## Deployment or CI

Run this script with the approved deployment command as its arguments, for
example `sh release-gate.sh ./deploy production`. Use a trusted runner with
local access to the current store. Keep private data out of CI artifacts.

```sh
#!/bin/sh
set -eu
[ "$#" -gt 0 ] || exit 2
store="$HOME/.shilu"
gate="$store/gates/orchid"
records=$(cat "$gate/records.json") || exit 3
floor=$(cat "$gate/floor.json") || exit 3
code=0
shilu --db "$store/canonical.db" --trust "$store/trust" --allow file,clip \
  verify --dependencies >/dev/null <<EOF_JSON || code=$?
{"protocol":1,"op":"chain","records":$records,"floor":$floor}
EOF_JSON
case "$code" in
  0) echo 'VALID' >&2; exec "$@" ;;
  1) echo 'INVALIDATED or MUST_REREAD. Recheck the premises.' >&2; exit 1 ;;
  3) echo 'UNVERIFIABLE. Check trust, grants and the floor.' >&2; exit 3 ;;
  *) echo 'Verifier failed. Deployment blocked.' >&2; exit "$code" ;;
esac
```

The result applies at check time. Serialize approval changes with deployment
when the interval matters. Never lower the floor or regenerate approval to
clear a failed gate. See the [dependency protocol](https://github.com/shilu-rs/shilu/blob/main/docs/CROSS_HOST_INVALIDATION_PROTOCOL.md)
for host responsibilities and envelope formats.
