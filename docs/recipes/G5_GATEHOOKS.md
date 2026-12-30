# Gate an approved action with native execution verification

A trusted runner calls `shilu execute` immediately before dispatch. The binary
checks the approved binding, dependency digest, pinned collection, grants and
current premises under the shared store lock. It never spawns the action.
The host must keep its approval files outside the checkout, protect the floor
against rollback and serialize changes through dispatch when required.

At approval time, encode the exact argument vector as compact UTF-8 JSON
without ASCII escaping. Register the receipt using protocol 1 with a binding
containing the SHA-256 of those bytes, the authorization version, the approved
UTC microsecond timestamp (`valid_at`) and the receipt's `head_seq` (`known_at`).
Save the returned `records` and `head` separately as the collection and floor.
Pin the target's `receipt_id`, `dependency_sha256` and binding in a trusted
approval record. Include an immutable artifact digest in the approved arguments.
Use a fixed executable, trusted working directory and controlled environment.

## Pre-commit or deployment check

The runner supplies the exact candidate arguments. For a Git hook include
the staged tree hash from `git write-tree`. Repeat the check on the trusted
runner since local hooks can be bypassed.

```python
import hashlib
import json
import subprocess


def check_action(shilu, db, trust, records, floor, approval, argv):
    encoded = json.dumps(argv, separators=(",", ":"), ensure_ascii=False).encode()
    binding = dict(approval["binding"], action_sha256=hashlib.sha256(encoded).hexdigest())
    request = {"protocol":1,"op":"execute","stored":True,"records":records,"floor":floor,
               "target":approval["receipt_id"],"binding":binding,
               "expected_dependency_sha256":approval["dependency_sha256"]}
    reply = subprocess.run([shilu, "--db", db, "--trust", trust, "--allow", "file,clip", "execute"],
                           input=json.dumps(request), capture_output=True, text=True, check=True)
    result = json.loads(reply.stdout)["result"]
    if result["status"] != "VALID" or result["reusable"] is not True:
        raise RuntimeError("Approval refused")
```

Pass the same immutable argument tuple to the dispatcher only after a normal
return. A nonzero exit, timeout, invalid JSON or absent field blocks execution.
Exit 1 requires rechecking the premises. Exit 3 means the approval cannot be
verified. Never regenerate a pin to clear a failure. The check applies at the
instant of verification. A subsequent external deployment is outside that lock.

Run `python3 scripts/test_foundation.py -k execute` after building the debug
binary. The fixture issues and registers A, accepts A, then rejects B and a
changed dependency digest. See the [dependency protocol](../CROSS_HOST_INVALIDATION_PROTOCOL.md).
