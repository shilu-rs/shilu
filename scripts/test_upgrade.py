"""Exercise two real CLI releases against one temporary schema-7 store."""

import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path


def upgrade(old, new):
    with tempfile.TemporaryDirectory(prefix="shilu-upgrade-") as directory:
        root = Path(directory)

        def run(binary, *args):
            cmd = [str(binary)]
            if args != ("--version",):
                cmd += ["--db", str(root/"canonical.db"), "--trust", str(root/"trust")]
            cmd.extend(args)
            print("$", shlex.join(cmd), flush=True)
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            print(result.stdout, result.stderr, sep="", end="", flush=True)
            result.check_returncode()
            return result.stdout, result.stderr

        assert run(old, "--version")[0].strip() in {"shilu 0.2.0", "shilu 0.2.1"}
        run(old, "init")
        note = "Orchid migration canary"
        clip, _ = run(old, "clip", note, "--source", "erase-me")
        tag = clip.split("logical=")[1].strip()
        run(old, "clip", "Harbor survives", "--source", "retain-me")
        run(old, "index", "--rebuild")
        before = run(old, "verify")[0]
        assert before.startswith("PASS ")
        assert run(new, "--version")[0].strip() == "shilu 0.3.0"
        assert run(new, "verify")[0] == before
        _, guidance = run(new, "index", "--rebuild")
        assert "read.db v2" in guidance and "index --rebuild" in guidance

        def evidence(*args):
            return json.loads(run(new, *args)[0])["evidence"]

        w = evidence("locate", "Orchid")[0]["w"]
        assert evidence("open", str(w))[0]["text"] == note
        args = ("forget", "--logical", tag)
        digest = run(new, *args)[0].split("plan=")[1].strip()
        assert "revoked" in run(new, *args, "--expected", digest)[0]
        verified = run(new, "verify")[0]
        assert verified.startswith("PASS ") and "erased=1" in verified
        for replay in (False, True):
            if replay:
                run(new, "index", "--rebuild")
            assert not evidence("locate", "Orchid")
            assert not evidence("open", str(w))
            assert evidence("locate", "Harbor")[0]["text"] == "Harbor survives"
            assert run(new, "verify")[0] == verified
        assert json.loads(run(new, "doctor")[0])["ok"]
        print("PASS upgrade, signed history, rebuild, denial, no resurrection, doctor")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run with assertions enabled")
    upgrade(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
