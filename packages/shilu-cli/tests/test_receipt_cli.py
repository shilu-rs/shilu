import json

from shilu_cli import main
from shilu_cli.process import require_success, run_shilu
from test_capture import store as store


def test_issue_and_check_json_and_exit_codes(store, tmp_path, capsys):
    binary, db, trust = map(str, store)
    flags = ["--binary", binary, "--db", db, "--trust", trust, "--allow", "clip",
             "--watermark", str(tmp_path / "floor")]
    slot = dict(scope="team", subject="orchid", key="release")

    def remember(text):
        require_success(run_shilu(*store, ["--allow", "clip", "remember", "--json",
                                           json.dumps(dict(slot, text=text))]))

    remember("approved")
    assert main(["receipt", "issue", *flags, "--conclusion", "Ship", "--scope", "team",
                 "--subject", "orchid", "--key", "release"]) == 0
    receipt = tmp_path / "receipt.json"
    receipt.write_text(capsys.readouterr().out)
    command = ["receipt", "check", *flags, "--receipt", str(receipt)]
    assert main([*command, "--fail-invalid"]) == 0
    assert json.loads(capsys.readouterr().out)["conclusion"] == "Ship"
    remember("blocked")
    for extra, expected in [([], 0), (["--fail-invalid"], 3)]:
        assert main(command + extra) == expected
        assert json.loads(capsys.readouterr().out) == dict(
            status="INVALIDATED", reusable=False, conclusion=None,
            reasons=[dict(kind="premise_conflict", key="release", old_w=1)])
