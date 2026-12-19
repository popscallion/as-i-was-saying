"""Each check in tools/privacy_scan.py must be able to fail.

The planted strings are assembled at run time so that this file itself never
holds a real-shaped home path, id or digest, and the tree-wide scan stays clean.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "tools" / "privacy_scan.py"

U = "Users"
PLANTED = {
    "home path": "/" + U + "/someone/Dev/project",
    "encoded home path": "~/.claude/projects/-" + U + "-someone-Dev-project/x.jsonl",
    "real-shaped id (RFC 4122 variant)": "1b4e28ba-2fa1-11d2-" + "883f" + "-0016d3cca427",
    "long hex digest": "ab" * 32,
}


def run(*args):
    return subprocess.run(
        [sys.executable, str(SCAN)] + [str(a) for a in args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        cwd=str(ROOT),
    )


def test_tracked_tree_is_clean():
    result = run()
    assert result.returncode == 0, result.stdout


def test_each_check_fails_on_its_planted_string(tmp_path):
    for kind, text in PLANTED.items():
        f = tmp_path / "planted.txt"
        f.write_text("before\n" + text + "\n", encoding="utf-8")
        result = run(f)
        assert result.returncode == 1, kind
        assert "planted.txt:2: " + kind in result.stdout
        assert text not in result.stdout, "the scan must not echo what it found"


def test_invented_values_pass(tmp_path):
    f = tmp_path / "invented.txt"
    f.write_text(
        "/" + U + "/USER/x\n"
        "-" + U + "-USER-Dev-x-\n"
        "/" + U + "/alice/work\n"
        "c0dec0de-0000-7000-0000-00000000c0de\n"
        "00000000-0000-0000-0000-000000000001\n"
        "hash123\n",
        encoding="utf-8",
    )
    result = run(f)
    assert result.returncode == 0, result.stdout


def test_uv_lock_digests_are_exempt(tmp_path):
    f = tmp_path / "uv.lock"
    f.write_text('hash = "sha256:' + "ab" * 32 + '"\n', encoding="utf-8")
    assert run(f).returncode == 0


def test_commit_message_is_scanned(tmp_path):
    msg = tmp_path / "COMMIT_EDITMSG"
    msg.write_text("fix: something\n\nfrom " + PLANTED["encoded home path"] + "\n", encoding="utf-8")
    result = run("--message", msg)
    assert result.returncode == 1
    assert "commit message:3: encoded home path" in result.stdout


def test_commit_message_ignores_comments_and_verbose_diff(tmp_path):
    msg = tmp_path / "COMMIT_EDITMSG"
    msg.write_text(
        "fix: something\n"
        "# a comment naming " + PLANTED["home path"] + "\n"
        "# ------------------------ >8 ------------------------\n"
        "-removed line with " + PLANTED["real-shaped id (RFC 4122 variant)"] + "\n",
        encoding="utf-8",
    )
    assert run("--message", msg).returncode == 0
