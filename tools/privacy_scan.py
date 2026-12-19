#!/usr/bin/env python3
"""Refuse identifiers from real sessions in tracked files and commit messages.

Fixtures and tests must be invented, never copied from a real log. This scan
looks for the shapes a copied log leaves behind:

- home paths, plain (``/Users/<name>``) or encoded the way Claude Code names
  its project folders (``-Users-<name>-``), unless the name is a placeholder;
- UUID-shaped ids with the RFC 4122 variant (fourth group starting 8, 9, a or
  b), which is what every real session and message id has. Invented ids use a
  fourth group starting 0 to 7 (``c0dec0de-0000-7000-0000-00000000c0de``),
  which no tool generates;
- long hex digests (40 to 64 hex characters), such as a project hash taken
  from a real session. ``uv.lock`` is exempt: its hashes are package digests.

Usage:
  privacy_scan.py                 scan every tracked file
  privacy_scan.py PATH [PATH...]  scan the given files
  privacy_scan.py --message FILE  scan a commit message file (the commit-msg hook)

Exit status 1 and one line per hit when anything is found; the line names the
file, line number and kind, never the matched text.
"""

import re
import subprocess
import sys
from pathlib import Path

PLACEHOLDER_USERS = {"USER", "alice"}

HOME_PLAIN_RE = re.compile(r"/(?:Users|home)/([A-Za-z0-9._-]+)")
HOME_ENCODED_RE = re.compile(r"-(?:Users|home)-([A-Za-z0-9._]+)-")
UUID_RE = re.compile(
    r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-([0-9A-Fa-f])[0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}\b"
)
LONG_HEX_RE = re.compile(r"\b[0-9A-Fa-f]{40,64}\b")

DIGEST_EXEMPT = {"uv.lock"}


def scan_text(text, name):
    """Return (line_number, kind) for every hit in text."""
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        for match in HOME_PLAIN_RE.finditer(line):
            if match.group(1) not in PLACEHOLDER_USERS:
                hits.append((number, "home path"))
        for match in HOME_ENCODED_RE.finditer(line):
            if match.group(1) not in PLACEHOLDER_USERS:
                hits.append((number, "encoded home path"))
        for match in UUID_RE.finditer(line):
            if match.group(1).lower() in "89ab":
                hits.append((number, "real-shaped id (RFC 4122 variant)"))
        if Path(name).name not in DIGEST_EXEMPT and LONG_HEX_RE.search(line):
            hits.append((number, "long hex digest"))
    return hits


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files", "-z"], check=True, stdout=subprocess.PIPE
    ).stdout.decode("utf-8")
    return [p for p in out.split("\0") if p]


def scan_paths(paths):
    hits = []
    for path in paths:
        p = Path(path)
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, kind in scan_text(text, path):
            hits.append("{}:{}: {}".format(path, number, kind))
    return hits


def strip_message(text):
    """Keep only what git records from a commit message file: drop comment
    lines and the diff `git commit -v` appends below the scissors line."""
    kept = []
    for line in text.splitlines():
        if line.startswith("# ") and line.rstrip().endswith(">8 ------------------------"):
            break
        if not line.startswith("#"):
            kept.append(line)
    return "\n".join(kept)


def scan_message(path):
    text = strip_message(Path(path).read_text(encoding="utf-8"))
    return ["commit message:{}: {}".format(n, kind) for n, kind in scan_text(text, "COMMIT_EDITMSG")]


def main(argv):
    args = argv[1:]
    if args and args[0] == "--message":
        hits = [h for path in args[1:] for h in scan_message(path)]
    else:
        hits = scan_paths(args or tracked_files())
    for hit in hits:
        print(hit)
    if hits:
        print(
            "privacy scan: {} hit(s). Replace them with invented values.".format(len(hits)),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
