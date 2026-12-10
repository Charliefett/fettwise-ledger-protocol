#!/usr/bin/env python3
"""Check a pull request that adds entries to ledger/.

Usage: python3 check_entries.py BASE_DIR PR_DIR

BASE_DIR is a checkout of the branch the pull request targets. PR_DIR is a
checkout of the pull request merged into it. The checker that runs is the one
in BASE_DIR, so a pull request cannot bring its own checker.

A pull request passes when all of these hold:
  1. Outside ledger/, the two trees are the same. A change to HOSTS.md goes
     in a pull request of its own.
  2. In ledger/, nothing that was there is changed or removed, except that
     bitcoin-headers.json may gain block headers. Its 'source' line stays
     as it is.
  3. New files are only ledger/entries/<id>.json and ledger/proofs/<digest>.ots.
     No new folder and no link.
  4. Every entry file is named by its entry id. Every proof file is named by
     its stamp digest, and an entry in the folder has that stamp digest.
  5. Every block header the pull request adds shows its height, and a proof
     or a not-before block in the folder arrives at it.
  6. The base checker reads PR_DIR/ledger with exit code 0, and no entry is
     invalid, stored twice or without a Bitcoin date.

Everything this script prints is cut down to plain characters first, so text
from a pull request cannot draw its own report on the screen.

Python standard library only. Exit code 0 is a pass, 1 is a fail.
"""
import json
import os
import re
import subprocess
import sys

HEADERS = "ledger/bitcoin-headers.json"
MAY_GROW = ("headers", "heights")          # the parts of HEADERS a pull request may add to
# Used with fullmatch: "$" would also let a name through that ends in a new line.
NEW_OK = re.compile(r"ledger/(entries/[0-9a-f]{64}\.json|proofs/[0-9a-f]{64}\.ots)")
FOLDER = object()                           # what tree() holds for a folder


def plain(text):
    """The text with every character that is not plain ASCII made a '?'.
    A new line or a terminal control code in a file name stays on its line."""
    return "".join(c if " " <= c <= "~" else "?" for c in str(text))


def say(line):
    print(plain(line))


def tree(root):
    """Every path under root: a file's bytes, FOLDER for a folder, None for
    a link. Nothing in the tree is left out but .git at the top."""
    out = {}
    for folder, dirs, files in os.walk(root):
        if folder == root:                 # git's own data: a folder in a clone, a file in a worktree
            dirs[:] = [d for d in dirs if d != ".git"]
            files = [f for f in files if f != ".git"]
        for name in dirs + files:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if os.path.islink(path):
                out[rel] = None            # a link is never the same as a file or a folder
            elif os.path.isdir(path):
                out[rel + "/"] = FOLDER
            else:
                with open(path, "rb") as f:
                    out[rel] = f.read()
    return out


def headers_file(data):
    """bitcoin-headers.json as (headers, heights, everything else)."""
    obj = json.loads(data)                 # a key written twice is refused by the checker, below
    if not isinstance(obj, dict):
        raise ValueError("not an object")
    parts = [obj.get(part, {}) for part in MAY_GROW]
    if not all(isinstance(part, dict) for part in parts):
        raise ValueError("'headers' and 'heights' must be objects")
    return parts[0], parts[1], {k: v for k, v in obj.items() if k not in MAY_GROW}


def main(base_dir, pr_dir):
    problems = []
    base, pr = tree(base_dir), tree(pr_dir)

    for rel, data in sorted(base.items()):
        if rel == HEADERS:
            continue
        if rel not in pr:
            problems.append(f"removed: {rel}")
        elif pr[rel] != data:
            problems.append(f"changed: {rel}" + (" (a change to the host list goes in a pull request of its own)"
                                                 if rel == "HOSTS.md" else ""))
    added = sorted(set(pr) - set(base))
    for rel in added:
        if pr[rel] is None:
            problems.append(f"a link, not a file: {rel}")
        elif pr[rel] is FOLDER:
            problems.append(f"a new folder: {rel}")
        elif rel != HEADERS and not NEW_OK.fullmatch(rel):
            problems.append(f"not an entry or a proof: {rel}")

    new_blocks = []
    if HEADERS in base:
        try:
            old_headers, old_heights, old_rest = headers_file(base[HEADERS])
            headers, heights, rest = headers_file(pr.get(HEADERS) or b"{}")
            for part, old, new in (("headers", old_headers, headers), ("heights", old_heights, heights)):
                for height, value in old.items():
                    if new.get(height) != value:
                        problems.append(f"{HEADERS}: block {height} was changed or removed ({part})")
            for key in sorted(set(old_rest) | set(rest)):
                if key not in old_rest:
                    problems.append(f"{HEADERS}: '{key}' was added. Only block headers may be added.")
                elif rest.get(key) != old_rest[key]:
                    problems.append(f"{HEADERS}: '{key}' was changed or removed. Put it back as it is "
                                    "on the branch the pull request targets.")
            new_blocks = sorted(set(headers) - set(old_headers))
        except (ValueError, AttributeError, RecursionError) as exc:
            problems.append(f"{HEADERS}: cannot be read ({exc})")
    elif isinstance(pr.get(HEADERS), bytes):
        try:
            new_blocks = sorted(headers_file(pr[HEADERS])[0])
        except (ValueError, AttributeError, RecursionError) as exc:
            problems.append(f"{HEADERS}: cannot be read ({exc})")

    run = subprocess.run(
        [sys.executable, "-I", os.path.join(base_dir, "v0.2", "checker.py"),
         "ledger", os.path.join(pr_dir, "ledger"), "--json"],
        capture_output=True, text=True)
    try:
        report = json.loads(run.stdout)
    except ValueError:
        report = None
        problems.append("the checker gave no report: " + (run.stderr.strip() or "no output")[:300])
    if report is not None:
        summary = report["summary"]
        if run.returncode != 0:
            problems.append(f"the checker exited {run.returncode}")
        if summary["invalid"]:
            problems.append(f"{summary['invalid']} invalid")
        if summary["duplicate"]:
            problems.append(f"{summary['duplicate']} stored twice")
        if summary["unanchored"]:
            problems.append(f"{summary['unanchored']} without a Bitcoin date: "
                            "upgrade the proof and add its block header first")
        stamped = set()
        for entry in report["entries"]:
            stamped.add(entry.get("stamp_digest"))
            if entry["id"] is not None and entry["file"] != entry["id"] + ".json":
                problems.append(f"entry file {entry['file']} is not named by its id, {entry['id']}")
        for proof in report["proofs"]:
            digest = proof["stamp_digest"]
            if digest is None:
                problems.append(f"proof file {proof['file']} cannot be read: " + "; ".join(proof["notes"]))
            elif proof["file"] != digest + ".ots":
                problems.append(f"proof file {proof['file']} is not named by its stamp digest, {digest}")
            elif digest not in stamped:
                problems.append(f"proof file {proof['file']}: no entry in the folder has this stamp digest. "
                                "This host takes a proof together with its entry.")
        for height in new_blocks:
            if height not in report["blocks"]:
                problems.append(f"{HEADERS}: block {height} is added, and no proof or not-before block in the "
                                "folder arrives at it, or the header does not show its height")
        for entry in report["entries"]:
            mark = "ok" if entry["status"] == "valid" and entry["anchor"] is not None else "NOT OK"
            say(f"{mark:7} {entry['id']}  anchor {entry['anchor']}  " + "; ".join(entry["reasons"]))
        say("blocks used (compare each hash with a Bitcoin node before merging):")
        for height, block in sorted(report["blocks"].items()):
            say(f"  {height}  {block['hash']}")
        new_entries = [a for a in added if NEW_OK.fullmatch(a) and a.startswith("ledger/entries/")]
        say(f"summary: {summary['files']} entry files, {summary['count']} count, "
            f"{len(new_entries)} new in this pull request")

    for line in problems:
        say("FAIL  " + line)
    say("PASS" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
