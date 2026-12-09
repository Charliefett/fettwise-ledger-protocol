#!/usr/bin/env python3
"""Check a pull request that adds entries to ledger/.

Usage: python3 check_entries.py BASE_DIR PR_DIR

BASE_DIR is a checkout of the branch the pull request targets. PR_DIR is a
checkout of the pull request merged into it. The checker that runs is the one
in BASE_DIR, so a pull request cannot bring its own checker.

A pull request passes when all of these hold:
  1. Outside ledger/ and HOSTS.md, the two trees are the same.
  2. In ledger/, nothing that was there is changed or removed, except that
     bitcoin-headers.json may gain block headers.
  3. New files are only ledger/entries/<id>.json and ledger/proofs/<digest>.ots.
  4. The base checker reads PR_DIR/ledger with exit code 0, and no entry is
     invalid or without a Bitcoin date.

Python standard library only. Exit code 0 is a pass, 1 is a fail.
"""
import json
import os
import re
import subprocess
import sys

HEADERS = "ledger/bitcoin-headers.json"
FREE = {HEADERS, "HOSTS.md"}
NEW_OK = re.compile(r"^ledger/(entries/[0-9a-f]{64}\.json|proofs/[0-9a-f]{64}\.ots)$")


def tree(root):
    out = {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if os.path.islink(path):
                out[rel] = None            # a link is never the same as a file
                continue
            with open(path, "rb") as f:
                out[rel] = f.read()
    return out


def main(base_dir, pr_dir):
    problems = []
    base, pr = tree(base_dir), tree(pr_dir)

    for rel, data in sorted(base.items()):
        if rel in FREE:
            continue
        if rel not in pr:
            problems.append(f"removed: {rel}")
        elif pr[rel] != data:
            problems.append(f"changed: {rel}")
    added = sorted(set(pr) - set(base))
    for rel in added:
        if rel not in FREE and not NEW_OK.match(rel):
            problems.append(f"not an entry or a proof: {rel}")
        elif pr[rel] is None:
            problems.append(f"a link, not a file: {rel}")

    if HEADERS in base:
        try:
            old, new = json.loads(base[HEADERS]), json.loads(pr.get(HEADERS) or b"{}")
            for part in ("headers", "heights"):
                for height, value in old.get(part, {}).items():
                    if new.get(part, {}).get(height) != value:
                        problems.append(f"{HEADERS}: block {height} was changed or removed ({part})")
        except (ValueError, AttributeError) as exc:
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
        if summary["unanchored"]:
            problems.append(f"{summary['unanchored']} without a Bitcoin date: "
                            "upgrade the proof and add its block header first")
        for entry in report["entries"]:
            mark = "ok" if entry["status"] == "valid" and entry["anchor"] is not None else "NOT OK"
            print(f"{mark:7} {entry['id']}  anchor {entry['anchor']}  " + "; ".join(entry["reasons"]))
        print("blocks used (compare each hash with a Bitcoin node before merging):")
        for height, block in sorted(report["blocks"].items()):
            print(f"  {height}  {block['hash']}")
        new_entries = [a for a in added if a.startswith("ledger/entries/")]
        print(f"summary: {summary['files']} entry files, {summary['count']} count, "
              f"{len(new_entries)} new in this pull request")

    for line in problems:
        print("FAIL  " + line)
    print("PASS" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
