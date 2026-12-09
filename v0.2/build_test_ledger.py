#!/usr/bin/env python3
"""Build a throwaway test ledger with fresh throwaway keys.

Nothing here is stamped. The anchor heights are SIMULATED: small made-up
numbers written to ledger/anchors.test.json so the time rules can be
exercised before the stamper exists. They are not Bitcoin block heights.

Usage:
    python3 build_test_ledger.py [target-dir]      (default: testledger)
"""
import json
import os
import sys

import signer

SOURCE = ("SIMULATED test heights written by build_test_ledger.py. "
          "Not Bitcoin. Nothing was stamped.")


def build(root):
    if os.path.exists(root):
        raise SystemExit(f"{root} already exists; choose a new folder or remove it yourself")
    home, ledger = os.path.join(root, "author"), os.path.join(root, "ledger")
    people = {n: signer.Author(home, n) for n in ("alice", "bob", "carol", "dave")}
    for p in people.values():
        p.keygen()
    anchors, ids = {}, {}

    def post(label, who, text, built_on=(), height=None, sealed=False):
        content = text.encode()
        path = people[who].path("content", label + ".txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(content)
        eid, digest = people[who].sign(content, [bytes.fromhex(ids[b]) for b in built_on],
                                       ledger, sealed)
        ids[label] = eid
        if height is not None:
            anchors[digest] = height
        return eid

    post("A1", "alice", "test content A1: a first spark", height=1)
    post("B1", "bob", "test content B1: an idea built on A1", ["A1"], height=2)
    post("A2", "alice", "test content A2: a build on A1 and B1", ["A1", "B1"], height=3)
    post("C1", "carol", "test content C1: sealed, revealed later", ["A2"], height=4, sealed=True)
    post("B2", "bob", "test content B2: a reuse of A2", ["A2"], height=5)
    post("C2", "carol", "yes", height=6, sealed=True)           # low entropy, never revealed
    post("C3", "carol", "test content C3: public, follows a sealed entry", ["B2"], height=7)
    post("D1", "dave", "test content B2: a reuse of A2", ["A2"], height=8)   # a copy of B2
    people["carol"].reveal(ids["C1"], ledger)                    # keeps its height-4 anchor
    eid, digest = people["alice"].retire(ledger)
    ids["A3-retire"] = eid
    anchors[digest] = 9
    post("B3", "bob", "test content B3: signed, not stamped yet", ["B2"])     # no anchor

    with open(os.path.join(ledger, "anchors.test.json"), "w") as f:
        json.dump({"source": SOURCE, "anchors": anchors}, f, indent=2)
        f.write("\n")
    with open(os.path.join(root, "labels.json"), "w") as f:
        json.dump({"note": "test labels to entry ids, for reading the ledger; not part of it",
                   "ids": ids}, f, indent=2)
        f.write("\n")
    return ledger


if __name__ == "__main__":
    out = build(sys.argv[1] if len(sys.argv) > 1 else "testledger")
    print(f"built {out}")
    print("check it with: python3 checker.py ledger " + out)
