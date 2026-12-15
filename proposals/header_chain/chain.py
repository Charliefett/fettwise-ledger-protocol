#!/usr/bin/env python3
"""Proposed check for R6: every Bitcoin block a ledger folder uses is on
the chain that leads to one block the reader names.

Today the checker prints the hash of every block it used and asks the
reader to compare each one with a Bitcoin node. A block that is not in
Bitcoin's chain passes if it carries the work of the floor (BREAKS.md, R6).

With a chain of headers the reader compares ONE hash: the tip. Each header
holds the hash of the header before it, so a block on the way to the tip
cannot be swapped for another one without changing the tip's hash.

    python3 proposals/header_chain/chain.py <ledger-dir> <chain-file> <tip-height> <tip-hash>

The chain file is {"first": <height>, "headers": ["<160 hex characters>", ...]}:
80-byte headers of consecutive blocks, lowest first, ending at the tip. Get
the tip's height and hash yourself, from a Bitcoin node you run or from two
block explorers, and get it again each time: it is the one thing this check
takes on trust.

Exit code 0: every block header on file in the ledger folder is on that
chain. 1: one is not, or the chain does not hold. Standard library only.
Nothing in v0.2/ is changed, and this is not part of the signed release.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(HERE)), "v0.2"))

import checker as box          # noqa: E402

MAX_CHAIN_BYTES = 64 * 1024 * 1024


def block_hash(header):
    """A header's hash, as the next header stores it."""
    return box.sha256(box.sha256(header))


def read_chain(obj):
    if not isinstance(obj, dict) or set(obj) != {"first", "headers"}:
        raise box.Bad("chain file: need exactly the keys 'first' and 'headers'")
    first, raw = obj["first"], obj["headers"]
    if isinstance(first, bool) or not isinstance(first, int) or not 0 <= first < box.MAX_HEIGHT:
        raise box.Bad("chain file: 'first' is not a height")
    if not isinstance(raw, list) or not raw:
        raise box.Bad("chain file: 'headers' is not a list of headers")
    return first, [box._hex(h, 80, "chain header") for h in raw]


def check_links(first, headers, tip_height, tip_hash):
    """Raise box.Bad unless the headers are one unbroken chain that ends at
    the block the reader named, each with the work the checker asks for."""
    if first + len(headers) - 1 != tip_height:
        raise box.Bad(f"the chain ends at height {first + len(headers) - 1}, not at the tip {tip_height}")
    for i, header in enumerate(headers):
        box.header_work(header)                 # the header's own target, and the work floor
        if i and header[4:36] != block_hash(headers[i - 1]):
            raise box.Bad(f"the chain breaks at height {first + i}: it does not hold the hash of the block before it")
    got = block_hash(headers[-1])[::-1].hex()
    if got != tip_hash:
        raise box.Bad(f"the chain ends at block {got}, not at the tip you named")


def check(ledger_dir, chain_obj, tip_height, tip_hash):
    """{height: "on the chain" | "NOT on the chain" | "outside the chain file"}
    for every block header on file in the ledger folder."""
    first, headers = read_chain(chain_obj)
    check_links(first, headers, tip_height, tip_hash)
    _, on_file, _, refused = box.load_header_file(ledger_dir)
    out = {}
    for height, header in sorted(on_file.items()):
        if not first <= height <= tip_height:
            out[height] = "outside the chain file"
        elif headers[height - first] == header:
            out[height] = "on the chain"
        else:
            out[height] = "NOT on the chain"
    return out, refused


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    ledger_dir, chain_file, tip_height, tip_hash = argv
    try:
        if not tip_height.isdigit() or len(tip_hash) != 64 or tip_hash != tip_hash.lower():
            raise box.Bad("the tip is a height and 64 lowercase hex characters")
        blocks, refused = check(ledger_dir, box.load_json(chain_file, MAX_CHAIN_BYTES), int(tip_height), tip_hash)
    except box.Bad as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"cannot read: {exc}", file=sys.stderr)
        return 2
    print(f"The chain holds from its first header to the tip, block {tip_height}:")
    print(f"  {tip_hash}")
    print("Compare that one hash with a Bitcoin node. This check does not.")
    for height, state in blocks.items():
        print(f"  block {height}  {state}")
    for height in sorted(refused):
        print(f"  block {height}  not used by the checker, so not looked at here")
    return 0 if blocks and all(s == "on the chain" for s in blocks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
