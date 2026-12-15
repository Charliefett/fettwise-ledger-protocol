"""Proposed fixes in the checker's report: R5, T1 and F6 (gap 36).

R5  Text read from a file is printed as plain characters only.
T1  `checker.py ledger <dir> --require-dates` ends with exit code 3 when a
    valid entry has no date.
F6  A test ledger with simulated heights ends with exit code 4 unless
    `--simulated` is given, and the report says "simulated": true.
Gap 37  A block header on file that the checker does not use is listed in
    every report, with the reason, whether or not a proof names it.
"""

PATCHES = {"checker.py": [
    # R5: nothing read from a file can move the cursor or hide a line.
    ('''\
def print_report(rep, out=sys.stdout):
    w = lambda s="": print(s, file=out)
''', '''\
def _plain(s):
    """Text for a screen. What is not a printable character is written out
    as its code, so nothing read from a file can move the cursor, start a
    new line or hide the lines after it."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(s))


def print_report(rep, out=sys.stdout):
    w = lambda s="": print(_plain(s), file=out)
'''),
    ('''\
        print(f"INVALID: {exc}", file=sys.stderr)
''', '''\
        print(_plain(f"INVALID: {exc}"), file=sys.stderr)
'''),
    # F6: a program can read that the heights are simulated.
    ('''\
        "anchor_source": source,
''', '''\
        "anchor_source": source,
        "simulated": simulated,
        "refused_headers": {str(h): why for h, why in sorted(refused.items())},
'''),
    # Gap 37: a header on file that is not used is always reported.
    ('''\
    if rep["retired_keys"]:
        w()
        w("RETIRED KEYS")
''', '''\
    if rep["refused_headers"]:
        w()
        w("BLOCK HEADERS ON FILE THAT ARE NOT USED (nothing is dated by them)")
        for h, why in rep["refused_headers"].items():
            w(f"  block {h}  {why}")
    if rep["retired_keys"]:
        w()
        w("RETIRED KEYS")
'''),
    # T1 and F6: the two switches.
    ('''\
    a.add_argument("--json", action="store_true")
''', '''\
    a.add_argument("--json", action="store_true")
    a.add_argument("--require-dates", action="store_true",
                   help="end with exit code 3 when a valid entry has no date")
    a.add_argument("--simulated", action="store_true",
                   help="accept a test ledger with simulated heights (anchors.test.json)")
'''),
    ('''\
            return 1 if rep["summary"]["invalid"] or bad_proofs else 0
''', '''\
            if rep["summary"]["invalid"] or bad_proofs:
                return 1
            if rep["simulated"] and not args.simulated:
                print("NOT BITCOIN: this is a test ledger with simulated heights. Nothing in it "
                      "has a date. To accept it, add --simulated.", file=sys.stderr)
                return 4
            if args.require_dates and rep["summary"]["unanchored"]:
                print(f"NO DATE: valid entries with no date: {rep['summary']['unanchored']} "
                      "(--require-dates).", file=sys.stderr)
                return 3
            return 0
'''),
]}
