"""Run every test suite in this repository twice: with the shipped tools,
and with proposed fixes in their place. Print each test whose result is not
the same.

    python3 proposals/compare.py                    # every fix at once
    python3 proposals/compare.py built_on_rule      # one fix, by its folder

Each run is its own process. In the second, the modules named checker,
stamper, host and signer are the shipped files with the fixes applied
(patching.py), so every test that imports a tool gets the proposed one.
Tests that start a tool as a program of its own still run the shipped file.
About four minutes. The v0.2 suite wants coincurve and opentimestamps for
some of its tests; without them those are skipped in both runs.
"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(HERE)
BOX = os.path.join(TOP, "v0.2")

SUITES = (
    (BOX, ["discover", "tests"]),
    (TOP, ["names", "breaks.test_attack_book", "core.test_core", "core.test_date"]),
)


class Collect(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.outcome = {}

    def addSuccess(self, test):
        self.outcome[test.id()] = "pass"

    def addFailure(self, test, err):
        self.outcome[test.id()] = "FAIL"

    def addError(self, test, err):
        self.outcome[test.id()] = "ERROR"

    def addSkip(self, test, reason):
        self.outcome[test.id()] = "skip"


def fixes(names):
    sys.path.insert(0, HERE)
    import patching
    if not names:
        return patching, patching.all_fixes()
    return patching, [patching._module(os.path.join(HERE, p)) for p in patching.FIXES
                      if os.path.dirname(p) in names]


def run_here(which, how, names):
    if which != "shipped":
        patching, chosen = fixes([n for n in which.split(",") if n != "all"])
        sys.path.insert(0, BOX)
        patching.load(chosen, install=True)
    sys.path.insert(0, os.getcwd())
    loader = unittest.TestLoader()
    suite = loader.discover(names[0]) if how == "discover" else loader.loadTestsFromNames(names)
    result = Collect()
    with open(os.devnull, "w") as quiet:
        out, sys.stdout = sys.stdout, quiet
        try:
            suite.run(result)
        finally:
            sys.stdout = out
    print(json.dumps(result.outcome))


def run_all(which):
    out = {}
    for cwd, (how, *names) in SUITES:
        p = subprocess.run([sys.executable, os.path.abspath(__file__), "one", which, how, *names],
                           cwd=cwd, capture_output=True, text=True)
        if p.returncode:
            sys.exit(p.stderr)
        out.update(json.loads(p.stdout.strip().splitlines()[-1]))
    return out


def main():
    if sys.argv[1:2] == ["one"]:
        return run_here(sys.argv[2], sys.argv[3], sys.argv[4:])
    which = ",".join(sys.argv[1:]) or "all"
    shipped, proposed = run_all("shipped"), run_all(which)
    if set(shipped) != set(proposed):
        sys.exit("the two runs did not find the same tests")
    counts = {}
    for v in shipped.values():
        counts[v] = counts.get(v, 0) + 1
    print(f"{len(shipped)} tests. With the shipped tools: {counts}")
    differ = sorted(t for t in shipped if shipped[t] != proposed[t])
    print(f"{len(differ)} give another result with the proposed fixes ({which}):")
    for t in differ:
        print(f"  {shipped[t]} -> {proposed[t]}  {t}")


if __name__ == "__main__":
    main()
