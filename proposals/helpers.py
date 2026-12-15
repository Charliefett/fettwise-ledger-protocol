"""Shared by the tests of the proposed fixes. Loads the shipped tools and
puts the folders the tests need on the path."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(HERE)
BOX = os.path.join(TOP, "v0.2")
for _p in (HERE, os.path.join(TOP, "tools"), os.path.join(TOP, "breaks"), os.path.join(BOX, "tests"), BOX):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import checker as box          # noqa: E402  the shipped checker
import host                    # noqa: E402  the shipped host tool
import stamper                 # noqa: E402
import test_break as tb        # noqa: E402
import patching                # noqa: E402

REAL = os.path.join(TOP, "ledger")
REAL_ID = "4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe"
REAL_DIGEST = "df2068545f3d75364526e2c24a736a4d071a7356ce4bd5ed7f5a09eab1bf131d"


def fp(text):
    return box.sha256(text.encode())


def digest_of(e):
    return box.stamp_digest(e["id"], e["sig"])


def fix(folder):
    """The fix module in proposals/<folder>/."""
    name = "rule.py" if folder == "built_on_rule" else "fix.py"
    return patching._module(os.path.join(HERE, folder, name))


@contextlib.contextmanager
def floor_raised(*checkers):
    """tb.floor_raised for the shipped checker and for each patched one.
    Only to mine anchors offline."""
    old = [(c.MAX_TARGET, c.BIP34_HEIGHT) for c in checkers]
    with tb.floor_raised():
        for c in checkers:
            c.MAX_TARGET, c.BIP34_HEIGHT = box.MAX_TARGET, box.BIP34_HEIGHT
        try:
            yield
        finally:
            for c, (t, h) in zip(checkers, old):
                c.MAX_TARGET, c.BIP34_HEIGHT = t, h


def run(main, *argv):
    """(exit code, stdout, stderr) of a tool's main()."""
    out, err = io.StringIO(), io.StringIO()
    report = main.__globals__.get("print_report")       # its default screen was fixed at import
    saved = report.__defaults__ if report else None
    if report:
        report.__defaults__ = (out,)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
    finally:
        if report:
            report.__defaults__ = saved
    return code, out.getvalue(), err.getvalue()


def fetch(tool, src, to, eid):
    """What `host.py fetch` does, from a folder instead of a web address."""
    said = []
    found = tool.collect(tool.folder_source(src), eid, say=said.append)
    tool.store(found, to, "a host", say=said.append)
    return said


class Case(unittest.TestCase):
    CHECKERS = ()

    def setUp(self):
        cm = floor_raised(*self.CHECKERS)
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def tmp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return d.name
