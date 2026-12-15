"""Tests for the proposed signer guards: A1, A4, A7, T4, T5.

Run from the top folder:  python3 -m unittest proposals.signer_guards.test_fix -v
Needs coincurve, as the signer does. Without it every test but T4 is skipped.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from helpers import BOX, Case, box, fix, patching, run   # noqa: E402

FIX = fix("signer_guards")
try:
    import signer as old_signer                          # the shipped signer
    NEW = patching.load([FIX])["signer"]
except ModuleNotFoundError:
    old_signer = NEW = None


class Desk:
    """One author's folders, and the signer run as its command line."""

    def __init__(self, case, tool):
        self.root = case.tmp()
        self.tool = tool
        self.home, self.ledger = os.path.join(self.root, "me"), os.path.join(self.root, "myledger")
        assert self.run("keygen", "k")[0] == 0

    def run(self, *argv):
        return run(self.tool.main, "--home", self.home, "--ledger", self.ledger, *argv)

    def file(self, name, data):
        path = os.path.join(self.root, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def entries(self):
        folder = os.path.join(self.ledger, "entries")
        return sorted(os.listdir(folder)) if os.path.isdir(folder) else []

    def state(self):
        return os.path.join(self.home, "k", "state.json")


@unittest.skipIf(NEW is None, "needs coincurve")
class Guards(Case):
    LONG = b"a file that is long enough to be signed as a public entry\n"

    def test_FIXED_T5_signing_the_same_file_again_stops(self):
        old, new = Desk(self, old_signer), Desk(self, NEW)
        for d in (old, new):
            self.assertEqual(d.run("sign", "k", d.file("f", self.LONG))[0], 0)
        self.assertEqual(old.run("sign", "k", os.path.join(old.root, "f"))[0], 0)
        self.assertEqual(len(old.entries()), 2)                                   # the trap: two entries
        code, _, err = new.run("sign", "k", os.path.join(new.root, "f"))
        self.assertEqual((code, len(new.entries())), (1, 1))
        self.assertIn("already signed this exact file, as entry " + new.entries()[0][:64], err)
        self.assertEqual(new.run("sign", "k", os.path.join(new.root, "f"), "--again")[0], 0)
        self.assertEqual(len(new.entries()), 2)

    def test_FIXED_T5_a_sealed_entry_counts_as_signed_too(self):
        d = Desk(self, NEW)
        self.assertEqual(d.run("sign", "k", d.file("f", self.LONG), "--sealed")[0], 0)
        self.assertEqual(d.run("sign", "k", os.path.join(d.root, "f"))[0], 1)

    def test_FIXED_T5_a_retired_key_no_longer_signs(self):
        old, new = Desk(self, old_signer), Desk(self, NEW)
        for d in (old, new):
            self.assertEqual(d.run("retire", "k")[0], 0)
        self.assertEqual(old.run("sign", "k", old.file("f", self.LONG))[0], 0)    # the trap
        code, _, err = new.run("sign", "k", new.file("f", self.LONG))
        self.assertEqual((code, len(new.entries())), (1, 1))
        self.assertIn("has signed its retirement", err)
        self.assertEqual(new.run("retire", "k")[0], 1)

    def test_FIXED_A7_a_missing_state_file_says_what_to_write(self):
        d = Desk(self, NEW)
        self.assertEqual(d.run("sign", "k", d.file("f", self.LONG))[0], 0)
        first = d.entries()[0][:64]
        os.remove(d.state())
        code, _, err = d.run("sign", "k", d.file("g", self.LONG + b"2"))
        self.assertEqual((code, len(d.entries())), (1, 1))
        self.assertIn("state.json is missing", err)
        self.assertIn('{"last_id": "<64 hex characters>"}', err)
        with open(d.state(), "w") as f:                                           # what the message says to do
            json.dump({"last_id": first}, f)
        self.assertEqual(d.run("sign", "k", os.path.join(d.root, "g"))[0], 0)
        rep = box.check_ledger(d.ledger)
        self.assertEqual(rep["summary"]["invalid"], 0)
        self.assertFalse(any("fork" in f for r in rep["entries"] for f in r["flags"]))

    def test_FIXED_A4_a_short_file_is_not_signed_as_a_public_entry(self):
        old, new = Desk(self, old_signer), Desk(self, NEW)
        self.assertEqual(old.run("sign", "k", old.file("f", b"yes"))[0], 0)       # the break starts here
        guess = box.sha256(b"yes").hex()
        with open(os.path.join(old.ledger, "entries", old.entries()[0])) as f:
            self.assertEqual(json.load(f)["content_fp"], guess)                   # anyone can match the guess
        code, _, err = new.run("sign", "k", new.file("f", b"yes"))
        self.assertEqual((code, new.entries()), (1, []))
        self.assertIn("3 bytes", err)
        self.assertEqual(new.run("sign", "k", os.path.join(new.root, "f"), "--sealed")[0], 0)
        self.assertEqual(new.entries(), [])                                       # sealed: nothing public
        self.assertEqual(new.run("sign", "k", os.path.join(new.root, "f"), "--short", "--again")[0], 0)

    def test_FIXED_A1_a_public_sign_says_it_has_no_date_yet(self):
        d = Desk(self, NEW)
        self.assertIn("PUBLIC, AND NO DATE YET", d.run("sign", "k", d.file("f", self.LONG))[1])
        self.assertNotIn("PUBLIC, AND NO DATE YET", d.run("sign", "k", d.file("g", self.LONG + b"2"), "--sealed")[1])

    def test_SAME_the_two_signers_make_the_same_entry(self):
        secret, nonce, aux = bytes(range(1, 33)), bytes(32), bytes(32)
        a = old_signer.make_entry(secret, self.LONG, None, [], nonce=nonce, aux=aux)
        b = NEW.make_entry(secret, self.LONG, None, [], nonce=nonce, aux=aux)
        self.assertEqual(a, b)
        box.verify_entry(b)


class WithoutCoincurve(unittest.TestCase):

    def signer(self, src, *argv):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "signer.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write(src)
            code = ("import sys, runpy; sys.modules['coincurve'] = None; sys.path.insert(0, %r); "
                    "sys.argv = ['signer.py'] + %r; runpy.run_path(%r, run_name='__main__')" % (BOX, list(argv), path))
            return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=d)

    def test_FIXED_T4_the_signer_prints_its_help_without_coincurve(self):
        with open(os.path.join(BOX, "signer.py"), encoding="utf-8") as f:
            shipped = f.read()
        p = self.signer(shipped, "--help")
        self.assertNotEqual(p.returncode, 0)                                      # the trap
        self.assertIn("coincurve", p.stderr)
        p = self.signer(patching.source("signer", [FIX]), "--help")
        self.assertEqual(p.returncode, 0)
        self.assertIn("usage:", p.stdout)
        p = self.signer(patching.source("signer", [FIX]), "keygen", "k")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("needs the coincurve library", p.stderr)
        self.assertNotIn("Traceback", p.stderr)
