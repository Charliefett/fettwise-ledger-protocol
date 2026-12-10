"""core.py and v0.2/checker.py must give the same verdict on every input.

core.py is the part of the checker that says "this key signed this
fingerprint", cut out into one file. This test runs both on the same input
and fails on any difference: valid or refused, the stage it was refused at,
and for a valid entry the stamp digest.

Nothing in v0.2/ is changed: that folder is the signed release file.

Run from the top folder:   python3 -m unittest core.test_core -v
Standard library only.
"""
import contextlib
import copy
import csv
import glob
import io
import json
import os
import random
import sys
import tempfile
import unittest

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, "v0.2"))

import checker                      # noqa: E402  the full checker, as shipped
from core import core as one        # noqa: E402  the core in one file

FIRST = "4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe"
FIRST_CONTENT = "f94320b024809b24212b9cec5d3841fb787eee6fb54f0966706c95d6459786bf"
JUNK = [None, 0, 1, -1, True, False, 1.5, "", "00", "zz", [], {}, [[]], {"a": 1},
        "0" * 64, "f" * 64, "0" * 128]


def by_checker(obj):
    try:
        e = checker.parse_entry(obj)
    except checker.Bad:
        return "refused at parse"
    try:
        checker.verify_entry(e)
    except checker.Bad as exc:
        return "refused: " + str(exc)
    return "valid " + checker.stamp_digest(e["id"], e["sig"]).hex()


def by_core(obj):
    try:
        e = one.parse(obj)
    except one.Bad:
        return "refused at parse"
    try:
        one.verify(e)
    except one.Bad as exc:
        return "refused: " + str(exc)
    return "valid " + one.stamp_digest(e).hex()


def flip(c):
    return "0" if c != "0" else "1"


class SameVerdict(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = sorted(glob.glob(os.path.join(TOP, "**", "entries", "*.json"), recursive=True))
        cls.bases = []
        for p in cls.files:
            with open(p) as f:
                cls.bases.append(json.load(f))

    def same(self, obj, note=""):
        a, b = by_checker(copy.deepcopy(obj)), by_core(copy.deepcopy(obj))
        self.assertEqual(a, b, f"checker and core disagree ({note})")
        return a

    def test_official_signature_vectors(self):
        n = 0
        with open(os.path.join(TOP, "v0.2", "tests", "vectors", "bip340-test-vectors.csv")) as f:
            for row in csv.DictReader(f):
                want = row["verification result"] == "TRUE"
                pk, msg, sig = (bytes.fromhex(row[k]) for k in ("public key", "message", "signature"))
                self.assertEqual(one.schnorr_verify(msg, pk, sig), want, "vector " + row["index"])
                self.assertEqual(checker.schnorr_verify(msg, pk, sig), want, "vector " + row["index"])
                n += 1
        self.assertGreaterEqual(n, 15)

    def test_the_entry_files_in_this_repository_are_valid_in_both(self):
        self.assertGreaterEqual(len(self.files), 4)
        for p, obj in zip(self.files, self.bases):
            self.assertTrue(self.same(obj, p).startswith("valid"), p)
            self.assertEqual(one.parse(one.load(p)), checker.parse_entry(checker.load_json(p)), p)

    def test_the_first_entry_names_its_proof_file_and_its_content(self):
        e = one.parse(one.load(os.path.join(TOP, "ledger", "entries", FIRST + ".json")))
        one.verify(e)
        self.assertTrue(os.path.isfile(os.path.join(TOP, "ledger", "proofs", one.stamp_digest(e).hex() + ".ots")))
        self.assertEqual(e["content_fp"].hex(), FIRST_CONTENT)

    def test_every_one_character_change_to_every_hex_field(self):
        n = valid = 0
        for base in self.bases:
            fields = [(k, None) for k in ("nonce", "content_fp", "pubkey", "id", "sig", "prev")
                      if isinstance(base.get(k), str)]
            fields += [("built_on", j) for j in range(len(base["built_on"]))]
            if "not_before" in base:
                fields.append(("not_before", "block"))
            for key, sub in fields:
                val = base[key] if sub is None else base[key][sub]
                for i in range(len(val)):
                    m = copy.deepcopy(base)
                    changed = val[:i] + flip(val[i]) + val[i + 1:]
                    if sub is None:
                        m[key] = changed
                    else:
                        m[key][sub] = changed
                    valid += self.same(m, f"{key} {sub} character {i}").startswith("valid")
                    n += 1
        self.assertGreaterEqual(n, 4 * 384)
        self.assertEqual(valid, 0, "a changed entry was accepted")

    def test_broken_shapes(self):
        rng = random.Random(20261210)
        n = 0
        for base in self.bases:
            some = base["id"]
            cases = []
            for key in ("nonce", "content_fp", "pubkey", "id", "sig", "prev"):
                val = base.get(key)
                if isinstance(val, str):
                    cases += [(key, bad) for bad in (val.upper(), val[:-1], val + "0", val[:-2],
                                                     " " + val, val + "\n", "0x" + val[2:])]
            for key in list(base) + ["extra", "not_before", "V", "ID"]:
                m = copy.deepcopy(base)
                m.pop(key, None)
                self.same(m, "removed " + key)
                n += 1
                cases += [(key, junk) for junk in JUNK]
            cases += [("v", v) for v in ("0.3", "0.1", "0.2 ", 0.2, "v0.2", 2, None)]
            cases += [("built_on", bo) for bo in (
                [some, some], [some] * 257, [some] * 256, [base["nonce"], some], some, {"0": some},
                [some, None], [[some]], base["built_on"] + [some], base["built_on"][::-1],
                base["built_on"][:-1])]
            cases += [("not_before", nb) for nb in (
                None, {}, {"height": 1}, {"block": some}, {"height": 1, "block": some},
                {"height": 1, "block": some, "x": 1}, {"height": -1, "block": some},
                {"height": 2**32, "block": some}, {"height": 2**32 - 1, "block": some},
                {"height": True, "block": some}, {"height": 1.0, "block": some},
                {"height": "1", "block": some}, {"height": 1, "block": some.upper()},
                {"height": 1, "block": some[:-2]}, [1, some], "x", 5)]
            other = rng.choice(self.bases)
            cases += [(key, copy.deepcopy(other[key]))
                      for key in ("sig", "id", "pubkey", "nonce", "content_fp", "prev", "built_on")]
            for key, value in cases:
                m = copy.deepcopy(base)
                m[key] = value
                self.same(m, f"{key} = {value!r}"[:80])
                n += 1
            if "not_before" in base:
                m = copy.deepcopy(base)
                m["not_before"]["height"] += 1
                self.assertFalse(self.same(m, "not_before height + 1").startswith("valid"))
                m = copy.deepcopy(base)
                del m["not_before"]
                self.assertFalse(self.same(m, "not_before removed").startswith("valid"))
                n += 2
        self.assertGreaterEqual(n, 4 * 200)

    def test_random_objects(self):
        rng = random.Random(979410)
        keys = sorted(one.KEYS | {"not_before", "zz"})
        for i in range(2000):
            pick = rng.choice([None, 1, "x", [], {}, [1, 2],
                               {k: rng.choice(JUNK) for k in rng.sample(keys, rng.randint(0, 10))}])
            self.assertFalse(self.same(pick, f"random object {i}").startswith("valid"))

    def test_broken_files(self):
        good = json.dumps(self.bases[0])
        cap = checker.MAX_FILE_BYTES
        self.assertEqual(cap, one.MAX_FILE_BYTES)
        raw = {
            "good": (good.encode(), True),
            "trailing new line": (good.encode() + b"\n", True),
            "exactly at the size limit": (good.encode() + b" " * (cap - len(good.encode())), True),
            "duplicate key last": ((good[:-1] + ', "sig": "' + "0" * 128 + '"}').encode(), False),
            "duplicate key first": (('{"id": "' + "0" * 64 + '", ' + good[1:]).encode(), False),
            "byte-order mark": (b"\xef\xbb\xbf" + good.encode(), False),
            "utf-16": (good.encode("utf-16"), False),
            "not utf-8": (good.encode() + b"\xff", False),
            "trailing junk": (good.encode() + b" x", False),
            "empty": (b"", False),
            "a list": (b"[" + good.encode() + b"]", False),
            "nested too deep": (b"[" * 100000 + b"]" * 100000, False),
            "one byte over the size limit": (good.encode() + b" " * (cap + 1 - len(good.encode())), False),
            "NaN": (good.replace('"v": "0.2"', '"v": NaN').encode(), False),
            "a very long number": (good.replace('"v": "0.2"', '"v": ' + "9" * 5000).encode(), False),
        }
        self.assertIn('"v": "0.2"', good)
        with tempfile.TemporaryDirectory() as tmp:
            paths = {}
            for name, (data, _) in raw.items():
                paths[name] = os.path.join(tmp, name.replace(" ", "_") + ".json")
                with open(paths[name], "wb") as f:
                    f.write(data)
            link = os.path.join(tmp, "link.json")
            os.symlink(paths["good"], link)
            paths.update({"a link to a good file": link, "a folder": tmp,
                          "a missing file": os.path.join(tmp, "none.json")})
            for name, p in paths.items():
                want = raw.get(name, (None, False))[1]
                got = []
                for mod, load, parse, verify in (
                        (checker, checker.load_json, checker.parse_entry, checker.verify_entry),
                        (one, one.load, one.parse, one.verify)):
                    try:
                        verify(parse(load(p)))
                        got.append(True)
                    except mod.Bad:
                        got.append(False)
                self.assertEqual(got, [want, want], name)

    def test_the_command_line(self):
        entry = os.path.join(TOP, "ledger", "entries", FIRST + ".json")
        content = os.path.join(TOP, "ledger", "content", FIRST_CONTENT)

        def run(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = one.main(["core.py", *args])
            return code, out.getvalue() + err.getvalue()

        code, text = run(entry)
        self.assertEqual(code, 0)
        self.assertIn("valid: the id matches the fields and the signature holds", text)
        self.assertIn("id           " + FIRST, text)
        code, text = run(entry, content)
        self.assertEqual(code, 0)
        self.assertIn("match: this file is the content the entry points to", text)
        code, text = run(entry, entry)
        self.assertEqual(code, 1)
        self.assertIn("NO MATCH", text)
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.json")
            with open(entry) as f:
                obj = json.load(f)
            obj["content_fp"] = "0" * 64
            with open(bad, "w") as f:
                json.dump(obj, f)
            code, text = run(bad)
            self.assertEqual(code, 1)
            self.assertIn("INVALID: id does not match the fields", text)
        self.assertEqual(run()[0], 2)


if __name__ == "__main__":
    unittest.main()
