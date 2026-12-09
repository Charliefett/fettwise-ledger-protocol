"""Tests for the Fettwise box, working construction v0.2.

Run from the box folder:   python3 -m unittest discover -s tests -v

Each attack test names the row of the v0.2 hole table or threat model it
exercises. A test named KNOWN_OPEN records a hole that is still open: it
passes when the hole behaves as documented, so nobody mistakes it for closed.
"""
import csv
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import checker as box          # noqa: E402
import signer                  # noqa: E402
import build_test_ledger       # noqa: E402
from coincurve import PrivateKey, PublicKeyXOnly   # noqa: E402


class Ledger:
    """A scratch ledger folder for one test."""

    def __init__(self, case):
        self._tmp = tempfile.TemporaryDirectory()
        case.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        os.makedirs(os.path.join(self.dir, "entries"))
        self.anchors = {}

    def put(self, entry, height=None, name=None):
        name = name or entry["id"].hex() + ".json"
        with open(os.path.join(self.dir, "entries", name), "w") as f:
            json.dump(box.entry_to_json(entry), f)
        if height is not None:
            self.anchor(box.stamp_digest(entry["id"], entry["sig"]), height)
        return entry

    def put_raw(self, name, obj):
        with open(os.path.join(self.dir, "entries", name), "w") as f:
            json.dump(obj, f)

    def anchor(self, digest, height):
        self.anchors[digest.hex()] = height

    def check(self):
        with open(os.path.join(self.dir, "anchors.test.json"), "w") as f:
            json.dump({"source": "SIMULATED by a unit test", "anchors": self.anchors}, f)
        rep = box.check_ledger(self.dir)
        return rep, {r["file"]: r for r in rep["entries"]}


def row_of(rows, entry):
    return rows[entry["id"].hex() + ".json"]


class Bip340(unittest.TestCase):
    """The signature check itself, against the official vectors and libsecp256k1."""

    def test_official_vectors(self):
        path = os.path.join(HERE, "vectors", "bip340-test-vectors.csv")
        with open(path, newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertGreaterEqual(len(rows), 15)
        signed = 0
        for r in rows:
            pub, msg = bytes.fromhex(r["public key"]), bytes.fromhex(r["message"])
            sig = bytes.fromhex(r["signature"])
            want = r["verification result"] == "TRUE"
            self.assertEqual(box.schnorr_verify(msg, pub, sig), want, f"vector {r['index']}: {r['comment']}")
            if r["secret key"] and len(msg) == 32:
                key = PrivateKey(bytes.fromhex(r["secret key"]))
                self.assertEqual(key.public_key_xonly.format(), pub)
                self.assertEqual(key.sign_schnorr(msg, bytes.fromhex(r["aux_rand"])), sig)
                signed += 1
        self.assertGreaterEqual(signed, 4)

    def test_agrees_with_libsecp256k1_on_random_and_corrupted_signatures(self):
        for i in range(40):
            secret = signer.new_secret()
            pub = signer.pubkey_of(secret)
            msg = os.urandom(32)
            sig = PrivateKey(secret).sign_schnorr(msg, os.urandom(32))
            self.assertTrue(box.schnorr_verify(msg, pub, sig))
            bad = bytearray(sig)
            bad[os.urandom(1)[0] % 64] ^= 1 << (i % 8)
            for m, p, s in ((msg, pub, bytes(bad)), (os.urandom(32), pub, sig),
                            (msg, signer.pubkey_of(signer.new_secret()), sig)):
                try:
                    lib = PublicKeyXOnly(p).verify(s, m)
                except ValueError:
                    lib = False
                self.assertEqual(box.schnorr_verify(m, p, s), lib)
                self.assertFalse(lib)


class Format(unittest.TestCase):

    def setUp(self):
        self.secret = signer.new_secret()
        self.other = signer.make_entry(signer.new_secret(), b"other", None, [])
        self.e = signer.make_entry(self.secret, b"content", None, [self.other["id"]])

    def test_every_field_is_inside_the_id(self):
        e = self.e
        base = (e["nonce"], e["content_fp"], e["prev"], e["built_on"], e["pubkey"])
        self.assertEqual(box.entry_id(*base), e["id"])
        flip = lambda b: bytes([b[0] ^ 1]) + b[1:]
        changed = [
            (flip(e["nonce"]), e["content_fp"], e["prev"], e["built_on"], e["pubkey"]),
            (e["nonce"], flip(e["content_fp"]), e["prev"], e["built_on"], e["pubkey"]),
            (e["nonce"], e["content_fp"], bytes(32), e["built_on"], e["pubkey"]),
            (e["nonce"], e["content_fp"], e["prev"], [], e["pubkey"]),
            (e["nonce"], e["content_fp"], e["prev"], e["built_on"] + [bytes(32)], e["pubkey"]),
            (e["nonce"], e["content_fp"], e["prev"], e["built_on"], flip(e["pubkey"])),
        ]
        ids = {box.entry_id(*c) for c in changed}
        self.assertEqual(len(ids), len(changed))
        self.assertNotIn(e["id"], ids)

    def test_built_on_order_is_signed_and_repeats_are_refused(self):
        a, b = bytes([1]) * 32, bytes([2]) * 32
        e = self.e
        self.assertNotEqual(box.entry_id(e["nonce"], e["content_fp"], None, [a, b], e["pubkey"]),
                            box.entry_id(e["nonce"], e["content_fp"], None, [b, a], e["pubkey"]))
        with self.assertRaises(box.Bad):
            box.entry_id(e["nonce"], e["content_fp"], None, [a, a], e["pubkey"])

    def test_an_entry_can_never_be_read_as_a_stamp(self):
        # Even if an author picks a nonce that starts with the stamp label.
        e = self.e
        self.assertEqual(len(box.stamp_preimage(e["id"], e["sig"])), 116)
        for n in range(0, 6):
            for prev in (None, bytes(32)):
                pre = box.entry_preimage(box.STAMP_LABEL + bytes(12), e["content_fp"], prev,
                                         [bytes([i + 1]) * 32 for i in range(n)], e["pubkey"])
                self.assertNotEqual(len(pre), 116)
                self.assertTrue(pre.startswith(box.ENTRY_LABEL))

    def test_strict_entry_files(self):
        good = box.entry_to_json(self.e)
        box.verify_entry(box.parse_entry(good))
        for mutate in (
            lambda o: o.update(sig=o["sig"].upper()),
            lambda o: o.update(extra="x"),
            lambda o: o.pop("nonce"),
            lambda o: o.update(v="0.1"),
            lambda o: o.update(built_on="none"),
            lambda o: o.update(id=o["id"][:-2]),
            lambda o: o.update(prev=""),
        ):
            o = dict(good)
            mutate(o)
            with self.assertRaises(box.Bad):
                box.parse_entry(o)

    def test_content_fingerprint_is_plain_sha256_of_the_content(self):
        import hashlib
        self.assertEqual(self.e["content_fp"], hashlib.sha256(b"content").digest())


class Attacks(unittest.TestCase):

    def setUp(self):
        self.alice, self.bob, self.mallory = (signer.new_secret() for _ in range(3))

    # --- v0.2 hole table, row 1
    def test_prestamp_forgery_gets_no_old_date(self):
        """Mallory stamps an unsigned entry in Alice's name, then signs it after the key leaks."""
        led = Ledger(self)
        nonce, fp, pub = os.urandom(32), box.sha256(b"backdated claim"), signer.pubkey_of(self.alice)
        eid = box.entry_id(nonce, fp, None, [], pub)
        # Everything Mallory can stamp at height 5 without the private key:
        for early in (eid, box.sha256(eid), box.sha256(box.STAMP_LABEL + eid),
                      box.sha256(box.STAMP_LABEL + eid + bytes(64))):
            led.anchor(early, 5)
        # Height 50: the key leaks and Mallory signs the very same entry.
        forged = signer.make_entry(self.alice, b"backdated claim", None, [], nonce=nonce)
        self.assertEqual(forged["id"], eid)
        led.put(forged)
        rep, rows = led.check()
        r = row_of(rows, forged)
        self.assertEqual(r["status"], "valid")       # the signature is real
        self.assertIsNone(r["anchor"])               # but it inherits no old date
        self.assertFalse(r["counts"])

    # --- hole table, row 2
    def test_seal_cannot_be_claimed_by_another_key(self):
        led = Ledger(self)
        sealed = signer.make_entry(self.alice, b"the sealed idea", None, [])
        seal_digest = box.stamp_digest(sealed["id"], sealed["sig"])
        led.anchor(seal_digest, 10)                  # only the digest is public
        # Mallory learns the idea later and posts it under her own key.
        steal = signer.make_entry(self.mallory, b"the sealed idea", None, [])
        self.assertNotEqual(box.stamp_digest(steal["id"], steal["sig"]), seal_digest)
        led.put(steal, height=30)
        rep, rows = led.check()
        self.assertEqual(row_of(rows, steal)["anchor"], 30)
        self.assertEqual([s["anchor"] for s in rep["seals"]], [10])
        # Alice reveals: her entry takes the seal's date and wins priority.
        led.put(sealed)
        rep, rows = led.check()
        self.assertEqual(row_of(rows, sealed)["anchor"], 10)
        self.assertEqual(rep["seals"], [])
        self.assertEqual(rep["priority"][0]["first"], sealed["id"].hex())

    # --- hole table, row 3
    def test_low_entropy_seal_cannot_be_confirmed_by_guessing(self):
        """A later entry's prev link shows the sealed id. The nonce is what blocks the guess."""
        pub = signer.pubkey_of(self.alice)
        sealed = signer.make_entry(self.alice, b"yes", None, [])
        visible_id = sealed["id"]                    # published via the next entry's prev
        guesses = [box.entry_id(bytes(32), box.sha256(g), None, [], pub) for g in (b"yes", b"no")]
        self.assertNotIn(visible_id, guesses)
        # Why the nonce is needed: the same entry with a known nonce IS confirmed by guessing.
        weak = signer.make_entry(self.alice, b"yes", None, [], nonce=bytes(32))
        self.assertIn(weak["id"], guesses)
        # And knowing the id still does not give the stamp digest: that needs the signature.
        fake_sig = PrivateKey(self.mallory).sign_schnorr(visible_id, os.urandom(32))
        self.assertNotEqual(box.stamp_digest(visible_id, fake_sig),
                            box.stamp_digest(visible_id, sealed["sig"]))

    # --- hole table, row 4
    def test_second_signature_for_one_id_does_not_inherit_the_anchor(self):
        led = Ledger(self)
        e = signer.make_entry(self.alice, b"idea", None, [])
        led.anchor(box.stamp_digest(e["id"], e["sig"]), 7)
        resigned = dict(e, sig=PrivateKey(self.alice).sign_schnorr(e["id"], os.urandom(32)))
        self.assertNotEqual(resigned["sig"], e["sig"])
        box.verify_entry(resigned)                   # both signatures are valid
        led.put(resigned)
        rep, rows = led.check()
        self.assertIsNone(row_of(rows, resigned)["anchor"])
        self.assertEqual([s["anchor"] for s in rep["seals"]], [7])
        # With both copies shown, the stamped one is the entry and the other is only a copy.
        led.put(e, name="original.json")
        rep, rows = led.check()
        self.assertEqual((rows["original.json"]["status"], rows["original.json"]["anchor"]), ("valid", 7))
        self.assertEqual(row_of(rows, resigned)["status"], "duplicate")
        self.assertEqual(rep["summary"]["count"], 1)

    # --- hole table, row 5
    def test_KNOWN_OPEN_thief_before_retirement_still_counts(self):
        """Open gap 16. A stamp made with a stolen key before the retirement is accepted."""
        led = Ledger(self)
        a1 = led.put(signer.make_entry(self.alice, b"alice's own", None, []), height=1)
        theft = led.put(signer.make_entry(self.alice, b"thief's entry", a1["id"], []), height=4)
        led.put(signer.make_retirement(self.alice, a1["id"]), height=6)
        rep, rows = led.check()
        self.assertTrue(row_of(rows, theft)["counts"])
        self.assertTrue(any("fork" in f for f in row_of(rows, theft)["flags"]))   # the only trace

    def test_stamp_after_retirement_does_not_count(self):
        led = Ledger(self)
        a1 = led.put(signer.make_entry(self.alice, b"alice's own", None, []), height=1)
        ret = led.put(signer.make_retirement(self.alice, a1["id"]), height=6)
        late = led.put(signer.make_entry(self.alice, b"thief's entry", ret["id"], []), height=9)
        unstamped = led.put(signer.make_entry(self.alice, b"thief, unstamped", late["id"], []))
        rep, rows = led.check()
        self.assertEqual(rep["retired_keys"], {signer.pubkey_of(self.alice).hex(): 6})
        self.assertTrue(row_of(rows, a1)["counts"])
        self.assertTrue(row_of(rows, ret)["counts"])
        self.assertFalse(row_of(rows, late)["counts"])
        self.assertFalse(row_of(rows, unstamped)["counts"])
        self.assertEqual(rep["summary"]["do_not_count"], 1)

    def test_unanchored_retirement_has_no_effect(self):
        led = Ledger(self)
        a1 = led.put(signer.make_entry(self.alice, b"one", None, []), height=1)
        ret = led.put(signer.make_retirement(self.alice, a1["id"]))
        a2 = led.put(signer.make_entry(self.alice, b"two", ret["id"], []), height=5)
        rep, rows = led.check()
        self.assertEqual(rep["retired_keys"], {})
        self.assertTrue(row_of(rows, a2)["counts"])

    def test_one_key_cannot_retire_another(self):
        led = Ledger(self)
        a1 = led.put(signer.make_entry(self.alice, b"one", None, []), height=1)
        statement = box.retire_statement(signer.pubkey_of(self.alice))
        led.put(signer.make_entry(self.mallory, statement, None, []), height=2)
        a2 = led.put(signer.make_entry(self.alice, b"two", a1["id"], []), height=3)
        rep, rows = led.check()
        self.assertEqual(rep["retired_keys"], {})
        self.assertTrue(row_of(rows, a2)["counts"])

    # --- threat model: forging authorship, rewriting history
    def test_tampered_fields_are_rejected(self):
        led = Ledger(self)
        e = signer.make_entry(self.alice, b"original", None, [])
        swapped = dict(e, content_fp=box.sha256(b"rewritten"))
        led.put(swapped, name="swapped.json")
        reid = dict(swapped, id=box.entry_id(swapped["nonce"], swapped["content_fp"], None, [], swapped["pubkey"]))
        led.put(reid, name="reid.json")
        rep, rows = led.check()
        self.assertEqual(rows["swapped.json"]["reasons"], ["id does not match the fields"])
        self.assertEqual(rows["reid.json"]["reasons"], ["signature does not verify"])
        self.assertEqual(rep["summary"]["invalid"], 2)

    def test_entry_in_alices_name_signed_by_another_key_is_rejected(self):
        led = Ledger(self)
        pub = signer.pubkey_of(self.alice)
        nonce, fp = os.urandom(32), box.sha256(b"not hers")
        eid = box.entry_id(nonce, fp, None, [], pub)
        forged = {"nonce": nonce, "content_fp": fp, "prev": None, "built_on": [], "pubkey": pub,
                  "id": eid, "sig": PrivateKey(self.mallory).sign_schnorr(eid, os.urandom(32))}
        led.put(forged, height=3)
        rep, rows = led.check()
        self.assertEqual(row_of(rows, forged)["reasons"], ["signature does not verify"])

    # --- construction: direction of links
    def test_built_on_must_be_anchored_earlier(self):
        led = Ledger(self)
        later = led.put(signer.make_entry(self.bob, b"later work", None, []), height=9)
        never = led.put(signer.make_entry(self.bob, b"unstamped work", later["id"], []))
        back = led.put(signer.make_entry(self.alice, b"claims to build on the future", None, [later["id"]]), height=5)
        air = led.put(signer.make_entry(self.mallory, b"builds on the unstamped", None, [never["id"]]), height=5)
        fine = led.put(signer.make_entry(self.alice, b"honest", back["id"], [later["id"]]), height=12)
        rep, rows = led.check()
        self.assertEqual(row_of(rows, back)["status"], "invalid")
        self.assertEqual(row_of(rows, air)["status"], "invalid")
        self.assertEqual(row_of(rows, fine)["status"], "valid")
        self.assertTrue(any("invalid" in f for f in row_of(rows, fine)["flags"]))   # its prev is invalid

    def test_previous_entry_must_be_the_same_key_and_not_later(self):
        led = Ledger(self)
        b1 = led.put(signer.make_entry(self.bob, b"bob", None, []), height=1)
        graft = led.put(signer.make_entry(self.alice, b"alice on bob's chain", b1["id"], []), height=2)
        a_late = led.put(signer.make_entry(self.mallory, b"m1", None, []), height=8)
        a_early = led.put(signer.make_entry(self.mallory, b"m2", a_late["id"], []), height=3)
        rep, rows = led.check()
        self.assertEqual(row_of(rows, graft)["reasons"], ["previous entry belongs to another key"])
        self.assertEqual(row_of(rows, a_early)["reasons"], ["previous entry is anchored later than this one"])

    # --- threat model: rewriting history
    def test_fork_and_removed_entry_are_visible(self):
        led = Ledger(self)
        a1 = led.put(signer.make_entry(self.alice, b"1", None, []), height=1)
        a2 = led.put(signer.make_entry(self.alice, b"2", a1["id"], []), height=2)
        a3 = led.put(signer.make_entry(self.alice, b"3", a2["id"], []), height=3)
        alt = led.put(signer.make_entry(self.alice, b"2, rewritten", a1["id"], []), height=4)
        rep, rows = led.check()
        for e in (a2, alt):
            self.assertTrue(any("fork" in f for f in row_of(rows, e)["flags"]))
        os.remove(os.path.join(led.dir, "entries", a2["id"].hex() + ".json"))
        rep, rows = led.check()
        self.assertTrue(any("chain gap" in f for f in row_of(rows, a3)["flags"]))

    # --- threat model: copying a revealed idea; near-simultaneous anchors
    def test_copy_loses_priority_and_same_block_is_a_tie(self):
        led = Ledger(self)
        first = led.put(signer.make_entry(self.alice, b"the idea", None, []), height=10)
        copy = led.put(signer.make_entry(self.mallory, b"the idea", None, []), height=11)
        rep, rows = led.check()
        self.assertEqual(rep["priority"][0]["first"], first["id"].hex())
        led.put(signer.make_entry(self.bob, b"the idea", None, []), height=10)
        rep, rows = led.check()
        self.assertIsNone(rep["priority"][0]["first"])                # KNOWN OPEN: gap 20
        self.assertEqual(len(rep["priority"][0]["tie"]), 2)
        self.assertNotIn(copy["id"].hex(), rep["priority"][0]["tie"])

    def test_same_block_built_on_is_flagged_not_rejected(self):
        """KNOWN OPEN gap 20: two stamps in one block have no order."""
        led = Ledger(self)
        a = led.put(signer.make_entry(self.alice, b"a", None, []), height=10)
        b = led.put(signer.make_entry(self.alice, b"b", a["id"], [a["id"]]), height=10)
        rep, rows = led.check()
        self.assertEqual(row_of(rows, b)["status"], "valid")
        self.assertTrue(any("open gap 20" in f for f in row_of(rows, b)["flags"]))

    # --- the checker reads files written by strangers
    def test_hostile_files_are_rejected_without_a_crash(self):
        led = Ledger(self)
        good = led.put(signer.make_entry(self.alice, b"good", None, []), height=1)
        d = os.path.join(led.dir, "entries")
        with open(os.path.join(d, "notjson.json"), "w") as f:
            f.write("{nope")
        with open(os.path.join(d, "deep.json"), "w") as f:
            f.write("[" * 100000 + "]" * 100000)
        with open(os.path.join(d, "huge.json"), "w") as f:
            f.write('{"v":"' + "a" * (box.MAX_FILE_BYTES + 10) + '"}')
        with open(os.path.join(d, "binary.json"), "wb") as f:
            f.write(os.urandom(500))
        with open(os.path.join(d, "dupkey.json"), "w") as f:
            # A second "sig" key. A lax JSON reader would keep the last one, which is valid.
            f.write('{"sig": "' + "00" * 64 + '", ' + json.dumps(box.entry_to_json(good))[1:])
        os.symlink(os.path.join(d, good["id"].hex() + ".json"), os.path.join(d, "link.json"))
        led.put_raw("list.json", [1, 2, 3])
        led.put_raw("many.json", dict(box.entry_to_json(good), built_on=["00" * 32] * 5000))
        rep, rows = led.check()
        self.assertEqual(row_of(rows, good)["status"], "valid")
        self.assertEqual(rows["dupkey.json"]["reasons"], ["key 'sig' appears twice"])
        self.assertEqual(rows["huge.json"]["reasons"], ["file too large"])
        self.assertEqual(rep["summary"]["invalid"], 8)
        self.assertEqual(rep["summary"]["count"], 1)

    def test_bad_anchor_file_is_refused(self):
        for anchors in ({"00" * 32: True}, {"00" * 32: -1}, {"00" * 32: 1.5}, {"zz": 1}, {"AB" * 32: 1}):
            led = Ledger(self)
            led.anchors = anchors
            with self.assertRaises(box.Bad):
                led.check()


class WholeBox(unittest.TestCase):
    """The shipped builder and both command-line tools, end to end."""

    def test_built_ledger_checks_clean_and_the_tools_agree(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "tl")
        ledger = build_test_ledger.build(root)
        rep = box.check_ledger(ledger)
        self.assertEqual(rep["summary"], {"files": 9, "count": 8, "unanchored": 1, "do_not_count": 0,
                                          "duplicate": 0, "invalid": 0, "seals": 1})
        with open(os.path.join(root, "labels.json")) as f:
            ids = json.load(f)["ids"]
        rows = {r["id"]: r for r in rep["entries"]}
        self.assertEqual(rows[ids["C1"]]["anchor"], 4)                 # revealed, kept its seal date
        self.assertNotIn(ids["C2"], rows)                              # still sealed
        self.assertTrue(any("chain gap" in f for f in rows[ids["C3"]]["flags"]))
        self.assertEqual(rep["priority"][0]["first"], ids["B2"])       # dave's copy came later
        self.assertTrue(rows[ids["A3-retire"]].get("retires"))

        run = lambda *a: subprocess.run([sys.executable, *a], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run("checker.py", "ledger", ledger).returncode, 0)
        entry = os.path.join(ledger, "entries", ids["B2"] + ".json")
        self.assertEqual(run("checker.py", "entry", entry).returncode, 0)
        content = os.path.join(root, "author", "bob", "content")
        self.assertEqual(run("checker.py", "content", entry, os.path.join(content, "B2.txt")).returncode, 0)
        self.assertEqual(run("checker.py", "content", entry, os.path.join(content, "B1.txt")).returncode, 1)

        # A new entry through the signer CLI lands in the ledger and checks; then one forged file fails it.
        note = os.path.join(tmp.name, "note.txt")
        with open(note, "w") as f:
            f.write("a new entry")
        home = os.path.join(root, "author")
        r = run("signer.py", "--home", home, "--ledger", ledger, "sign", "dave", note, "--built-on", ids["B2"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("NOT STAMPED", r.stdout)
        self.assertEqual(box.check_ledger(ledger)["summary"]["invalid"], 0)
        with open(entry) as f:
            obj = json.load(f)
        obj["content_fp"] = "00" * 32
        with open(os.path.join(ledger, "entries", "forged.json"), "w") as f:
            json.dump(obj, f)
        self.assertEqual(run("checker.py", "ledger", ledger).returncode, 1)

    def test_checker_imports_nothing_outside_the_standard_library(self):
        import ast
        with open(os.path.join(ROOT, "checker.py")) as f:
            tree = ast.parse(f.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or "").split(".")[0])
        self.assertEqual(names, {"argparse", "hashlib", "json", "os", "sys", "time"})


if __name__ == "__main__":
    unittest.main()
