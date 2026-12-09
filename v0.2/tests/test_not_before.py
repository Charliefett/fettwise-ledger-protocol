"""The not-before block. Working construction v0.2.

Run from the box folder:   python3 -m unittest discover -s tests -v

An entry may name one Bitcoin block, by height and hash, inside what it
signs. A block hash cannot be known before the block exists, so the
signature is not older than that block. The anchor says "no later than".
This says "not before". Together they put the signature between two blocks.

Nothing here touches the internet. Made-up blocks are easy blocks, so the
tests that use them lower the checker's work floor for themselves and say
so. One test uses the real header of Bitcoin block 979155.
"""
import ast
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

import checker as box          # noqa: E402
import host                    # noqa: E402
import signer                  # noqa: E402
import stamper                 # noqa: E402
from test_box import Ledger    # noqa: E402
from test_first_post import read_folder   # noqa: E402
from test_stamper import (BLOCKS, FakeNet, REAL, REAL_HEADER, RealLedger, block, headers_json, leaf, lower_work_floor, mine,   # noqa: E402
                          pending_att, quiet, step)

NONCE = bytes(range(32))
BLOCK = bytes.fromhex("22" * 32)          # stands for a block hash where no header is needed


def entry(text="an entry", not_before=None):
    return signer.make_entry(signer.new_secret(), text.encode(), None, [], not_before=not_before)


def raw_hash(header):
    """A header's block hash as a block explorer shows it, with no work check."""
    return box.sha256(box.sha256(header))[::-1]


def report_text(rep):
    out = io.StringIO()
    box.print_report(rep, out=out)
    return out.getvalue()


# ------------------------------------------------------------------ the id

class TheId(unittest.TestCase):
    """The block is part of what is signed, and entries without one are untouched."""

    def setUp(self):
        self.pub = signer.pubkey_of(signer.new_secret())
        self.fp = box.sha256(b"content")
        # The id as SPEC.md section 2 writes it, built here by hand.
        self.old = b"fettwise/entry/v0.2\x00" + NONCE + self.fp + b"\x00" + bytes(4) + self.pub

    def test_an_entry_without_one_keeps_the_id_it_always_had(self):
        self.assertEqual(box.entry_id(NONCE, self.fp, None, [], self.pub),
                         hashlib.sha256(self.old).digest())
        # The two entries stamped for real before this field existed still check.
        seen = 0
        for folder in ("first-stamp", "first-post-rehearsal"):
            edir = os.path.join(ROOT, folder, "ledger", "entries")
            for name in os.listdir(edir):
                e = box.parse_entry(box.load_json(os.path.join(edir, name)))
                box.verify_entry(e)
                self.assertIsNone(e["not_before"])
                self.assertEqual(e["id"].hex() + ".json", name)
                seen += 1
        self.assertEqual(seen, 2)

    def test_the_block_is_inside_the_id(self):
        with_block = self.old + b"\x01" + (979155).to_bytes(4, "big") + BLOCK
        eid = box.entry_id(NONCE, self.fp, None, [], self.pub, (979155, BLOCK))
        self.assertEqual(eid, hashlib.sha256(with_block).digest())
        others = {box.entry_id(NONCE, self.fp, None, [], self.pub),
                  box.entry_id(NONCE, self.fp, None, [], self.pub, (979156, BLOCK)),
                  box.entry_id(NONCE, self.fp, None, [], self.pub, (979155, bytes(32)))}
        self.assertEqual(len(others | {eid}), 4)

    def test_changing_adding_or_removing_it_breaks_the_entry(self):
        signed = box.entry_to_json(entry("with a block", (600, BLOCK)))
        plain = box.entry_to_json(entry("without one"))
        self.assertNotIn("not_before", plain)
        changed = []
        for obj, nb in ((signed, None), (signed, {"height": 601, "block": BLOCK.hex()}),
                        (signed, {"height": 600, "block": "33" * 32}),
                        (plain, {"height": 600, "block": BLOCK.hex()})):
            obj = dict(obj)
            obj.pop("not_before", None)
            if nb is not None:
                obj["not_before"] = nb
            changed.append(obj)
        for obj in changed:
            with self.assertRaises(box.Bad) as caught:
                box.verify_entry(box.parse_entry(obj))
            self.assertIn("id does not match", str(caught.exception))
        box.verify_entry(box.parse_entry(signed))

    def test_only_one_shape_is_read(self):
        good = box.entry_to_json(entry("shape", (600, BLOCK)))
        h = BLOCK.hex()
        for bad in (None, [], "600", {}, {"height": 600}, {"block": h},
                    {"height": 600, "block": h, "time": 1},
                    {"height": True, "block": h}, {"height": 600.0, "block": h},
                    {"height": "600", "block": h}, {"height": -1, "block": h},
                    {"height": 2**32, "block": h}, {"height": 600, "block": h.upper().replace("2", "A")},
                    {"height": 600, "block": h[:-2]}, {"height": 600, "block": "zz" * 32},
                    {"height": 600, "block": None}):
            with self.assertRaises(box.Bad, msg=repr(bad)):
                box.parse_entry(dict(good, not_before=bad))
        for height in (0, 2**32 - 1):
            e = entry("edge", (height, BLOCK))
            back = box.parse_entry(json.loads(json.dumps(box.entry_to_json(e))))
            self.assertEqual(back, e)
            box.verify_entry(back)

    def test_the_signer_refuses_a_block_it_cannot_write(self):
        for bad in ((2**32, BLOCK), (-1, BLOCK), (True, BLOCK), (600, BLOCK[:31]), (600, BLOCK.hex()), (600,)):
            with self.assertRaises(box.Bad, msg=repr(bad)):
                entry("bad", bad)


# ----------------------------------------------------------- the time rule

class TimeRuleOnASimulatedLedger(unittest.TestCase):
    """Simulated heights: the rule itself, with no headers involved."""

    def test_the_anchor_must_be_after_the_block_the_entry_names(self):
        led = Ledger(self)
        after = led.put(entry("anchored one block later", (100, BLOCK)), 101)
        same = led.put(entry("anchored in the block it names", (100, BLOCK)), 100)
        before = led.put(entry("anchored before the block it names", (100, BLOCK)), 99)
        undated = led.put(entry("not anchored", (100, BLOCK)))
        plain = led.put(entry("names no block"), 99)
        rep, rows = led.check()

        row = rows[after["id"].hex() + ".json"]
        self.assertEqual((row["status"], row["counts"]), ("valid", True))
        self.assertEqual(row["not_before"], {"height": 100, "block": BLOCK.hex(), "status": "simulated"})
        for e in (same, before):
            row = rows[e["id"].hex() + ".json"]
            self.assertEqual((row["status"], row["counts"]), ("invalid", False))
            self.assertIn("not after its own not-before block 100", " ".join(row["reasons"]))
        row = rows[undated["id"].hex() + ".json"]
        self.assertEqual((row["status"], row["reasons"]), ("valid", []))
        row = rows[plain["id"].hex() + ".json"]
        self.assertEqual((row["status"], row["counts"], row["not_before"]), ("valid", True, None))
        text = report_text(rep)
        self.assertIn("not before height 100 (simulated)", text)
        self.assertNotIn("signed after Bitcoin block", text)      # a simulated height is never called Bitcoin


class TimeRuleWithBlockHeaders(unittest.TestCase):
    """Proofs and headers on file. The blocks are made up and easy."""

    def setUp(self):
        lower_work_floor(self)
        self.led = RealLedger(self)

    def block(self, height):
        """Put a made-up block on file. Returns its hash as bytes."""
        self.led.headers[height] = block(height)
        return bytes.fromhex(box.header_work(self.led.headers[height]))

    def test_a_block_on_file_and_a_later_anchor_put_the_signature_between_two_blocks(self):
        e = entry("between", (600, self.block(600)))
        self.led.anchor(e, 700)
        rep, rows, _ = self.led.check()
        row = rows[e["id"].hex()]
        self.assertEqual((row["not_before"]["status"], row["anchor"], row["counts"]), ("confirmed", 700, True))
        self.assertEqual(rep["blocks"]["600"]["hash"], box.header_work(self.led.headers[600]))
        self.assertEqual(sorted(rep["blocks"]), ["600", "700"])    # both hashes are printed, to compare with a node
        self.assertIn("signed after Bitcoin block 600", report_text(rep))

    def test_an_anchor_at_or_below_the_named_block_makes_the_entry_invalid(self):
        e = entry("too early", (700, self.block(700)))
        self.led.anchor(e, 650)
        _, rows, _ = self.led.check()
        row = rows[e["id"].hex()]
        self.assertEqual((row["status"], row["counts"]), ("invalid", False))
        self.assertIn("anchored at 650, which is not after its own not-before block 700", row["reasons"])

    def test_a_hash_that_is_not_the_block_on_file_is_not_confirmed(self):
        self.block(600)
        other = raw_hash(mine(os.urandom(32)))
        e = entry("names another block", (600, other))
        self.led.anchor(e, 550)
        rep, rows, _ = self.led.check()
        row = rows[e["id"].hex()]
        self.assertEqual(row["not_before"]["status"], "unconfirmed")
        self.assertIn("the header on file is another block", " ".join(row["flags"]))
        self.assertNotIn("signed after", report_text(rep))
        # The entry keeps its date. It only loses the claim it could not back.
        self.assertEqual((row["status"], row["anchor"], row["counts"]), ("valid", 550, True))

    def test_no_header_on_file_is_not_confirmed(self):
        e = entry("no header", (600, BLOCK))
        self.led.anchor(e, 700)
        rep, rows, _ = self.led.check()
        row = rows[e["id"].hex()]
        self.assertEqual((row["not_before"]["status"], row["counts"]), ("unchecked", True))
        self.assertIn("no header on file", " ".join(row["flags"]))
        self.assertEqual(sorted(rep["blocks"]), ["700"])
        self.assertNotIn("signed after", report_text(rep))


class AtTheRealWorkFloor(unittest.TestCase):
    """The work floor is NOT lowered here."""

    def test_the_real_block_979155_confirms_and_a_near_miss_does_not(self):
        led = RealLedger(self)
        led.headers[979155] = REAL_HEADER
        real = bytes.fromhex(REAL["hash"])
        near = bytes([real[0] ^ 1]) + real[1:]
        good, bad = entry("real block", (979155, real)), entry("one bit off", (979155, near))
        led.put(good)
        led.put(bad)
        rep, rows, _ = led.check()
        self.assertEqual(rows[good["id"].hex()]["not_before"]["status"], "confirmed")
        self.assertEqual(rows[bad["id"].hex()]["not_before"]["status"], "unconfirmed")
        self.assertEqual(rep["blocks"]["979155"]["hash"], REAL["hash"])
        self.assertIn("signed after Bitcoin block 979155", report_text(rep))

    def test_a_cheap_made_up_block_confirms_nothing(self):
        led = RealLedger(self)
        led.headers[600] = block(600)
        e = entry("cheap block", (600, raw_hash(led.headers[600])))
        led.put(e)
        rep, rows, _ = led.check()
        row = rows[e["id"].hex()]
        self.assertEqual(row["not_before"]["status"], "unchecked")
        self.assertIn("the header on file is not used: the header claims too little work", " ".join(row["flags"]))
        self.assertEqual(rep["blocks"], {})


# ----------------------------------------------------------------- the tools

class Bench(unittest.TestCase):
    """Shared steps. Holds no tests of its own."""

    def setUp(self):
        lower_work_floor(self)                         # made-up easy blocks only
        self.net = FakeNet(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.home = os.path.join(self._tmp.name, "author")
        self.ledger = os.path.join(self._tmp.name, "ledger")
        os.makedirs(self.ledger)
        self.note = os.path.join(self._tmp.name, "note.txt")
        with open(self.note, "w") as f:
            f.write("a note")
        signer.Author(self.home, "alice").keygen()
        self.net.chain[400] = block(400)
        self.block400 = box.header_work(self.net.chain[400])
        self.ex = ["--explorer", self.net.explorer(), "--explorer", self.net.explorer()]

    def sign(self, *more):
        return quiet(signer.main, ["--home", self.home, "--ledger", self.ledger, "sign", "alice", self.note, *more])

    def rows(self):
        rep = box.check_ledger(self.ledger)
        return rep, rep["entries"]

    def signed_after_400(self):
        """Fetch block 400 and sign an entry that names it. Returns its row and stamp file."""
        quiet(stamper.main, ["headers", "--ledger", self.ledger, *self.ex, "--height", "400"])
        self.assertEqual(self.sign("--not-before", "400")[0], 0)
        row = self.rows()[1][0]
        return row, os.path.join(self.home, "alice", "stamps", row["stamp_digest"] + ".stamp")

    def stamped(self, stamp_file):
        """The calendars take the stamp. No block yet. Returns the calendar arguments."""
        self.cals = [self.net.calendar(), self.net.calendar()]
        args = ["--calendar", self.cals[0].url, "--calendar", self.cals[1].url]
        self.assertEqual(quiet(stamper.main, ["stamp", "--ledger", self.ledger, *args, stamp_file])[0], 0)
        return args

    def posted(self):
        """Signed after block 400, stamped, and dated by block 500. Returns the entry's row."""
        row, stamp_file = self.signed_after_400()
        cal_args = self.stamped(stamp_file)
        self.cals[0].mine(500)
        self.cals[1].mine(502)
        quiet(stamper.main, ["upgrade", "--ledger", self.ledger, *cal_args])
        quiet(stamper.main, ["headers", "--ledger", self.ledger, *self.ex])
        return self.rows()[1][0]


class Tools(Bench):

    def test_fetch_the_block_sign_it_stamp_it_and_the_checker_puts_it_between_two_blocks(self):
        code, text = quiet(stamper.main, ["headers", "--ledger", self.ledger, *self.ex, "--height", "400"])
        self.assertEqual(code, 0, text)
        code, text = self.sign("--not-before", "400")
        self.assertEqual(code, 0, text)
        self.assertIn(f"not before block 400, hash {self.block400}", text)

        # Signed, not stamped: the block is already confirmed from the header on file.
        rep, rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["not_before"], {"height": 400, "block": self.block400, "status": "confirmed"})
        self.assertIsNone(rows[0]["anchor"])

        c1, c2 = self.net.calendar(), self.net.calendar()
        cals = ["--calendar", c1.url, "--calendar", c2.url]
        stamp_file = os.path.join(self.home, "alice", "stamps", rows[0]["stamp_digest"] + ".stamp")
        self.assertEqual(quiet(stamper.main, ["stamp", "--ledger", self.ledger, *cals, stamp_file])[0], 0)
        c1.mine(500)
        c2.mine(502)
        quiet(stamper.main, ["upgrade", "--ledger", self.ledger, *cals])
        code, text = quiet(stamper.main, ["headers", "--ledger", self.ledger, *self.ex])
        self.assertEqual(code, 0, text)
        rep, rows = self.rows()
        self.assertEqual((rows[0]["not_before"]["status"], rows[0]["anchor"], rows[0]["counts"]),
                         ("confirmed", 500, True))
        self.assertEqual(sorted(rep["blocks"]), ["400", "500", "502"])

        code, text = quiet(box.main, ["entry", os.path.join(self.ledger, "entries", rows[0]["file"])])
        self.assertEqual(code, 0, text)
        self.assertIn(f"not before   block 400, hash {self.block400}", text)

    def test_the_signer_reads_the_block_from_the_file_and_writes_nothing_without_it(self):
        code, text = self.sign("--not-before", "400")
        self.assertEqual(code, 1)
        self.assertIn("no header for block 400", text)
        self.assertIn("stamper.py headers", text)
        self.assertFalse(os.path.exists(os.path.join(self.ledger, "entries")))
        self.assertFalse(os.path.exists(os.path.join(self.home, "alice", "stamps")))

    def test_the_signer_never_opens_a_connection(self):
        with open(os.path.join(ROOT, "signer.py")) as f:
            tree = ast.parse(f.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or "").split(".")[0])
        self.assertFalse(names & {"urllib", "http", "socket", "ssl", "subprocess", "stamper"})

    def test_headers_fetches_the_blocks_that_entries_name(self):
        e = entry("names block 400", (400, bytes.fromhex(self.block400)))
        os.makedirs(os.path.join(self.ledger, "entries"))
        with open(os.path.join(self.ledger, "entries", e["id"].hex() + ".json"), "w") as f:
            json.dump(box.entry_to_json(e), f)
        self.assertEqual(self.rows()[1][0]["not_before"]["status"], "unchecked")
        code, text = quiet(stamper.main, ["headers", "--ledger", self.ledger, *self.ex])
        self.assertEqual(code, 0, text)
        self.assertEqual(self.rows()[1][0]["not_before"]["status"], "confirmed")

    def test_a_height_out_of_range_is_refused(self):
        code, text = quiet(stamper.main, ["headers", "--ledger", self.ledger, *self.ex, "--height", str(2**32)])
        self.assertEqual(code, 1, text)
        self.assertFalse(os.path.exists(os.path.join(self.ledger, box.HEADERS_FILE)))


# ------------------------------------------------------------ through a host

class ThroughAHost(Bench):
    """host.py carries the block an entry names, checked, so a copy confirms it by itself."""

    def setUp(self):
        super().setUp()
        self.copy = os.path.join(self._tmp.name, "copy")
        self.member = os.path.join(self._tmp.name, "member")

    def publish(self, eid):
        return quiet(host.main, ["publish", "--ledger", self.ledger, "--to", self.copy, eid])

    def fetch(self, files, eid):
        """Fetch from a host that serves exactly `files`."""
        url = self.net._serve(lambda m, p, b: (200, files[p]) if p in files else (404, b""))
        return quiet(host.main, ["fetch", "--from", url, "--to", self.member, eid])

    def headers_in(self, folder):
        if not os.path.exists(os.path.join(folder, box.HEADERS_FILE)):
            return []
        return sorted(box.load_headers(folder)[1])

    def test_a_published_copy_and_a_fetched_copy_both_confirm_the_block(self):
        row = self.posted()
        code, text = self.publish(row["id"])
        self.assertEqual(code, 0, text)
        self.assertIn(f"signed after block 400, hash {self.block400}", text)
        code, text = self.fetch(read_folder(self.copy), row["id"])
        self.assertEqual(code, 0, text)
        self.assertIn(f"signed after block 400, hash {self.block400}", text)
        # Each copy stands alone: its own files and the checker, nothing fetched for it.
        for folder in (self.copy, self.member):
            rep = box.check_ledger(folder)
            got = rep["entries"][0]
            self.assertEqual((got["status"], got["not_before"]["status"], got["anchor"], got["counts"]),
                             ("valid", "confirmed", 500, True))
            self.assertEqual(sorted(rep["blocks"]), ["400", "500", "502"])
            self.assertIn("signed after Bitcoin block 400", report_text(rep))

    def test_an_entry_with_no_stamp_yet_still_carries_its_block(self):
        row, _ = self.signed_after_400()
        code, text = self.publish(row["id"])
        self.assertEqual(code, 0, text)
        code, text = self.fetch(read_folder(self.copy), row["id"])
        self.assertEqual(code, 0, text)
        for folder in (self.copy, self.member):
            got = box.check_ledger(folder)["entries"][0]
            self.assertEqual((got["not_before"]["status"], got["anchor"]), ("confirmed", None))

    def test_the_header_of_another_block_is_left_behind(self):
        row = self.posted()
        self.assertEqual(self.publish(row["id"])[0], 0)
        files = read_folder(self.copy)
        headers = json.loads(files["/bitcoin-headers.json"])
        other = block(400)                                   # a block 400, not the one the entry signed
        tx, branch = BLOCKS[other[36:68]]
        headers["headers"]["400"] = other.hex()
        headers["heights"]["400"] = {"coinbase": tx.hex(), "branch": [b.hex() for b in branch]}
        files["/bitcoin-headers.json"] = json.dumps(headers).encode()
        code, text = self.fetch(files, row["id"])
        self.assertEqual(code, 0, text)
        self.assertIn("names block 400; the header there is another block", text)
        self.assertEqual(self.headers_in(self.member), [500, 502])
        got = box.check_ledger(self.member)["entries"][0]
        # The entry keeps its date and loses only the "signed after" line.
        self.assertEqual((got["status"], got["not_before"]["status"], got["anchor"], got["counts"]),
                         ("valid", "unchecked", 500, True))

    def test_a_header_with_no_work_is_left_behind_even_when_the_entry_names_it(self):
        bad, nonce = block(400), 0
        while int.from_bytes(box.sha256(box.sha256(bad)), "little") <= box.header_target(bad):
            nonce += 1
            bad = bad[:76] + nonce.to_bytes(4, "little")
        e = entry("names a block that fails its own work", (400, raw_hash(bad)))
        eid = e["id"].hex()
        files = {"/entries/" + eid + ".json": json.dumps(box.entry_to_json(e)).encode(),
                 "/bitcoin-headers.json": json.dumps(headers_json({400: bad}, "a host")).encode()}
        code, text = self.fetch(files, eid)
        self.assertEqual(code, 0, text)
        self.assertIn("names block 400; the header there is not used: the header fails its own proof of work", text)
        self.assertEqual(self.headers_in(self.member), [])
        self.assertEqual(box.check_ledger(self.member)["entries"][0]["not_before"]["status"], "unchecked")

    def test_a_host_with_no_header_for_the_block_gives_the_entry_alone(self):
        row = self.posted()
        self.assertEqual(self.publish(row["id"])[0], 0)
        files = read_folder(self.copy)
        del files["/bitcoin-headers.json"]
        code, text = self.fetch(files, row["id"])
        self.assertEqual(code, 0, text)
        self.assertIn("names block 400; no header for it there", text)
        self.assertEqual(self.headers_in(self.member), [])

    def test_a_named_block_does_not_let_one_waiting_proof_replace_another(self):
        row, stamp_file = self.signed_after_400()
        self.stamped(stamp_file)                                   # waiting at the calendars
        self.assertEqual(self.publish(row["id"])[0], 0)
        files = read_folder(self.copy)
        self.assertEqual(self.fetch(files, row["id"])[0], 0)
        proof_path = "/proofs/" + row["stamp_digest"] + ".ots"
        first = read_folder(self.member)[proof_path]
        # The host now serves another waiting proof of the same digest, and the named block.
        other = stamper.serialize_proof(bytes.fromhex(row["stamp_digest"]), step(
            box.OP_APPEND, b"other", step(box.OP_SHA256, None, leaf(pending_att("https://another.example")))))
        self.assertNotEqual(other, first)
        files[proof_path] = other
        code, text = self.fetch(files, row["id"])
        self.assertEqual(code, 0, text)
        self.assertIn("signed after block 400", text)
        self.assertIn("kept the proof that was already there", text)
        self.assertEqual(read_folder(self.member)[proof_path], first)


if __name__ == "__main__":
    unittest.main()
