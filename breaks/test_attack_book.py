"""Attack book break session (December 9, 2026), kept as tests.

Run against main at b58f046, review release 0.2-review-1. Nothing in v0.2/
is changed: that folder is the signed release file. These tests sit beside
it and use its checker, host tool, stamper and the helpers of
v0.2/tests/test_break.py.

The L tests were BREAK tests that day. tools/check_entries.py is outside
the signed release and was fixed the same day, so they are HELD tests now.

How to read a test name:
  BREAK  the attack works. A passing BREAK test is an open hole.
  LIMIT  it works, and the papers or SPEC.md already say the ledger does
         not show this. Kept so that nobody has to take that on trust.
  HELD   the attack fails.
  TRAP   nobody attacks. The tools do what SPEC.md says and a careful
         person is still caught. A passing TRAP test means the trap is
         still there.

The letter says who is hit:
  A  the author of an entry          R  a reader of a ledger
  H  a member who keeps a copy       L  the host that takes entries by
                                        pull request (this repository)
  T  anyone who follows the steps: found on December 9, 2026 while the
     public guide was tested on main at 3fa7c77

Three kinds of test, as in test_break.py:
  * Real data: the first entry of the ledger (ledger/, Bitcoin blocks
    979410, 979414 and 979432), and for the L tests the second entry too
    (block 979472). The checker runs exactly as shipped.
  * Mined: the work floor is raised for the length of the test so that a
    block can be mined in milliseconds. Only to build anchors offline.
  * Pull request: tools/check_entries.py is run on two copies of this
    repository, as the workflow runs it.

Run from the top folder:   python3 -m unittest breaks.test_attack_book -v
Standard library only. The two tests that need coincurve and the one that
needs git are skipped without them. T6 is skipped on a Python that keeps its
cache outside the folder it runs in, as Apple's own Python does.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(HERE)
BOX = os.path.join(TOP, "v0.2")
for _p in (os.path.join(TOP, "tools"), os.path.join(BOX, "tests"), BOX):
    sys.path.insert(0, _p)

import checker as box          # noqa: E402
import host                    # noqa: E402
import stamper                 # noqa: E402
import test_break as tb        # noqa: E402
import check_entries           # noqa: E402

REAL = os.path.join(TOP, "ledger")
REAL_ID = "4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe"      # the first entry
REAL_DIGEST = "df2068545f3d75364526e2c24a736a4d071a7356ce4bd5ed7f5a09eab1bf131d"  # its stamp digest
SECOND_ID = "44a73f4f5115f097c1376b37ef5651f432de292d9b116c058babf3f0d52d65b8"    # the second entry
SECOND_DIGEST = "10ec264654559054e3a912fedd5ad076a1e8111133d850e1d1c1cb8ca9e559ca"
SECOND_BLOCK = "979472"                                                          # the one block its proof arrives at
HEADERS = os.path.join("ledger", box.HEADERS_FILE)
ESC = "\x1b"


def fp(text):
    return box.sha256(text if isinstance(text, bytes) else text.encode())


def digest_of(e):
    return box.stamp_digest(e["id"], e["sig"])


def fetch(src, to, eid):
    """What host.py fetch does, from a folder instead of a web address."""
    said = []
    found = host.collect(host.folder_source(src), eid, say=said.append)
    host.store(found, to, "a host", say=said.append)
    return said


def without_block(raw, height):
    """The same proof with every path to Bitcoin block `height` cut off."""
    digest, tree = box.parse_proof(raw)
    gone = (box.ATT_BITCOIN, tb.varuint(height))

    def prune(node):
        node["att"] = [a for a in node["att"] if a != gone]
        node["ops"] = [(op, arg, child) for op, arg, child in node["ops"] if prune(child)]
        return bool(node["att"] or node["ops"])

    assert prune(tree)
    return stamper.serialize_proof(digest, tree)


def bogus_proof(digest, height):
    """A proof that says the stamp digest itself is the merkle root of a block.
    Anyone can write it: it needs the digest and nothing else."""
    return (box.PROOF_MAGIC + b"\x01" + bytes([box.OP_SHA256]) + digest
            + b"\x00" + box.ATT_BITCOIN + tb.varbytes(tb.varuint(height)))


def report_text(ledger_dir):
    """The report as a person reads it in a terminal, and the exit code."""
    p = subprocess.run([sys.executable, os.path.join(BOX, "checker.py"), "ledger", ledger_dir],
                       capture_output=True, text=True)
    return p.returncode, p.stdout


class Case(unittest.TestCase):

    def tmp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return d.name

    def copy_of(self, folder):
        to = os.path.join(self.tmp(), "copy")
        shutil.copytree(folder, to)
        return to


class Mined(Case):

    def setUp(self):
        cm = tb.floor_raised()
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)


# =========================================================== A: the author

class AuthorPriority(Mined):

    def test_BREAK_A1_a_copier_who_sees_the_fingerprint_before_the_anchor_is_first(self):
        # The author signs and shows the entry (or the file) before its stamp
        # is in a block. The copier signs the same fingerprint with another
        # key and gets into an earlier block, for example by paying for a
        # Bitcoin transaction of their own instead of waiting for a calendar.
        idea = fp("the author's idea")
        L = tb.Ledger(self)
        author, copier = tb.make_entry(tb.key(100), idea), tb.make_entry(tb.key(101), idea)
        L.put(author)
        L.put(copier)
        L.stamp(copier, 100)
        L.stamp(author, 105)
        rep = L.check()
        self.assertEqual(rep["priority"][0]["first"], copier["id"].hex())
        self.assertEqual(tb.row(rep, author["id"])["flags"], [])       # nothing warns the author

    def test_HELD_A1_seal_then_anchor_then_reveal(self):
        # The same copier, against an author who shows nothing until the
        # sealed stamp is in a block.
        idea = fp("the author's idea")
        L = tb.Ledger(self)
        author, copier = tb.make_entry(tb.key(102), idea), tb.make_entry(tb.key(103), idea)
        L.stamp(author, 100)                 # sealed: only the proof exists
        L.put(author)                        # reveal
        L.put(copier)
        L.stamp(copier, 101)
        self.assertEqual(L.check()["priority"][0]["first"], author["id"].hex())

    def test_LIMIT_A2_the_first_to_anchor_someone_elses_file_is_first(self):
        # A stranger fingerprints a file somebody else wrote and never stamped.
        essay = fp("an essay its writer posted on a blog and never stamped")
        L = tb.Ledger(self)
        stranger, writer = tb.make_entry(tb.key(104), essay), tb.make_entry(tb.key(105), essay)
        L.put(stranger)
        L.stamp(stranger, 100)
        r = tb.row(L.check(), stranger["id"])
        self.assertEqual((r["status"], r["counts"], r["flags"]), ("valid", True, []))
        L.put(writer)
        L.stamp(writer, 200)
        self.assertEqual(L.check()["priority"][0]["first"], stranger["id"].hex())

    def test_LIMIT_A3_one_changed_byte_is_a_different_file_to_the_ledger(self):
        L = tb.Ledger(self)
        author = tb.make_entry(tb.key(106), fp("the idea, word for word"))
        copier = tb.make_entry(tb.key(107), fp("the idea, word for word "))   # one space added
        for e, h in ((author, 100), (copier, 200)):
            L.put(e)
            L.stamp(e, h)
        rep = L.check()
        self.assertEqual(rep["priority"], [])                # the two are not connected
        self.assertTrue(tb.row(rep, copier["id"])["counts"])


class AuthorContent(Case):

    def test_BREAK_A4_short_content_is_guessed_from_the_public_fingerprint(self):
        # A public entry shows SHA-256 of the file, with nothing mixed in.
        # The nonce is in the id, not in the fingerprint.
        L = tb.Ledger(self)
        e = tb.make_entry(tb.key(110), fp("offer: 85000\n"))
        L.put(e)
        with open(os.path.join(L.dir, "entries", e["id"].hex() + ".json")) as f:
            public = json.load(f)                            # all the guesser has
        guesses = (f"offer: {n}\n" for n in range(50000, 150000, 500))
        found = next(g for g in guesses if fp(g).hex() == public["content_fp"])
        self.assertEqual(found, "offer: 85000\n")

    def test_LIMIT_A8_a_file_saved_again_no_longer_matches_its_entry(self):
        # The ledger holds no file. The author's copy, byte for byte, is the
        # only thing that matches. Different line endings are a different file.
        L = tb.Ledger(self)
        e = tb.make_entry(tb.key(111), fp(b"line one\nline two\n"))
        L.put(e)
        entry_file = os.path.join(L.dir, "entries", e["id"].hex() + ".json")
        resaved = os.path.join(self.tmp(), "resaved.txt")
        with open(resaved, "wb") as f:
            f.write(b"line one\r\nline two\r\n")
        p = subprocess.run([sys.executable, os.path.join(BOX, "checker.py"), "content", entry_file, resaved],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)
        self.assertIn("NO MATCH", p.stdout)


class AuthorKey(Mined):

    def test_BREAK_A5_a_thief_plants_a_sealed_retirement_that_erases_the_owners_later_entries(self):
        # The thief copies the key once (gap 39), signs a retirement and
        # stamps it sealed. Nothing shows. The owner works on for a year.
        owner = tb.key(120)
        L = tb.Ledger(self)
        a = tb.make_entry(owner, fp("owner work 1"))
        L.put(a)
        L.stamp(a, 100)
        retire = tb.make_entry(owner, box.retire_fp(tb.bip340_pubkey(owner)), prev=a["id"])
        raw, root, shown = tb.proof_to_block(digest_of(retire), 110)     # the thief keeps these
        b = tb.make_entry(owner, fp("owner work 2"), prev=a["id"])
        c = tb.make_entry(owner, fp("owner work 3"), prev=b["id"])
        for e, h in ((b, 150), (c, 200)):
            L.put(e)
            L.stamp(e, h)
        rep = L.check()
        self.assertTrue(tb.row(rep, b["id"])["counts"] and tb.row(rep, c["id"])["counts"])
        self.assertEqual(rep["retired_keys"], {})
        # The reveal.
        L.put(retire)
        L.proof(raw)
        L.header(110, tb.mine_header(root), shown)
        rep = L.check()
        self.assertTrue(tb.row(rep, a["id"])["counts"])
        self.assertFalse(tb.row(rep, b["id"])["counts"])
        self.assertFalse(tb.row(rep, c["id"])["counts"])
        self.assertEqual(rep["summary"]["invalid"], 0)       # the run still exits 0

    def test_BREAK_A6_an_author_disowns_entries_others_built_on(self):
        # The same move by the key's owner. A retirement stamped before the
        # first entry and kept sealed is a switch that turns the record off.
        author, builder = tb.key(121), tb.key(122)
        L = tb.Ledger(self)
        retire = tb.make_entry(author, box.retire_fp(tb.bip340_pubkey(author)))
        raw, root, shown = tb.proof_to_block(digest_of(retire), 90)
        promise = tb.make_entry(author, fp("I will license this to anyone who builds on it"))
        built = tb.make_entry(builder, fp("built on the promise"), built_on=[promise["id"]])
        for e, h in ((promise, 100), (built, 150)):
            L.put(e)
            L.stamp(e, h)
        self.assertTrue(tb.row(L.check(), promise["id"])["counts"])
        L.put(retire)
        L.proof(raw)
        L.header(90, tb.mine_header(root), shown)
        rep = L.check()
        self.assertFalse(tb.row(rep, promise["id"])["counts"])
        self.assertIn("does not count", " ".join(tb.row(rep, promise["id"])["flags"]))
        self.assertEqual(tb.row(rep, built["id"])["status"], "valid")   # the builder is not told


class AuthorKeyFile(Case):

    def test_BREAK_A7_a_key_put_back_without_its_state_file_forks_the_owners_chain(self):
        # The key file is kept somewhere safe and the working folder is
        # deleted. state.json, which holds the id of the last entry, goes
        # with it. Back at the keyboard the signer refuses, and the one-line
        # workaround signs a second "first" entry: a fork, which is also the
        # only trace a thief leaves (gap 16).
        try:
            import signer
        except ImportError:
            self.skipTest("needs coincurve")
        home, ledger = os.path.join(self.tmp(), "me"), os.path.join(self.tmp(), "ledger")
        who = signer.Author(home, "name")
        who.keygen()
        first, _ = who.sign(b"first entry", [], ledger)
        os.remove(who.path("state.json"))                    # only key.json is put back
        with self.assertRaises(box.Bad):
            who.sign(b"second entry", [], ledger)
        with open(who.path("state.json"), "w") as f:
            json.dump({"last_id": None}, f)                  # the workaround
        second, _ = who.sign(b"second entry", [], ledger)
        rep = box.check_ledger(ledger)
        for eid in (first, second):
            self.assertIn("fork", " ".join(tb.row(rep, eid)["flags"]))


# =========================================================== R: the reader

class ReaderOmission(Mined):
    """A ledger folder is one view. Nothing in it says what was left out."""

    def test_BREAK_R1_a_host_that_hides_a_retirement_makes_the_stolen_keys_entries_count(self):
        owner = tb.key(130)
        full = tb.Ledger(self)
        a = tb.make_entry(owner, fp("owner work"))
        retire = tb.make_entry(owner, box.retire_fp(tb.bip340_pubkey(owner)), prev=a["id"])
        thief = tb.make_entry(owner, fp("signed by the thief after the retirement"), prev=a["id"])
        for e, h in ((a, 100), (retire, 200), (thief, 300)):
            full.put(e)
            full.stamp(e, h)
        self.assertFalse(tb.row(full.check(), thief["id"])["counts"])
        hiding = tb.Ledger(self, base=full.dir)
        os.remove(os.path.join(hiding.dir, "entries", retire["id"].hex() + ".json"))
        os.remove(os.path.join(hiding.dir, box.PROOFS_DIR, digest_of(retire).hex() + ".ots"))
        rep = hiding.check()
        r = tb.row(rep, thief["id"])
        self.assertTrue(r["counts"])
        self.assertEqual((r["flags"], rep["retired_keys"], rep["summary"]["seals"]), ([], {}, 0))

    def test_BREAK_R2_a_host_that_hides_the_earlier_entry_shows_the_copy_alone(self):
        idea = fp("the idea")
        full = tb.Ledger(self)
        author, copier = tb.make_entry(tb.key(131), idea), tb.make_entry(tb.key(132), idea)
        for e, h in ((author, 100), (copier, 200)):
            full.put(e)
            full.stamp(e, h)
        self.assertEqual(full.check()["priority"][0]["first"], author["id"].hex())
        hiding = tb.Ledger(self, base=full.dir)
        os.remove(os.path.join(hiding.dir, "entries", author["id"].hex() + ".json"))
        os.remove(os.path.join(hiding.dir, box.PROOFS_DIR, digest_of(author).hex() + ".ots"))
        rep = hiding.check()
        self.assertEqual((rep["priority"], tb.row(rep, copier["id"])["flags"]), ([], []))

    def test_BREAK_R3_one_key_shows_two_histories_and_each_view_is_clean(self):
        k = tb.key(133)
        x = tb.make_entry(k, fp("I will pay 100"))
        y = tb.make_entry(k, fp("I will pay 1"))
        one, two, both = tb.Ledger(self), tb.Ledger(self), tb.Ledger(self)
        for L, entries in ((one, (x,)), (two, (y,)), (both, (x, y))):
            for e in entries:
                L.put(e)
                L.stamp(e, 100 if e is x else 101)
        self.assertEqual(tb.row(one.check(), x["id"])["flags"], [])
        self.assertEqual(tb.row(two.check(), y["id"])["flags"], [])
        self.assertIn("fork", " ".join(tb.row(both.check(), x["id"])["flags"]))

    def test_LIMIT_R4_one_of_many_sealed_guesses_is_revealed_and_the_rest_leave_no_trace(self):
        # Three throwaway keys seal three guesses in block 100. After the
        # result is known, one is revealed.
        L = tb.Ledger(self)
        guesses = [tb.make_entry(tb.key(140 + i), fp(f"team {t} wins")) for i, t in enumerate("ABC")]
        right = guesses[1]
        L.put(right)
        L.stamp(right, 100)
        rep = L.check()
        r = tb.row(rep, right["id"])
        self.assertEqual((r["status"], r["counts"], r["flags"]), ("valid", True, []))
        self.assertEqual((rep["summary"]["files"], rep["summary"]["seals"]), (1, 0))


class ReaderReport(Mined):

    def test_BREAK_R5_text_in_the_headers_file_rewrites_the_report_a_person_reads(self):
        # The checker prints the 'source' string of bitcoin-headers.json as
        # it is. A new line and a terminal control code inside it put a fake
        # report on the screen and hide the real one. The exit code and
        # --json are not fooled.
        L = tb.Ledger(self)
        T = tb.make_entry(tb.key(150), fp("T"))
        V = tb.make_entry(tb.key(151), fp("V"), built_on=[T["id"]])
        L.put(T)
        L.put(V)
        L.stamp(V, 100)                                      # V is invalid (F2)
        fake = ("x)\n\nENTRIES\n  ok       id " + V["id"].hex()[:12] + "  anchor 100\n"
                "SUMMARY: 1 entry files: 1 count, 0 invalid." + ESC + "[8m")
        self.assertLessEqual(len(fake), 200)
        path = os.path.join(L.dir, box.HEADERS_FILE)
        with open(path) as f:
            obj = json.load(f)
        obj["source"] = fake
        with open(path, "w") as f:
            json.dump(obj, f)
        rep, screen = L.check(), io.StringIO()
        box.print_report(rep, out=screen)                    # in this process: the blocks here are mined
        out = screen.getvalue()
        self.assertEqual(rep["summary"]["invalid"], 1)       # a program still sees the failure
        self.assertLess(out.index("  ok       id"), out.index(ESC + "[8m"))
        self.assertLess(out.index(ESC + "[8m"), out.index("INVALID"))    # the real line comes after "hide"

    def test_BREAK_R5_a_file_name_carries_control_codes_into_the_report(self):
        L = tb.Ledger(self)
        e = tb.make_entry(tb.key(152), fp("x"))
        bad = box.entry_to_json(e)
        bad["sig"] = "00" * 64
        name = "a" + ESC + "[2K" + ESC + "[1A.json"         # clear the line, move up
        with open(os.path.join(L.dir, "entries", name), "w") as f:
            json.dump(bad, f)
        _, out = report_text(L.dir)
        self.assertIn(ESC + "[2K", out)


class ReaderWork(Case):

    def test_BREAK_R6_only_the_work_floor_stands_between_a_forger_and_any_date_since_2013(self):
        # SPEC.md says it: a header with real work that is not in Bitcoin's
        # chain passes, and its maker chooses the height it states. This
        # shows what that buys. The floor is lowered here because the real
        # thing takes about 2^76 hashes, one eighth of the work of block
        # 979155 by SPEC.md's own figure. The height rule stays as shipped.
        L = tb.Ledger(self)
        e = tb.make_entry(tb.key(160), fp("written in December 2026"))
        L.put(e)
        raw, root, shown = tb.proof_to_block(digest_of(e), 300000)       # a height from May 2014
        shipped = box.MAX_TARGET
        box.MAX_TARGET = 2 ** 256
        try:
            header = tb.mine_header(root, t=1_399_680_000)               # 2014-05-10
            L.proof(raw)
            L.header(300000, header, shown)
            rep = L.check()
        finally:
            box.MAX_TARGET = shipped
        r = tb.row(rep, e["id"])
        self.assertEqual((r["status"], r["anchor"], r["counts"]), ("valid", 300000, True))
        self.assertTrue(rep["blocks"]["300000"]["time"].startswith("2014-05-10"))
        # With the floor as shipped, the same files give no date.
        self.assertIsNone(tb.row(L.check(), e["id"])["anchor"])

    def test_LIMIT_R7_a_real_block_mined_at_a_difficulty_under_17_6_trillion_is_refused(self):
        # The other side of the floor. A real stamp into an older block, such
        # as an OpenTimestamps proof somebody already holds, gets no date here.
        def header(bits):
            return b"\x00" * 72 + bits.to_bytes(4, "little") + b"\x00" * 4

        def difficulty(bits):
            return 0xFFFF * 2 ** 208 / box.header_target(header(bits))

        self.assertEqual(box.header_target(header(0x17100000)), box.MAX_TARGET)
        self.assertTrue(1.75e13 < difficulty(0x17100000) < 1.76e13)
        older = 0x1715A35C                                   # a difficulty of about 13 trillion
        self.assertTrue(1.2e13 < difficulty(older) < 1.4e13)
        with self.assertRaisesRegex(box.Bad, "too little work"):
            box.header_work(header(older))


# ================================================ H: a member's own copy

class MemberCopyRealData(Case):
    """host.py fetch keeps the first proof it is given that names any block.
    Real data: the first entry reaches blocks 979414 and 979432."""

    def proof(self):
        with open(os.path.join(REAL, box.PROOFS_DIR, REAL_DIGEST + ".ots"), "rb") as f:
            return f.read()

    def host_serving(self, proof):
        folder = self.copy_of(REAL)
        with open(os.path.join(folder, box.PROOFS_DIR, REAL_DIGEST + ".ots"), "wb") as f:
            f.write(proof)
        return folder

    def test_BREAK_H1_a_host_pins_a_later_date_in_a_members_copy(self):
        slow = self.host_serving(without_block(self.proof(), 979414))
        copy = os.path.join(self.tmp(), "mine")
        fetch(slow, copy, REAL_ID)
        self.assertEqual(tb.row(box.check_ledger(copy), REAL_ID)["anchor"], 979432)
        said = fetch(REAL, copy, REAL_ID)                    # an honest host, afterwards
        self.assertIn("proof    kept the proof that was already there", said)
        self.assertEqual(tb.row(box.check_ledger(copy), REAL_ID)["anchor"], 979432)
        fresh = os.path.join(self.tmp(), "fresh")
        fetch(REAL, fresh, REAL_ID)
        self.assertEqual(tb.row(box.check_ledger(fresh), REAL_ID)["anchor"], 979414)

    def test_BREAK_H2_a_host_pins_no_date_at_all_with_a_proof_anyone_can_write(self):
        poison = self.host_serving(bogus_proof(bytes.fromhex(REAL_DIGEST), 979414))
        copy = os.path.join(self.tmp(), "mine")
        fetch(poison, copy, REAL_ID)                         # stored: the entry is real
        said = fetch(REAL, copy, REAL_ID)
        self.assertIn("proof    kept the proof that was already there", said)
        code, out = report_text(copy)
        self.assertEqual(code, 1)
        self.assertIsNone(tb.row(box.check_ledger(copy), REAL_ID)["anchor"])
        self.assertIn("refused", out)


class MemberCopyMined(Mined):

    def test_BREAK_H3_a_cut_proof_from_a_host_makes_an_honest_citing_entry_invalid_for_good(self):
        # H1 and F2 together. T reached blocks 50 and 300 through two
        # calendars. V built on T and is in block 100. A host serves T's
        # proof with the path to block 50 cut off.
        honest = tb.Ledger(self)
        T = tb.make_entry(tb.key(170), fp("T"))
        V = tb.make_entry(tb.key(171), fp("V"), built_on=[T["id"]])
        honest.put(T)
        honest.put(V)
        early, root50, shown50 = tb.proof_to_block(digest_of(T), 50)
        late, root300, shown300 = tb.proof_to_block(digest_of(T), 300)
        d, tree = box.parse_proof(early)
        stamper.merge(tree, box.parse_proof(late)[1])
        honest.proof(stamper.serialize_proof(d, tree))
        honest.header(50, tb.mine_header(root50), shown50)
        honest.header(300, tb.mine_header(root300), shown300)
        honest.stamp(V, 100)
        self.assertEqual(tb.row(honest.check(), V["id"])["status"], "valid")
        slow = tb.Ledger(self, base=honest.dir)
        slow.proof(late)
        copy = os.path.join(self.tmp(), "mine")
        fetch(slow.dir, copy, T["id"].hex())
        fetch(slow.dir, copy, V["id"].hex())
        self.assertEqual(tb.row(box.check_ledger(copy), V["id"])["status"], "invalid")
        fetch(honest.dir, copy, T["id"].hex())               # does not heal
        self.assertEqual(tb.row(box.check_ledger(copy), V["id"])["status"], "invalid")

    def test_BREAK_H4_a_cut_proof_from_a_host_makes_the_owners_own_next_entry_invalid(self):
        # Found on December 15, 2026. H3 without a second author. One key
        # signs a, then b, which follows a. a reached blocks 50 and 300
        # through two calendars and b is in block 100. A host serves a's
        # proof with the path to block 50 cut off. The checker then reads
        # "previous entry is anchored later than this one" and b is invalid.
        owner = tb.key(172)
        honest = tb.Ledger(self)
        a = tb.make_entry(owner, fp("a"))
        b = tb.make_entry(owner, fp("b"), prev=a["id"])
        honest.put(a)
        honest.put(b)
        early, root50, shown50 = tb.proof_to_block(digest_of(a), 50)
        late, root300, shown300 = tb.proof_to_block(digest_of(a), 300)
        d, tree = box.parse_proof(early)
        stamper.merge(tree, box.parse_proof(late)[1])
        honest.proof(stamper.serialize_proof(d, tree))
        honest.header(50, tb.mine_header(root50), shown50)
        honest.header(300, tb.mine_header(root300), shown300)
        honest.stamp(b, 100)
        self.assertEqual(tb.row(honest.check(), b["id"])["status"], "valid")
        slow = tb.Ledger(self, base=honest.dir)
        slow.proof(late)
        copy = os.path.join(self.tmp(), "mine")
        fetch(slow.dir, copy, a["id"].hex())
        fetch(slow.dir, copy, b["id"].hex())
        r = tb.row(box.check_ledger(copy), b["id"])
        self.assertEqual((r["status"], r["reasons"]),
                         ("invalid", ["previous entry is anchored later than this one"]))
        fetch(honest.dir, copy, a["id"].hex())               # does not heal
        self.assertEqual(tb.row(box.check_ledger(copy), b["id"])["status"], "invalid")

    def test_BREAK_H4_a_late_proof_voids_a_retirement_and_an_honest_host_does_not_heal_it(self):
        # The signer chains a retirement to the key's last entry. So H4 hits
        # the retirement itself. The owner signed a (block 50) and retired
        # the key (block 200). A thief with the key signs x (block 350).
        # Stamping needs no key (SPEC.md, section 5): the thief stamps a's
        # digest again and holds a proof of a to block 300, with no path to
        # block 50. The thief's host serves a with that proof, and x.
        owner = tb.key(173)
        honest = tb.Ledger(self)
        a = tb.make_entry(owner, fp("owner's work"))
        retire = tb.make_entry(owner, box.retire_fp(tb.bip340_pubkey(owner)), prev=a["id"])
        honest.put(a)
        honest.put(retire)
        honest.stamp(a, 50)
        honest.stamp(retire, 200)
        thief = tb.Ledger(self)
        x = tb.make_entry(owner, fp("signed by the thief"), prev=a["id"])
        thief.put(a)
        thief.put(x)
        thief.stamp(a, 300)                                  # a real stamp, made late
        thief.stamp(x, 350)
        copy = os.path.join(self.tmp(), "mine")
        fetch(thief.dir, copy, a["id"].hex())
        fetch(thief.dir, copy, x["id"].hex())
        self.assertTrue(tb.row(box.check_ledger(copy), x["id"])["counts"])       # R1 so far
        # The member does what R1 says and asks a second host about the key.
        fetch(honest.dir, copy, retire["id"].hex())
        fetch(honest.dir, copy, a["id"].hex())
        rep = box.check_ledger(copy)
        self.assertEqual(tb.row(rep, retire["id"])["reasons"],
                         ["previous entry is anchored later than this one"])
        self.assertEqual(rep["retired_keys"], {})                               # the retirement has no effect
        self.assertTrue(tb.row(rep, x["id"])["counts"])                         # the thief's entry still counts


# ==================================== L: the host that takes pull requests

class PullRequestDoor(Case):
    """tools/check_entries.py, run as .github/workflows/entries.yml runs it.

    L1 to L4 worked on December 9, 2026 against main at b58f046, and L7 to
    L9 were found while those were fixed. The check was changed the same
    day, so each is a HELD test now: it passes when the check refuses."""

    def clone(self, of=TOP):
        to = os.path.join(self.tmp(), "repo")
        shutil.copytree(of, to, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        return to

    def check(self, base, pr):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check_entries.main(base, pr)
        return code, out.getvalue()

    def edit_headers(self, repo, change):
        path = os.path.join(repo, HEADERS)
        with open(path) as f:
            obj = json.load(f)
        change(obj)
        with open(path, "w") as f:
            json.dump(obj, f, indent=2)

    def refused(self, change, *reasons):
        """A pull request that makes `change` and nothing else fails, for these reasons."""
        main, pr = self.clone(), self.clone()
        change(pr)
        code, out = self.check(main, pr)
        self.assertEqual(code, 1, out)
        for reason in reasons:
            self.assertIn(reason, out)
        return out

    def before_the_second_entry(self):
        """This repository as it was before the second entry was merged."""
        repo = self.clone()
        os.remove(os.path.join(repo, "ledger", "entries", SECOND_ID + ".json"))
        os.remove(os.path.join(repo, "ledger", box.PROOFS_DIR, SECOND_DIGEST + ".ots"))
        self.edit_headers(repo, lambda o: (o["headers"].pop(SECOND_BLOCK), o["heights"].pop(SECOND_BLOCK)))
        return repo

    def test_an_honest_pull_request_still_passes(self):
        # The second entry of this ledger, sent the way ENTRIES.md says: one
        # entry, its proof, and the header of the block the proof arrives at.
        main = self.before_the_second_entry()
        code, out = self.check(main, self.clone())
        self.assertEqual(code, 0, out)
        self.assertIn("1 new in this pull request", out)
        self.assertEqual(out.strip().split("\n")[-1], "PASS")
        code, out = self.check(self.clone(), self.clone())          # and a pull request that changes nothing
        self.assertEqual(code, 0, out)

    def test_HELD_L1_a_header_that_nothing_uses_is_refused(self):
        # 80 zero bytes with nothing that shows a height. Until December 9,
        # 2026 this passed, and after the merge the tools dropped the line
        # whenever they wrote the file, so every later pull request failed.
        self.refused(lambda pr: self.edit_headers(pr, lambda o: o["headers"].update({"979500": "00" * 80})),
                     "block 979500 is added")
        # A real block that shows its height is refused too when no proof arrives at it.
        main = self.before_the_second_entry()
        pr = self.clone(of=main)
        with open(os.path.join(TOP, HEADERS)) as f:
            real = json.load(f)
        self.edit_headers(pr, lambda o: (o["headers"].update({SECOND_BLOCK: real["headers"][SECOND_BLOCK]}),
                                         o["heights"].update({SECOND_BLOCK: real["heights"][SECOND_BLOCK]})))
        code, out = self.check(main, pr)
        self.assertEqual(code, 1, out)
        self.assertIn(f"block {SECOND_BLOCK} is added", out)

    def test_HELD_L2_the_source_line_every_reader_sees_cannot_be_rewritten(self):
        fake = "x)\n\nENTRIES\n  ok       id 000000000000  anchor 1\n" + ESC + "[8m"
        out = self.refused(lambda pr: self.edit_headers(pr, lambda o: o.update({"source": fake})),
                           "'source' was changed or removed")
        self.assertNotIn(ESC, out)
        # Plain words are refused as well, and so is a part the checker does not read.
        self.refused(lambda pr: self.edit_headers(pr, lambda o: o.update({"source": "a Bitcoin node"})),
                     "'source' was changed or removed")
        self.refused(lambda pr: self.edit_headers(pr, lambda o: o.update({"note": "anything"})),
                     "'note' was added")

        def twice(pr):                                       # the fake line first, the real one after it
            path = os.path.join(pr, HEADERS)
            with open(path) as f:
                text = f.read()
            with open(path, "w") as f:
                f.write(text.replace("{", '{"source": "a Bitcoin node",', 1))
        self.refused(twice, "the checker gave no report")

    def test_HELD_L3_a_copy_of_an_entry_under_another_name_is_refused(self):
        def copy(pr):
            entries = os.path.join(pr, "ledger", "entries")
            shutil.copy(os.path.join(entries, REAL_ID + ".json"), os.path.join(entries, "0" * 64 + ".json"))
        self.refused(copy, "is not named by its id", "1 stored twice")

    def test_HELD_L4_a_rewritten_hosts_list_and_a_proof_of_nothing_are_refused(self):
        def hosts(pr):
            with open(os.path.join(pr, "HOSTS.md"), "w") as f:
                f.write("# Hosts\n\nThe only real host is https://example.invalid/ledger\n")

        def write_proof(name, raw):
            def change(pr):
                with open(os.path.join(pr, "ledger", box.PROOFS_DIR, name + ".ots"), "wb") as f:
                    f.write(raw)
            return change

        nothing = (box.PROOF_MAGIC + b"\x01" + bytes([box.OP_SHA256]) + b"\x07" * 32 + b"\x00"
                   + box.ATT_PENDING + tb.varbytes(tb.varbytes(b"https://example.invalid")))
        with open(os.path.join(REAL, box.PROOFS_DIR, REAL_DIGEST + ".ots"), "rb") as f:
            first = f.read()
        self.refused(hosts, "changed: HOSTS.md")
        self.refused(write_proof("07" * 32, nothing), "no entry in the folder has this stamp digest")
        self.refused(write_proof("07" * 32, first), "is not named by its stamp digest")   # a second copy of a real proof
        self.refused(write_proof("07" * 32, b"not a proof"), "cannot be read", "the checker exited 1")

    def test_HELD_L5_a_pull_request_cannot_change_remove_or_smuggle(self):
        def attempt(change):
            main, pr = self.clone(), self.clone()
            change(pr)
            return self.check(main, pr)[0]

        entry = os.path.join("ledger", "entries", REAL_ID + ".json")
        proof = os.path.join("ledger", box.PROOFS_DIR, REAL_DIGEST + ".ots")

        def respace(pr):                                     # same entry, other spacing
            with open(os.path.join(pr, entry)) as f:
                obj = json.load(f)
            with open(os.path.join(pr, entry), "w") as f:
                json.dump(obj, f)

        def other_header(pr):
            self.edit_headers(pr, lambda o: o["headers"].update({"979414": "00" * 80}))

        def own_checker(pr):
            with open(os.path.join(pr, "v0.2", "checker.py"), "a") as f:
                f.write("\n# anything\n")

        def content(pr):
            with open(os.path.join(pr, "ledger", "content", "ab" * 32), "w") as f:
                f.write("x")

        def link(pr):
            os.symlink("/etc/hostname", os.path.join(pr, "ledger", "entries", "ab" * 32 + ".json"))

        def unsigned(pr):
            e = tb.make_entry(tb.key(180), fp("no stamp"))
            with open(os.path.join(pr, "ledger", "entries", e["id"].hex() + ".json"), "w") as f:
                json.dump(box.entry_to_json(e), f)

        for change in (respace, lambda pr: os.remove(os.path.join(pr, proof)), other_header,
                       own_checker, content, link, unsigned):
            self.assertEqual(attempt(change), 1)

        def forged(pr):                                      # a real entry with one byte of its signature changed
            with open(os.path.join(pr, "ledger", "entries", SECOND_ID + ".json")) as f:
                obj = json.load(f)
            obj["sig"] = ("0" if obj["sig"][0] != "0" else "1") + obj["sig"][1:]
            with open(os.path.join(pr, "ledger", "entries", SECOND_ID + ".json"), "w") as f:
                json.dump(obj, f)

        main = self.before_the_second_entry()
        pr = self.clone()
        forged(pr)
        code, out = self.check(main, pr)
        self.assertEqual(code, 1)
        self.assertIn("1 invalid", out)
        self.assertIn("the checker exited 1", out)
        self.refused(lambda pr: os.remove(os.path.join(pr, "LICENSE")), "removed: LICENSE")
        self.refused(lambda pr: os.remove(os.path.join(pr, "ledger", "content", os.listdir(
            os.path.join(pr, "ledger", "content"))[0])), "removed: ledger/content/")

    def test_HELD_L7_text_from_a_pull_request_cannot_draw_its_own_report(self):
        # Found while L1 to L4 were fixed. The check printed file names as
        # they are, so a name with a new line and a "hide" code put PASS on
        # the screen of a host who runs the check by hand, and hid the real
        # last line. The exit code was never fooled.
        def named(name):
            def change(pr):
                with open(os.path.join(pr, "ledger", "entries", name), "w") as f:
                    f.write("x")
            return change

        out = self.refused(named("x\nPASS" + ESC + "[8m"), "not an entry or a proof")
        self.assertNotIn(ESC, out)
        self.assertNotIn("PASS", out.split("\n"))            # no line of its own
        self.assertEqual(out.strip().split("\n")[-1], "1 problem(s)")
        # The same text by way of the checker's own error message.
        out = self.refused(named("x\nPASS" + ESC + "[8m.json"))
        self.assertNotIn(ESC, out)
        self.assertNotIn("PASS", out.split("\n"))

    def test_HELD_L8_a_link_to_a_folder_and_an_empty_folder_are_seen(self):
        # Found while L1 to L4 were fixed. The check walked files only, so a
        # link to a folder, or the empty folder a submodule pointer leaves
        # behind in a checkout, passed without a word.
        self.refused(lambda pr: os.symlink("/etc", os.path.join(pr, "ledger", "entries", "etc")),
                     "a link, not a file: ledger/entries/etc")
        self.refused(lambda pr: os.mkdir(os.path.join(pr, "ledger", "anything")),
                     "a new folder: ledger/anything/")
        self.refused(lambda pr: os.mkdir(os.path.join(pr, "v0.2", "tests", "more")), "a new folder")
        self.refused(lambda pr: os.symlink("entries", os.path.join(pr, "ledger", "also")), "a link, not a file")

    def test_HELD_L9_a_name_that_ends_in_a_new_line_is_not_taken_for_an_entry(self):
        # Found while L1 to L4 were fixed. "<64 hex>.json" followed by a new
        # line fitted the pattern for a new entry, and the checker does not
        # read a file whose name does not end in .json. So a file holding
        # anything at all was let into ledger/ unread. The same for a proof.
        def named(folder, name):
            def change(pr):
                with open(os.path.join(pr, "ledger", folder, name), "w") as f:
                    f.write("anything at all")
            return change

        self.refused(named("entries", "ab" * 32 + ".json\n"), "not an entry or a proof")
        self.refused(named(box.PROOFS_DIR, "ab" * 32 + ".ots\n"), "not an entry or a proof")

# ============================================ T: traps, with no attacker

class Traps(Case):
    """Found on December 9, 2026, while every step of the public guide was
    run on a clean clone of main at 3fa7c77.

    Nobody attacks in these. The tools do what SPEC.md says, and a careful
    person is still caught. A TRAP test passes while the trap is there."""

    def tool(self, *args, cwd=BOX, flags=()):
        """One of the release's tools, run as a person runs it."""
        env = {k: v for k, v in os.environ.items()
               if k not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX")}
        return subprocess.run([sys.executable, *flags, *args], cwd=cwd, env=env,
                              capture_output=True, text=True)

    def without_the_second_proof(self):
        ledger = self.copy_of(REAL)
        os.remove(os.path.join(ledger, box.PROOFS_DIR, SECOND_DIGEST + ".ots"))
        return ledger

    def test_TRAP_T1_exit_code_0_with_an_entry_that_has_no_date(self):
        # One proof file is gone. The entry reads "no date" and the run
        # still ends with exit code 0: 0 means nothing is invalid, and it
        # does not mean that everything is dated.
        ledger = self.without_the_second_proof()
        code, out = report_text(ledger)
        self.assertEqual(code, 0)
        self.assertIn("no date  id " + SECOND_ID[:12], out)
        self.assertIn("1 unanchored", out)
        summary = box.check_ledger(ledger)["summary"]       # what a program can go by instead
        self.assertEqual((summary["invalid"], summary["unanchored"]), (0, 1))

    def test_TRAP_T2_the_host_tool_publishes_an_entry_that_has_no_date(self):
        # host.py publish says so in one line and goes on. The entry is in
        # the folder a web server will serve, with no date, and the exit
        # code is 0.
        to = os.path.join(self.tmp(), "hostfolder")
        p = self.tool("host.py", "publish", "--ledger", self.without_the_second_proof(), "--to", to, SECOND_ID)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("none there. No date from this source.", p.stdout)
        self.assertTrue(os.path.isfile(os.path.join(to, "entries", SECOND_ID + ".json")))
        self.assertFalse(os.path.exists(os.path.join(to, box.PROOFS_DIR, SECOND_DIGEST + ".ots")))

    def test_HELD_T3_the_ignore_rule_covers_whatever_is_made_inside_the_release_folder(self):
        # This was a trap until December 15, 2026: .gitignore named
        # v0.2/me/ and v0.2/myledger/ and nothing else, so "git add -A"
        # staged a key folder under another name, the author's own file, a
        # host folder and a fetched copy. Now everything made inside v0.2/
        # is ignored, and the release itself is not.
        if shutil.which("git") is None:
            self.skipTest("needs git")
        repo = self.tmp()
        shutil.copy(os.path.join(TOP, ".gitignore"), repo)
        os.makedirs(os.path.join(repo, "v0.2"))
        shutil.copy(os.path.join(BOX, ".gitignore"), os.path.join(repo, "v0.2"))
        subprocess.run(["git", "init", "-q", repo], check=True, capture_output=True)

        def ignored(path):
            return subprocess.run(["git", "-C", repo, "check-ignore", "-q", path]).returncode == 0

        self.assertTrue(ignored("v0.2/me/myname/key.json"))
        self.assertTrue(ignored("v0.2/myledger/entries/" + "ab" * 32 + ".json"))
        self.assertTrue(ignored("v0.2/keys/myname/key.json"))           # --home keys
        self.assertTrue(ignored("v0.2/note.txt"))                       # the content
        self.assertTrue(ignored("v0.2/hostfolder/content/" + "ab" * 32))
        self.assertTrue(ignored("v0.2/mycopy/entries/" + "ab" * 32 + ".json"))
        for name in sorted(os.listdir(BOX)):                            # every part of the release is still seen
            if name != "__pycache__":
                self.assertFalse(ignored("v0.2/" + name), name)
        self.assertFalse(ignored("v0.2/tests/test_box.py"))
        self.assertFalse(ignored("v0.2/papers/core-paper.md"))
        # What the rule does not reach: a key folder made outside v0.2/.
        self.assertFalse(ignored("keys/myname/key.json"))

    def test_TRAP_T4_the_signer_cannot_print_its_help_without_coincurve(self):
        # The checker, the stamper and the host tool need nothing installed.
        # The signer imports coincurve on its first lines, so even --help
        # stops with a traceback.
        flags = ("-S", "-E")                                 # a Python with nothing installed
        if self.tool("-c", "import coincurve", flags=flags).returncode == 0:
            self.skipTest("coincurve is on this Python's own path")
        p = self.tool("signer.py", "--help", flags=flags)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("No module named 'coincurve'", p.stderr)
        for name in ("checker.py", "stamper.py", "host.py"):
            self.assertEqual(self.tool(name, "--help", flags=flags).returncode, 0, name)

    def test_TRAP_T5_every_run_of_sign_is_a_new_entry_and_a_retired_key_still_signs(self):
        try:
            import signer
        except ImportError:
            self.skipTest("needs coincurve")
        home, ledger = os.path.join(self.tmp(), "me"), os.path.join(self.tmp(), "ledger")
        who = signer.Author(home, "name")
        who.keygen()
        first, _ = who.sign(b"the same file", [], ledger)
        second, _ = who.sign(b"the same file", [], ledger)   # run again by mistake
        self.assertNotEqual(first, second)
        one, two = (box.load_json(os.path.join(ledger, "entries", eid + ".json")) for eid in (first, second))
        self.assertEqual(one["content_fp"], two["content_fp"])
        self.assertEqual(two["prev"], first)                 # chained: the second cannot be dropped unseen
        who.retire(ledger)
        after, _ = who.sign(b"signed after the retirement", [], ledger)   # nothing stops it
        self.assertEqual(len(os.listdir(os.path.join(ledger, "entries"))), 4)
        self.assertIn(after + ".json", os.listdir(os.path.join(ledger, "entries")))

    def test_TRAP_T6_the_release_folder_is_not_byte_for_byte_once_a_tool_has_run(self):
        # README.md compares v0.2/ with the signed release file by
        # "diff -r". The checker leaves the folder as it was. The host tool
        # and the signer import the other tools, and Python then leaves a
        # __pycache__ folder behind, which diff -r reports. Seen with
        # Python 3.13 on Linux and with Homebrew's Python on a Mac. Apple's
        # own Python (/usr/bin/python3) keeps its cache in another place.
        if sys.pycache_prefix is not None:
            self.skipTest("this Python keeps its cache outside the folder")
        box_copy = os.path.join(self.tmp(), "v0.2")
        shutil.copytree(BOX, box_copy, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        self.assertEqual(self.tool("checker.py", "ledger", REAL, cwd=box_copy).returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(box_copy, "__pycache__")))
        self.assertEqual(self.tool("host.py", "--help", cwd=box_copy).returncode, 0)
        self.assertTrue(os.path.isdir(os.path.join(box_copy, "__pycache__")))

    def test_TRAP_T8_the_release_readme_still_gives_the_plain_install_line(self):
        # "pip install coincurve" stops on a Mac with Apple's Python (no pip
        # command) and on Homebrew's Python (externally managed). ENTRIES.md
        # is corrected. The README inside the signed release cannot change
        # without a new release, so it still gives the plain line.
        with open(os.path.join(BOX, "README.md"), encoding="utf-8") as f:
            release_readme = f.read()
        self.assertIn("\npip install coincurve", release_readme)
        with open(os.path.join(TOP, "ENTRIES.md"), encoding="utf-8") as f:
            entries = f.read()
        self.assertNotIn("\npip install coincurve", entries)
        self.assertIn("python3 -m venv .venv", entries)
        self.assertIn("python3 -m pip install coincurve", entries)
        with open(os.path.join(TOP, ".gitignore"), encoding="utf-8") as f:
            self.assertIn("\n.venv/\n", f.read())

    def test_TRAP_T7_the_pull_request_check_fails_on_the_folder_an_entry_was_made_in(self):
        # The check reads every file in both folders, ignored by git or not.
        # Run on the clone the entry was made in, it fails on the key
        # folder, the working ledger and Python's cache. It prints their
        # names and never what a file holds.
        def clean(of):
            to = os.path.join(self.tmp(), "repo")
            shutil.copytree(of, to, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
            return to

        main, mine = clean(TOP), clean(TOP)
        for rel, text in (("v0.2/me/myname/key.json", '{"secret": "not-printed"}'),
                          ("v0.2/myledger/entries/" + "ab" * 32 + ".json", "{}"),
                          ("v0.2/__pycache__/checker.cpython-313.pyc", "cache")):
            path = os.path.join(mine, *rel.split("/"))
            os.makedirs(os.path.dirname(path))
            with open(path, "w") as f:
                f.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check_entries.main(main, mine)
        self.assertEqual(code, 1)
        for line in ("a new folder: v0.2/me/", "not an entry or a proof: v0.2/me/myname/key.json",
                     "a new folder: v0.2/myledger/", "a new folder: v0.2/__pycache__/"):
            self.assertIn(line, out.getvalue())
        self.assertNotIn("not-printed", out.getvalue())
        out = io.StringIO()                                  # two clean checkouts pass
        with contextlib.redirect_stdout(out):
            self.assertEqual(check_entries.main(main, clean(TOP)), 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
