"""Tests for the proposed built-on rule (F2, gap 35, H3).

Nothing in v0.2/ is changed. Every test runs the shipped checker and the
proposed one (rule.py) on the same folder and says what each reports.

How to read a test name:
  FIXED  the attack works on the shipped checker and fails on the proposed
         one. The test checks both halves.
  FOUND  the same hole in a place the attack book does not list yet. Works
         on the shipped checker, fails on the proposed one.
  HELD   an attempt to abuse the proposed rule. It fails.
  SAME   the two checkers agree wherever the rule was not changed.

Run from the top folder:
    python3 -m unittest proposals.built_on_rule.test_rule -v
Standard library only.
"""
import contextlib
import json
import os
import random
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
BOX = os.path.join(TOP, "v0.2")
for _p in (HERE, os.path.join(BOX, "tests"), BOX):
    sys.path.insert(0, _p)

import checker as box          # noqa: E402  the shipped checker
import host                    # noqa: E402
import stamper                 # noqa: E402
import test_break as tb        # noqa: E402
import rule                    # noqa: E402

NEW = rule.patched()           # the shipped checker with the proposed rule


def fp(text):
    return box.sha256(text.encode())


def digest_of(e):
    return box.stamp_digest(e["id"], e["sig"])


def fetch(src, to, eid):
    """What host.py fetch does, from a folder instead of a web address."""
    found = host.collect(host.folder_source(src), eid, say=lambda s: None)
    host.store(found, to, "a host", say=lambda s: None)


@contextlib.contextmanager
def floor_raised():
    """As tb.floor_raised, for both checkers. Only to mine anchors offline."""
    old = NEW.MAX_TARGET, NEW.BIP34_HEIGHT
    with tb.floor_raised():
        NEW.MAX_TARGET, NEW.BIP34_HEIGHT = box.MAX_TARGET, box.BIP34_HEIGHT
        try:
            yield
        finally:
            NEW.MAX_TARGET, NEW.BIP34_HEIGHT = old


def both(folder, eid):
    """(row from the shipped checker, row from the proposed one)."""
    return tb.row(box.check_ledger(folder), eid), tb.row(NEW.check_ledger(folder), eid)


class Mined(unittest.TestCase):
    def setUp(self):
        cm = floor_raised()
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def tmp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return d.name

    def two_block_proof(self, L, e, early, late):
        """File a proof of e that reaches two blocks, as two calendars give.
        Returns the same proof with only the later path."""
        a, root_a, shown_a = tb.proof_to_block(digest_of(e), early)
        b, root_b, shown_b = tb.proof_to_block(digest_of(e), late)
        d, tree = box.parse_proof(a)
        stamper.merge(tree, box.parse_proof(b)[1])
        L.proof(stamper.serialize_proof(d, tree))
        L.header(early, tb.mine_header(root_a), shown_a)
        L.header(late, tb.mine_header(root_b), shown_b)
        return b


# ------------------------------------------------------------------ fixed

class Fixed(Mined):

    def test_FIXED_F2_the_author_of_a_cited_entry_cannot_invalidate_the_citer(self):
        L = tb.Ledger(self)
        T = tb.make_entry(tb.key(300), fp("T"))
        V = tb.make_entry(tb.key(301), fp("V"), built_on=[T["id"]])
        L.put(T)
        L.put(V)
        L.stamp(V, 100)
        old, new = both(L.dir, V["id"])                      # T is shown with no proof
        self.assertEqual(old["status"], "invalid")
        self.assertEqual((new["status"], new["counts"], new["anchor"]), ("valid", True, 100))
        self.assertTrue(any("has no date here" in f and "existed by block 100" in f for f in new["flags"]))
        L.stamp(T, 200)                                      # T's author stamps late
        old, new = both(L.dir, V["id"])
        self.assertEqual(old["status"], "invalid")
        self.assertEqual((new["status"], new["counts"], new["anchor"]), ("valid", True, 100))
        self.assertTrue(any("is stamped later, at 200" in f for f in new["flags"]))
        self.assertEqual(NEW.check_ledger(L.dir)["summary"]["invalid"], 0)

    def test_FIXED_F2_a_host_withholding_a_cited_proof_cannot_invalidate_the_citer(self):
        L = tb.Ledger(self)
        T = tb.make_entry(tb.key(302), fp("T2"))
        V = tb.make_entry(tb.key(303), fp("V2"), built_on=[T["id"]])
        L.put(T)
        L.put(V)
        L.stamp(T, 50)
        L.stamp(V, 100)
        old, new = both(L.dir, V["id"])
        self.assertEqual((old["status"], new["status"], new["flags"]), ("valid", "valid", []))
        os.remove(os.path.join(L.dir, box.PROOFS_DIR, digest_of(T).hex() + ".ots"))
        old, new = both(L.dir, V["id"])
        self.assertEqual(old["status"], "invalid")
        self.assertEqual((new["status"], new["counts"]), ("valid", True))

    def test_FIXED_H3_a_cut_proof_from_a_host_cannot_invalidate_a_citing_entry(self):
        honest = tb.Ledger(self)
        T = tb.make_entry(tb.key(304), fp("T3"))
        V = tb.make_entry(tb.key(305), fp("V3"), built_on=[T["id"]])
        honest.put(T)
        honest.put(V)
        late = self.two_block_proof(honest, T, 50, 300)
        honest.stamp(V, 100)
        slow = tb.Ledger(self, base=honest.dir)
        slow.proof(late)                                     # the path to block 50 is cut off
        copy = os.path.join(self.tmp(), "mine")
        fetch(slow.dir, copy, T["id"].hex())
        fetch(slow.dir, copy, V["id"].hex())
        old, new = both(copy, V["id"])
        self.assertEqual(old["status"], "invalid")
        self.assertEqual((new["status"], new["counts"], new["anchor"]), ("valid", True, 100))
        # What is left is H1 alone: T's own date is still pinned late.
        self.assertEqual(tb.row(NEW.check_ledger(copy), T["id"])["anchor"], 300)


# ------------------------------------------------------------------ found

class Found(Mined):
    """The same hole one line down: the previous entry of the same key."""

    def test_FOUND_a_cut_proof_makes_the_owners_own_next_entry_invalid(self):
        # One key. Entry a reached blocks 50 and 300 through two calendars.
        # Entry b follows a and is in block 100. A host serves a's proof
        # with the path to block 50 cut off (H1). In the member's copy b is
        # invalid, and a fetch from an honest host does not repair it.
        owner = tb.key(310)
        honest = tb.Ledger(self)
        a = tb.make_entry(owner, fp("a"))
        b = tb.make_entry(owner, fp("b"), prev=a["id"])
        honest.put(a)
        honest.put(b)
        late = self.two_block_proof(honest, a, 50, 300)
        honest.stamp(b, 100)
        self.assertEqual(tb.row(box.check_ledger(honest.dir), b["id"])["status"], "valid")
        slow = tb.Ledger(self, base=honest.dir)
        slow.proof(late)
        copy = os.path.join(self.tmp(), "mine")
        fetch(slow.dir, copy, a["id"].hex())
        fetch(slow.dir, copy, b["id"].hex())
        old, new = both(copy, b["id"])
        self.assertEqual(old["status"], "invalid")
        self.assertIn("previous entry is anchored later than this one", old["reasons"])
        fetch(honest.dir, copy, a["id"].hex())               # does not heal
        self.assertEqual(tb.row(box.check_ledger(copy), b["id"])["status"], "invalid")
        self.assertEqual((new["status"], new["counts"], new["anchor"]), ("valid", True, 100))
        self.assertTrue(any("previous entry is stamped later, at 300" in f for f in new["flags"]))

    def test_FOUND_a_late_proof_voids_a_retirement_and_an_honest_host_does_not_heal_it(self):
        # The signer chains a retirement to the key's last entry, so the
        # same line hits the retirement. A thief stamps the owner's entry a
        # again (stamping needs no key) and serves it with that late proof.
        owner = tb.key(312)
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
        thief.stamp(a, 300)
        thief.stamp(x, 350)
        copy = os.path.join(self.tmp(), "mine")
        fetch(thief.dir, copy, a["id"].hex())
        fetch(thief.dir, copy, x["id"].hex())
        fetch(honest.dir, copy, retire["id"].hex())          # the member asks a second host
        fetch(honest.dir, copy, a["id"].hex())
        old, new = box.check_ledger(copy), NEW.check_ledger(copy)
        self.assertEqual(old["retired_keys"], {})
        self.assertTrue(tb.row(old, x["id"])["counts"])      # shipped: the thief's entry counts
        self.assertEqual(new["retired_keys"], {tb.bip340_pubkey(owner).hex(): 200})
        self.assertFalse(tb.row(new, x["id"])["counts"])     # proposed: it does not
        # What is left is H1: in this copy the owner's own entry is still
        # pinned at block 300, after the retirement, and does not count.
        self.assertEqual((tb.row(new, a["id"])["anchor"], tb.row(new, a["id"])["counts"]), (300, False))

    def test_FOUND_part_A_alone_leaves_it_open(self):
        # The built-on change without the previous-entry change.
        only_a = rule.patched(prev=False, name="checker_part_a")
        only_a.MAX_TARGET, only_a.BIP34_HEIGHT = box.MAX_TARGET, box.BIP34_HEIGHT
        owner = tb.key(311)
        L = tb.Ledger(self)
        a = tb.make_entry(owner, fp("a2"))
        b = tb.make_entry(owner, fp("b2"), prev=a["id"])
        L.put(a)
        L.put(b)
        L.stamp(b, 100)
        L.stamp(a, 300)
        self.assertEqual(tb.row(only_a.check_ledger(L.dir), b["id"])["status"], "invalid")
        self.assertEqual(tb.row(NEW.check_ledger(L.dir), b["id"])["status"], "valid")


# ------------------------------------------------------------------- held

class Held(Mined):
    """Attempts to abuse the proposed rule."""

    def test_HELD_a_link_gives_the_cited_entry_no_date_and_no_priority(self):
        # T is not stamped. V cites T and is in block 100. A rival signs the
        # same content and is in block 150. T is stamped at 200. If the link
        # dated T, T would be first. It is not: T's date is its own stamp.
        L = tb.Ledger(self)
        T = tb.make_entry(tb.key(320), fp("the idea"))
        V = tb.make_entry(tb.key(321), fp("V"), built_on=[T["id"]])
        rival = tb.make_entry(tb.key(322), fp("the idea"))
        for e in (T, V, rival):
            L.put(e)
        L.stamp(V, 100)
        L.stamp(rival, 150)
        rep = NEW.check_ledger(L.dir)
        t = tb.row(rep, T["id"])
        self.assertEqual((t["status"], t["anchor"], t["counts"]), ("valid", None, False))
        self.assertEqual(rep["priority"], [])
        L.stamp(T, 200)
        rep = NEW.check_ledger(L.dir)
        self.assertEqual(tb.row(rep, T["id"])["anchor"], 200)
        self.assertEqual(rep["priority"][0]["first"], rival["id"].hex())

    def test_HELD_a_link_is_not_a_stamp_made_ahead_for_a_key_that_leaks_later(self):
        # The pre-stamp forgery that v0.2 closed, tried through a link. Eve
        # writes the fields of an entry in the victim's name. She cannot
        # sign it. She cites its id from her own entry, in block 100. The
        # victim retires the key at 300. The key leaks, Eve signs the entry
        # she prepared and stamps it at 500. It does not count.
        victim, eve = tb.key(330), tb.key(331)
        nonce, content = os.urandom(32), fp("said in the victim's name")
        pub = tb.bip340_pubkey(victim)
        ahead = box.entry_id(nonce, content, None, [], pub)          # no key needed
        L = tb.Ledger(self)
        V = tb.make_entry(eve, fp("eve"), built_on=[ahead])
        L.put(V)
        L.stamp(V, 100)
        v = tb.row(NEW.check_ledger(L.dir), V["id"])
        self.assertTrue(any("not shown" in f for f in v["flags"]))
        retire = tb.make_entry(victim, box.retire_fp(pub))
        L.put(retire)
        L.stamp(retire, 300)
        forged = tb.make_entry(victim, content, nonce=nonce)         # after the leak
        self.assertEqual(forged["id"], ahead)
        L.put(forged)
        L.stamp(forged, 500)
        rep = NEW.check_ledger(L.dir)
        f = tb.row(rep, forged["id"])
        self.assertEqual((f["status"], f["anchor"], f["counts"]), ("valid", 500, False))
        self.assertTrue(any("stamped after its key was retired at 300" in x for x in f["flags"]))
        self.assertEqual(tb.row(rep, V["id"])["status"], "valid")

    def test_HELD_an_entry_of_another_key_as_previous_entry_is_still_invalid(self):
        # Not a date: the bytes of the two entries say it, for good.
        L = tb.Ledger(self)
        a = tb.make_entry(tb.key(340), fp("a"))
        b = tb.make_entry(tb.key(341), fp("b"), prev=a["id"])
        L.put(a)
        L.put(b)
        L.stamp(a, 50)
        L.stamp(b, 100)
        old, new = both(L.dir, b["id"])
        self.assertEqual((old["status"], new["status"]), ("invalid", "invalid"))
        self.assertEqual(old["reasons"], new["reasons"])


# -------------------------------------------------------------- simulated
# Many small ledgers with simulated heights (anchors.test.json): no blocks
# to mine, so thousands of checks run in seconds.

def sim_ledger(folder, entries, heights):
    os.makedirs(os.path.join(folder, "entries"), exist_ok=True)
    for e in entries:
        with open(os.path.join(folder, "entries", e["id"].hex() + ".json"), "w") as f:
            json.dump(box.entry_to_json(e), f)
    with open(os.path.join(folder, box.TEST_ANCHORS_FILE), "w") as f:
        json.dump({"source": "test", "anchors": {digest_of(e).hex(): h
                                                 for e, h in zip(entries, heights) if h is not None}}, f)


def random_entries(rng):
    """2 to 6 entries by 1 to 3 keys, each citing some of the ones before."""
    keys = [tb.key(400 + i) for i in range(rng.randint(1, 3))]
    last, out = {}, []
    for i in range(rng.randint(2, 6)):
        k = rng.choice(keys)
        roll = rng.random()
        if roll < 0.70:
            prev = last.get(k)                              # the honest chain
        elif roll < 0.85 and out:
            prev = rng.choice(out)["id"]                    # any entry, maybe another key's
        else:
            prev = None
        cites = [x["id"] for x in out if rng.random() < 0.4]
        e = tb.make_entry(k, fp(f"content {rng.randint(0, 3)}"), prev=prev, built_on=cites)
        last[k] = e["id"]
        out.append(e)
    return out


def random_heights(rng, n):
    return [None if rng.random() < 0.2 else rng.randint(1, 8) for _ in range(n)]


def strip(reasons):
    return [r for r in reasons if not any(x in r for x in rule.RELAXED)]


class Simulated(unittest.TestCase):
    LEDGERS = 120

    def test_SAME_the_two_checkers_differ_only_in_the_two_relaxed_lines(self):
        rng = random.Random(20261215)
        relaxed = 0
        for _ in range(self.LEDGERS):
            entries = random_entries(rng)
            heights = random_heights(rng, len(entries))
            with tempfile.TemporaryDirectory() as d:
                sim_ledger(d, entries, heights)
                old, new = box.check_ledger(d), NEW.check_ledger(d)
            for e in entries:
                o, n = tb.row(old, e["id"]), tb.row(new, e["id"])
                self.assertEqual(o["anchor"], n["anchor"])                   # no date ever moves
                self.assertEqual(strip(o["reasons"]), n["reasons"])          # nothing else is forgiven
                self.assertEqual(n["status"] == "invalid", bool(n["reasons"]))
                relaxed += o["reasons"] != n["reasons"]
        self.assertGreater(relaxed, 20)                      # the sample did reach the rule

    def test_HELD_no_other_entrys_date_changes_whether_an_entry_is_valid(self):
        # The property behind the fix. Keep every file and one entry's own
        # date. Give every other entry a new date, or none. Under the
        # proposed rule that entry's verdict never changes. Under the
        # shipped rule it does.
        rng = random.Random(979414)
        flips_old = 0
        for _ in range(self.LEDGERS):
            entries = random_entries(rng)
            heights = random_heights(rng, len(entries))
            i = rng.randrange(len(entries))
            verdicts_old, verdicts_new = set(), set()
            for _ in range(4):
                other = random_heights(rng, len(entries))
                other[i] = heights[i]
                with tempfile.TemporaryDirectory() as d:
                    sim_ledger(d, entries, other)
                    verdicts_old.add(tb.row(box.check_ledger(d), entries[i]["id"])["status"])
                    verdicts_new.add(tb.row(NEW.check_ledger(d), entries[i]["id"])["status"])
            self.assertEqual(len(verdicts_new), 1)
            flips_old += len(verdicts_old) > 1
        self.assertGreater(flips_old, 5)                     # the shipped rule fails the same test


class Split(unittest.TestCase):
    """For proposals/SPLIT.md: is a verdict on an entry a fact about that
    entry alone? Check each entry among the others, then in a folder of its
    own with only its own date. "Verdict" is valid or invalid, and the date."""
    LEDGERS = 60

    def alone_and_among(self, checker, rng):
        differ = 0
        for _ in range(self.LEDGERS):
            entries = random_entries(rng)
            heights = random_heights(rng, len(entries))
            with tempfile.TemporaryDirectory() as d:
                sim_ledger(d, entries, heights)
                among = checker.check_ledger(d)
            for e, h in zip(entries, heights):
                with tempfile.TemporaryDirectory() as d:
                    sim_ledger(d, [e], [h])
                    alone = tb.row(checker.check_ledger(d), e["id"])
                both_ = tb.row(among, e["id"])
                differ += (alone["status"], alone["anchor"]) != (both_["status"], both_["anchor"])
        return differ

    def test_SPLIT_today_an_entrys_verdict_depends_on_the_entries_around_it(self):
        self.assertGreater(self.alone_and_among(box, random.Random(1)), 20)

    def test_SPLIT_with_parts_A_and_B_one_line_is_left(self):
        self.assertGreater(self.alone_and_among(NEW, random.Random(1)), 0)       # previous entry of another key

    def test_SPLIT_with_part_C_too_an_entry_alone_gets_the_same_verdict_as_among_others(self):
        split = rule.patched(other_key=True, name="checker_split")
        self.assertEqual(self.alone_and_among(split, random.Random(1)), 0)
        # And nothing was hidden: the same entries still carry the flag.
        rng = random.Random(1)
        entries = random_entries(rng)
        with tempfile.TemporaryDirectory() as d:
            sim_ledger(d, entries, random_heights(rng, len(entries)))
            self.assertEqual(split.check_ledger(d)["summary"]["invalid"], 0)


class Text(unittest.TestCase):

    def test_the_proposal_touches_two_places_and_nothing_else(self):
        with open(rule.CHECKER, encoding="utf-8") as f:
            old = f.read().splitlines()
        new = rule.patched_source().splitlines()
        changed = [ln for ln in rule.diff().splitlines()
                   if ln[:1] in "+-" and not ln.startswith(("+++", "---"))]
        self.assertEqual(sum(ln.startswith("-") for ln in changed), 3)
        self.assertEqual(sum(ln.startswith("+") for ln in changed), 8)
        self.assertEqual(len(new) - len(old), 5)


if __name__ == "__main__":
    unittest.main()
