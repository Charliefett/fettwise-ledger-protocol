"""Tests for the proposed header chain check (R6).

Run from the top folder:  python3 -m unittest proposals.header_chain.test_chain -v

Every block here is mined in the test, with the work floor raised for the
length of the test, as in the book's other mined tests. The check was not
run on real Bitcoin headers: it needs the headers from the first block a
ledger uses up to a tip, and this session could not reach a node or a
block explorer.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from helpers import Case, box, digest_of, fp, run, tb   # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chain                                            # noqa: E402


def mine(prev, root, t=1_765_000_000):
    """A header that follows `prev` (the hash of the block before it)."""
    target = box.header_target(b"\x00" * 72 + tb.EASY_BITS.to_bytes(4, "little") + b"\x00" * 4)
    for nonce in range(1 << 20):
        h = (b"\x00\x00\x00\x20" + prev + root + t.to_bytes(4, "little")
             + tb.EASY_BITS.to_bytes(4, "little") + nonce.to_bytes(4, "little"))
        if int.from_bytes(chain.block_hash(h), "little") <= target:
            return h
    raise RuntimeError("could not mine")


class Chain(Case):
    FIRST, TIP, USED = 100, 110, 105

    def build(self):
        """An honest ledger with one entry in block 105, and the chain 100 to 110."""
        L = tb.Ledger(self)
        e = tb.make_entry(tb.key(700), fp("honest"))
        L.put(e)
        raw, root, shown = tb.proof_to_block(digest_of(e), self.USED)
        headers, prev = [], bytes(32)
        for height in range(self.FIRST, self.TIP + 1):
            h = mine(prev, root if height == self.USED else box.sha256(str(height).encode()))
            headers.append(h)
            prev = chain.block_hash(h)
        L.proof(raw)
        L.header(self.USED, headers[self.USED - self.FIRST], shown)
        return L, e, {"first": self.FIRST, "headers": [h.hex() for h in headers]}, prev[::-1].hex()

    def cli(self, L, obj, height, tip):
        path = os.path.join(self.tmp(), "chain.json")
        with open(path, "w") as f:
            json.dump(obj, f)
        return run(chain.main, L.dir, path, str(height), tip)

    def test_HELD_an_honest_ledger_is_on_the_chain(self):
        L, e, obj, tip = self.build()
        self.assertEqual(tb.row(L.check(), e["id"])["anchor"], self.USED)
        self.assertEqual(chain.check(L.dir, obj, self.TIP, tip)[0], {self.USED: "on the chain"})
        code, out, _ = self.cli(L, obj, self.TIP, tip)
        self.assertEqual(code, 0)
        self.assertIn(tip, out)

    def test_FIXED_R6_a_block_with_the_work_that_is_not_in_the_chain_is_refused(self):
        # The forger does the work for one block of their own and states
        # height 103 in it. The checker dates the entry by it. The chain
        # check does not: the block at 103 on the way to the tip is another.
        L, e, obj, tip = self.build()
        forged = tb.make_entry(tb.key(701), fp("backdated"))
        L.put(forged)
        L.stamp(forged, 103)                                 # a block of the forger's own, with the work
        row = tb.row(L.check(), forged["id"])
        self.assertEqual((row["status"], row["anchor"], row["counts"]), ("valid", 103, True))    # R6
        self.assertEqual(chain.check(L.dir, obj, self.TIP, tip)[0],
                         {103: "NOT on the chain", self.USED: "on the chain"})
        self.assertEqual(self.cli(L, obj, self.TIP, tip)[0], 1)

    def test_HELD_the_forgers_own_chain_ends_at_another_tip(self):
        # The forger links their block into a chain of their own. It holds
        # together, and it ends at a hash that is not the reader's tip.
        L, e, obj, tip = self.build()
        own, prev = [], bytes(32)
        for height in range(self.FIRST, self.TIP + 1):
            own.append(mine(prev, box.sha256(b"forged" + str(height).encode())))
            prev = chain.block_hash(own[-1])
        with self.assertRaisesRegex(box.Bad, "not at the tip you named"):
            chain.check(L.dir, {"first": self.FIRST, "headers": [h.hex() for h in own]}, self.TIP, tip)

    def test_HELD_a_swapped_header_breaks_the_chain(self):
        L, e, obj, tip = self.build()
        swapped = dict(obj, headers=list(obj["headers"]))
        swapped["headers"][3] = mine(bytes(32), box.sha256(b"swap")).hex()
        with self.assertRaisesRegex(box.Bad, "the chain breaks at height 103"):
            chain.check(L.dir, swapped, self.TIP, tip)

    def test_HELD_a_chain_that_stops_short_or_starts_late_does_not_pass(self):
        L, e, obj, tip = self.build()
        with self.assertRaisesRegex(box.Bad, "not at the tip"):
            chain.check(L.dir, dict(obj, headers=obj["headers"][:-1]), self.TIP, tip)
        late = {"first": self.USED + 1, "headers": obj["headers"][self.USED + 1 - self.FIRST:]}
        self.assertEqual(chain.check(L.dir, late, self.TIP, tip)[0], {self.USED: "outside the chain file"})
        self.assertEqual(self.cli(L, late, self.TIP, tip)[0], 1)

    def test_HELD_a_header_under_the_work_floor_is_refused_in_a_chain_too(self):
        L, e, obj, tip = self.build()
        self.addCleanup(setattr, box, "MAX_TARGET", box.MAX_TARGET)
        box.MAX_TARGET = 2 ** 180                            # the floor as shipped
        with self.assertRaisesRegex(box.Bad, "too little work"):
            chain.check(L.dir, obj, self.TIP, tip)
