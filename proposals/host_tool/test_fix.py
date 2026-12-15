"""Tests for the proposed host tool fixes: H1, H2, T2.

Run from the top folder:  python3 -m unittest proposals.host_tool.test_fix -v
"""
import os
import random
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from helpers import (REAL, REAL_DIGEST, REAL_ID, Case, box, digest_of, fetch, fix, fp,   # noqa: E402
                     host, patching, run, stamper, tb)
import test_attack_book as ab                                                             # noqa: E402

TOOLS = patching.load([fix("host_tool")])
NEW = TOOLS["host"]


def anchor(folder, eid):
    return tb.row(box.check_ledger(folder), eid)["anchor"]


class RealData(Case):
    """The first entry of this ledger reaches Bitcoin blocks 979414 and 979432."""

    def host_serving(self, proof):
        folder = os.path.join(self.tmp(), "host")
        shutil.copytree(REAL, folder)
        with open(os.path.join(folder, box.PROOFS_DIR, REAL_DIGEST + ".ots"), "wb") as f:
            f.write(proof)
        return folder

    def read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def real_proof(self):
        return self.read(os.path.join(REAL, box.PROOFS_DIR, REAL_DIGEST + ".ots"))

    def test_FIXED_H1_a_later_date_pinned_by_a_host_is_healed_by_an_honest_one(self):
        slow = self.host_serving(ab.without_block(self.real_proof(), 979414))
        for tool, healed in ((host, 979432), (NEW, 979414)):
            copy = os.path.join(self.tmp(), "mine")
            fetch(tool, slow, copy, REAL_ID)
            self.assertEqual(anchor(copy, REAL_ID), 979432)
            said = fetch(tool, REAL, copy, REAL_ID)
            self.assertEqual(anchor(copy, REAL_ID), healed)
        self.assertTrue(any("gave block 979432" in s and "checked block 979414" in s for s in said))

    def test_FIXED_H2_a_proof_of_nothing_pinned_by_a_host_is_healed_by_an_honest_one(self):
        nothing = self.host_serving(ab.bogus_proof(bytes.fromhex(REAL_DIGEST), 979414))
        for tool, healed in ((host, None), (NEW, 979414)):
            copy = os.path.join(self.tmp(), "mine")
            fetch(tool, nothing, copy, REAL_ID)
            self.assertIsNone(anchor(copy, REAL_ID))
            fetch(tool, REAL, copy, REAL_ID)
            self.assertEqual(anchor(copy, REAL_ID), healed)

    def test_HELD_a_host_cannot_move_a_date_later_or_take_it_away(self):
        for served in (ab.without_block(self.real_proof(), 979414),
                       ab.bogus_proof(bytes.fromhex(REAL_DIGEST), 979414)):
            copy = os.path.join(self.tmp(), "mine")
            fetch(NEW, REAL, copy, REAL_ID)
            before = self.read(os.path.join(copy, box.PROOFS_DIR, REAL_DIGEST + ".ots"))
            said = fetch(NEW, self.host_serving(served), copy, REAL_ID)
            self.assertEqual(anchor(copy, REAL_ID), 979414)
            self.assertEqual(self.read(os.path.join(copy, box.PROOFS_DIR, REAL_DIGEST + ".ots")), before)
            self.assertIn("proof    kept the proof that was already there", said)

    def test_FIXED_T2_publish_refuses_an_entry_with_no_date(self):
        mine = os.path.join(self.tmp(), "myledger")
        shutil.copytree(REAL, mine)
        os.remove(os.path.join(mine, box.PROOFS_DIR, REAL_DIGEST + ".ots"))       # not stamped yet
        out = os.path.join(self.tmp(), "public")
        self.assertEqual(run(host.main, "publish", "--ledger", mine, "--to", out, REAL_ID)[0], 0)   # the trap
        out = os.path.join(self.tmp(), "public")
        code, _, err = run(NEW.main, "publish", "--ledger", mine, "--to", out, REAL_ID)
        self.assertEqual(code, 1)
        self.assertIn("no date from a checked Bitcoin block", err)
        self.assertFalse(os.path.exists(out))                                     # nothing was written
        self.assertEqual(run(NEW.main, "publish", "--ledger", mine, "--to", out, REAL_ID, "--undated")[0], 0)
        out = os.path.join(self.tmp(), "public")
        self.assertEqual(run(NEW.main, "publish", "--ledger", REAL, "--to", out, REAL_ID)[0], 0)    # dated: as before
        self.assertEqual(anchor(out, REAL_ID), 979414)


class Mined(Case):
    CHECKERS = (TOOLS["checker"],)

    def test_HELD_whatever_hosts_serve_a_date_in_a_copy_only_moves_earlier(self):
        # One entry, stamped into three blocks. Hosts serve it with every
        # mix of those paths, with a proof of nothing, or with no proof, in
        # a random order. After every fetch the copy's date is the earliest
        # checked block any host has served so far.
        rng = random.Random(979432)
        for case in range(25):
            e = tb.make_entry(tb.key(600 + case), fp(f"e{case}"))
            blocks = sorted(rng.sample(range(10, 400), 3))
            paths, headers = {}, {}
            for b in blocks:
                raw, root, shown = tb.proof_to_block(digest_of(e), b)
                paths[b], headers[b] = raw, (tb.mine_header(root), shown)
            hosts = []
            for _ in range(6):
                kind = rng.choice(("some", "some", "some", "nothing", "none"))
                L = tb.Ledger(self)
                L.put(e)
                served = []
                if kind == "some":
                    served = sorted(rng.sample(blocks, rng.randint(1, 3)))
                    d, tree = box.parse_proof(paths[served[0]])
                    for b in served[1:]:
                        stamper.merge(tree, box.parse_proof(paths[b])[1])
                    L.proof(stamper.serialize_proof(d, tree))
                    for b in served:
                        L.header(b, *headers[b])
                elif kind == "nothing":
                    L.proof(ab.bogus_proof(digest_of(e), rng.choice(blocks)))
                hosts.append((L.dir, served))
            copy, best = os.path.join(self.tmp(), "mine"), None
            for folder, served in hosts:
                fetch(NEW, folder, copy, e["id"].hex())
                if served:
                    best = min(served) if best is None else min(best, min(served))
                self.assertEqual(anchor(copy, e["id"]), best)
