"""Break attempt on the v0.2 box (December 7, 2026), kept as tests.

A test named BREAK passes when the attack WORKS, so a passing BREAK test is
an open hole. A test named HELD is an attack that fails.

The attempt was run against main at 7442ee98caec9493aee5c857d9eae09f91c75715.
There, the height of a block was a label, and the tests now named HELD_F1,
HELD_F5 and HELD_N1 were BREAK tests that passed. A header is now used at a
height only when the block's first transaction states that height (SPEC.md,
section 5). Still open, and still named BREAK: F2 and F6.

Standard library only: entries are signed here with a small BIP-340 signer
written from the BIP and checked against the official vectors, so these tests
run without coincurve.

Two kinds of test:
  * RealData*: real Bitcoin data already in this repository (the first-stamp
    entry and its proof to block 979188; the real proof and header of block
    979155). The checker runs exactly as shipped, work floor included.
  * Mined*: the work floor (checker.MAX_TARGET) is raised and the lowest
    height a block can state (checker.BIP34_HEIGHT) is lowered for the length
    of the test, so that a block can be mined in milliseconds at a low height.
    This is only to build honest anchors for the victim and the attacker
    offline. Each mined block states its true height, as a real block does.

Run from the box folder:   python3 -m unittest tests.test_break -v
"""
import contextlib
import csv
import hashlib
import subprocess
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import checker as box          # noqa: E402
import host                    # noqa: E402
import stamper                 # noqa: E402

FIRST = os.path.join(ROOT, "first-stamp", "ledger")
FIRST_ID = "f1cddf00e2c87e1923d1bfd7fc8428c83bedd31adb604d049f05f218c9c61ef0"
FIRST_DIGEST = "7bacbad1f1d44a6592d0230f9842f3adb0ec6cc81128d13697750616104f01a3"
VEC = os.path.join(HERE, "vectors")
with open(os.path.join(VEC, "real-header-block-979155.json")) as _f:
    REAL_155 = json.load(_f)


# ------------------------------------------------------------- BIP-340 sign
# Written from the BIP-340 reference code. Checked against the official
# vectors below before any test relies on it.

def _bytes_from_int(x):
    return x.to_bytes(32, "big")


def _xonly(pt):
    return _bytes_from_int(pt[0])


def bip340_pubkey(sk):
    return _xonly(box._point_mul(box._G, int.from_bytes(sk, "big")))


def bip340_sign(sk, msg, aux=b"\x00" * 32):
    d0 = int.from_bytes(sk, "big")
    if not 1 <= d0 < box._N:
        raise ValueError("secret key out of range")
    P = box._point_mul(box._G, d0)
    d = d0 if P[1] % 2 == 0 else box._N - d0
    t = bytes(a ^ b for a, b in zip(_bytes_from_int(d), box._tagged_hash("BIP0340/aux", aux)))
    k0 = int.from_bytes(box._tagged_hash("BIP0340/nonce", t + _xonly(P) + msg), "big") % box._N
    if k0 == 0:
        raise ValueError("nonce is zero")
    R = box._point_mul(box._G, k0)
    k = k0 if R[1] % 2 == 0 else box._N - k0
    e = int.from_bytes(box._tagged_hash("BIP0340/challenge", _xonly(R) + _xonly(P) + msg), "big") % box._N
    return _xonly(R) + _bytes_from_int((k + e * d) % box._N)


def key(n):
    """A throwaway test key from a small number. Never a real key."""
    return hashlib.sha256(b"fettwise/test/break/" + str(n).encode()).digest()


def make_entry(sk, content_fp, prev=None, built_on=(), not_before=None, nonce=None):
    nonce = nonce or os.urandom(32)
    pub = bip340_pubkey(sk)
    eid = box.entry_id(nonce, content_fp, prev, list(built_on), pub, not_before)
    return {"nonce": nonce, "content_fp": content_fp, "prev": prev, "built_on": list(built_on),
            "pubkey": pub, "not_before": not_before, "id": eid, "sig": bip340_sign(sk, eid, os.urandom(32))}


# ------------------------------------------------------------ OTS builders

def varuint(n):
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def varbytes(b):
    return varuint(len(b)) + b


def coinbase(height):
    """The first transaction of a made-up block. It states the block's height (BIP 34)."""
    script = box.height_script(height) + b"/break test/"
    return (b"\x01\x00\x00\x00" + b"\x01" + b"\x00" * 32 + b"\xff" * 4 + bytes([len(script)]) + script
            + b"\xff" * 4 + b"\x01" + b"\x00" * 8 + b"\x00" + b"\x00" * 4)


def proof_to_block(digest, height, salt=None):
    """A minimal OpenTimestamps proof into a made-up block `height`:
    digest -> append(salt) -> sha256 -> beside the block's first transaction
    -> sha256 -> sha256 -> Bitcoin(height).
    Returns (proof bytes, the merkle root it arrives at, what shows the
    block's height: (first transaction, branch))."""
    salt = salt or os.urandom(16)
    beside = hashlib.sha256(digest + salt).digest()
    tx = coinbase(height)
    txid = box.sha256(box.sha256(tx))
    root = box.sha256(box.sha256(txid + beside))
    leaf = b"\x00" + box.ATT_BITCOIN + varbytes(varuint(height))
    node = (bytes([box.OP_APPEND]) + varbytes(salt) + bytes([box.OP_SHA256])
            + bytes([box.OP_PREPEND]) + varbytes(txid) + bytes([box.OP_SHA256, box.OP_SHA256]) + leaf)
    raw = box.PROOF_MAGIC + b"\x01" + bytes([box.OP_SHA256]) + digest + node
    return raw, root, (tx, [beside])


def relabel(raw, old, new):
    """Change the height inside a proof's Bitcoin attestation. Nothing commits to it."""
    a = box.ATT_BITCOIN + varbytes(varuint(old))
    assert raw.count(a) >= 1, "no Bitcoin attestation at that height"
    return raw.replace(a, box.ATT_BITCOIN + varbytes(varuint(new)))


EASY_BITS = 0x207FFFFF          # regtest difficulty: about one hash in two passes


def mine_header(merkle_root, t=1_765_000_000):
    """A header with merkle_root that meets EASY_BITS. Needs the floor raised."""
    target = box.header_target(b"\x00" * 72 + EASY_BITS.to_bytes(4, "little") + b"\x00" * 4)
    for nonce in range(1 << 20):
        h = (b"\x00\x00\x00\x20" + b"\x00" * 32 + merkle_root + t.to_bytes(4, "little")
             + EASY_BITS.to_bytes(4, "little") + nonce.to_bytes(4, "little"))
        if int.from_bytes(box.sha256(box.sha256(h)), "little") <= target:
            return h
    raise RuntimeError("could not mine")


@contextlib.contextmanager
def floor_raised():
    old = box.MAX_TARGET, box.BIP34_HEIGHT
    box.MAX_TARGET, box.BIP34_HEIGHT = 2 ** 256, 0
    try:
        yield
    finally:
        box.MAX_TARGET, box.BIP34_HEIGHT = old


# ------------------------------------------------------------ ledger files

class Ledger:
    def __init__(self, case, base=None):
        self._tmp = tempfile.TemporaryDirectory()
        case.addCleanup(self._tmp.cleanup)
        self.dir = os.path.join(self._tmp.name, "ledger")
        if base:
            shutil.copytree(base, self.dir)
        else:
            os.makedirs(os.path.join(self.dir, "entries"))
        self.headers, self.shown = {}, {}        # shown: height -> what shows the header is that block
        hp = os.path.join(self.dir, box.HEADERS_FILE)
        if os.path.exists(hp):
            with open(hp) as f:
                obj = json.load(f)
            self.headers = {int(k): v for k, v in obj["headers"].items()}
            self.shown = {int(k): v for k, v in obj.get("heights", {}).items()}

    def put(self, e):
        with open(os.path.join(self.dir, "entries", e["id"].hex() + ".json"), "w") as f:
            json.dump(box.entry_to_json(e), f)

    def proof(self, raw, name=None):
        os.makedirs(os.path.join(self.dir, box.PROOFS_DIR), exist_ok=True)
        digest = raw[len(box.PROOF_MAGIC) + 2:len(box.PROOF_MAGIC) + 34]
        with open(os.path.join(self.dir, box.PROOFS_DIR, (name or digest.hex()) + ".ots"), "wb") as f:
            f.write(raw)

    def header(self, height, header, shown=None):
        """File a header under a height, with what is offered to show its height."""
        self.headers[height] = header if isinstance(header, str) else header.hex()
        if isinstance(shown, tuple):
            shown = {"coinbase": shown[0].hex(), "branch": [b.hex() for b in shown[1]]}
        if shown is not None:
            self.shown[height] = shown
        self.header_write()

    def header_write(self):
        with open(os.path.join(self.dir, box.HEADERS_FILE), "w") as f:
            json.dump({"source": "test", "headers": {str(h): v for h, v in sorted(self.headers.items())},
                       "heights": {str(h): v for h, v in sorted(self.shown.items()) if h in self.headers}}, f)

    def stamp(self, e, height, label=None):
        """Honest proof of e's stamp digest to a freshly mined block, filed at
        `label` (default: the height it was mined at). Needs floor_raised()."""
        raw, root, shown = proof_to_block(box.stamp_digest(e["id"], e["sig"]), height)
        if label is not None:
            raw = relabel(raw, height, label)
        self.proof(raw)
        self.header(height if label is None else label, mine_header(root), shown)

    def check(self):
        return box.check_ledger(self.dir)

    def main_exit(self, *extra):
        """Run the checker exactly as a member would, in its own process."""
        p = subprocess.run([sys.executable, os.path.join(ROOT, "checker.py"), "ledger", self.dir, *extra],
                           capture_output=True, text=True)
        return p.returncode, p.stdout


def row(rep, eid):
    eid = eid.hex() if isinstance(eid, bytes) else eid
    return next(r for r in rep["entries"] if r["id"] == eid)


def real_first_proof():
    with open(os.path.join(FIRST, "proofs", FIRST_DIGEST + ".ots"), "rb") as f:
        return f.read()


def real_header(height):
    if height == 979155:
        return REAL_155["header"]
    with open(os.path.join(FIRST, box.HEADERS_FILE)) as f:
        return json.load(f)["headers"][str(height)]


def real_shown(height):
    """What shows a real block's real height: its first transaction and branch."""
    if height == 979155:
        return {"coinbase": REAL_155["coinbase"], "branch": REAL_155["branch"]}
    with open(os.path.join(FIRST, box.HEADERS_FILE)) as f:
        return json.load(f)["heights"][str(height)]


# ===================================================================== tests

class SignerSelfCheck(unittest.TestCase):
    """The test signer must match BIP-340 before any break relies on it."""

    def test_official_vectors(self):
        with open(os.path.join(VEC, "bip340-test-vectors.csv")) as f:
            rows = [r for r in csv.DictReader(f) if r["secret key"]]
        self.assertGreaterEqual(len(rows), 4)
        for r in rows:
            sk = bytes.fromhex(r["secret key"])
            self.assertEqual(bip340_pubkey(sk).hex().upper(), r["public key"])
            sig = bip340_sign(sk, bytes.fromhex(r["message"]), bytes.fromhex(r["aux_rand"]))
            self.assertEqual(sig.hex().upper(), r["signature"], r["index"])


class RealDataBackdate(unittest.TestCase):
    """F1, N1, F5 as they were found on main at 7442ee9: the height in a
    proof's Bitcoin attestation and the height key in bitcoin-headers.json
    were labels, and nothing tied a header to a height. A header is now used
    at a height only when its block's first transaction states that height.
    Each test runs the attack with the best the attacker has: the real block
    and the real thing that shows its real height."""

    def relabeled_first_stamp(self, new, shown=True):
        L = Ledger(self, FIRST)
        L.proof(relabel(real_first_proof(), 979188, new))
        L.headers = {new: real_header(979188)}
        L.shown = {new: real_shown(979188)} if shown else {}
        L.header_write()
        return L

    def test_HELD_F1_real_stamp_backdated_79_blocks(self):
        for shown in (True, False):
            L = self.relabeled_first_stamp(979000, shown)
            rep = L.check()
            r = row(rep, FIRST_ID)
            self.assertEqual((r["anchor"], r["counts"]), (None, False))
            self.assertEqual(rep["blocks"], {})
            code, out = L.main_exit()
            self.assertNotIn("anchor 979000", out)
            self.assertIn("states another height" if shown else "nothing on file shows", out)
            self.assertEqual(code, 1 if shown else 0)        # a false file fails the run; a bare header dates nothing

    def test_HELD_F1_real_stamp_backdated_to_genesis_height(self):
        L = self.relabeled_first_stamp(0)
        r = row(L.check(), FIRST_ID)
        self.assertEqual((r["status"], r["anchor"], r["counts"]), ("valid", None, False))
        code, out = L.main_exit()
        self.assertEqual(code, 1)
        self.assertNotIn("block 0  ", out)

    def test_HELD_F1_not_before_forward_dated_with_real_header(self):
        real_hash = bytes.fromhex(REAL_155["hash"])
        e = make_entry(key(1), box.sha256(b"forward-dated"), not_before=(999999, real_hash))
        L = Ledger(self)
        L.put(e)
        L.header(999999, REAL_155["header"], real_shown(979155))
        r = row(L.check(), e["id"])
        self.assertEqual(r["not_before"]["status"], "unchecked")
        code, out = L.main_exit()
        self.assertNotIn("signed after Bitcoin block 999999", out)
        self.assertIn("states another height", out)

    def test_HELD_F1_the_true_height_still_checks(self):
        L = Ledger(self, FIRST)                              # nothing relabeled
        r = row(L.check(), FIRST_ID)
        self.assertEqual((r["status"], r["anchor"], r["counts"]), ("valid", 979188, True))
        self.assertEqual(L.main_exit()[0], 0)

    def test_HELD_F5_the_headers_file_cannot_give_the_date_to_another_proof(self):
        # One ledger, two real proofs: the real seal at 979155 (tests/vectors)
        # and the first stamp relabeled to 979155. One header slot per height.
        L = self.relabeled_first_stamp(979155)
        with open(os.path.join(VEC, "real-proof-block-979155.ots"), "rb") as f:
            L.proof(f.read())
        # The attacker's header in the slot: it is not block 979155, so it
        # dates nothing. Whoever writes the file can still leave a date out.
        rep = L.check()
        self.assertIsNone(row(rep, FIRST_ID)["anchor"])
        self.assertEqual(rep["summary"]["seals"], 0)
        self.assertEqual(L.main_exit()[0], 1)
        # The honest header in the slot: the seal has its date.
        L.headers, L.shown = {979155: REAL_155["header"]}, {979155: real_shown(979155)}
        L.header_write()
        rep = L.check()
        self.assertEqual(rep["summary"]["seals"], 1)
        self.assertIsNone(row(rep, FIRST_ID)["anchor"])

    def test_HELD_F1_host_fetch_does_not_carry_the_relabel(self):
        hostdir = self.relabeled_first_stamp(979000).dir
        copy = os.path.join(tempfile.mkdtemp(), "copy")
        self.addCleanup(shutil.rmtree, os.path.dirname(copy))
        quiet = lambda *a, **k: None
        found = host.collect(host.folder_source(hostdir), FIRST_ID, say=quiet)
        self.assertEqual(found["headers"], {})
        host.store(found, copy, "a host", say=quiet)
        self.assertFalse(os.path.exists(os.path.join(copy, box.HEADERS_FILE)))
        self.assertIsNone(row(box.check_ledger(copy), FIRST_ID)["anchor"])

    def test_HELD_F5_a_host_cannot_hold_a_header_slot_in_a_member_copy(self):
        honest = {979155: bytes.fromhex(REAL_155["header"])}
        shown = {979155: (bytes.fromhex(REAL_155["coinbase"]), [bytes.fromhex(b) for b in REAL_155["branch"]])}
        # Through the host tool: the relabeled header never reaches the copy.
        hostdir = self.relabeled_first_stamp(979155).dir
        copy = os.path.join(tempfile.mkdtemp(), "copy")
        self.addCleanup(shutil.rmtree, os.path.dirname(copy))
        quiet = lambda *a, **k: None
        host.store(host.collect(host.folder_source(hostdir), FIRST_ID, say=quiet), copy, "a host", say=quiet)
        stamper.save_headers(copy, honest, "honest", shown)
        self.assertEqual(box.load_headers(copy)[1], honest)
        # Written into the file by hand: it is dropped when the real block arrives.
        squat = self.relabeled_first_stamp(979155)
        stamper.save_headers(squat.dir, honest, "honest", shown)
        self.assertEqual(box.load_headers(squat.dir)[1], honest)
        # A header is not written at all without what shows its height.
        with self.assertRaises(box.Bad):
            stamper.save_headers(copy, {979188: bytes.fromhex(real_header(979188))}, "bare", {})

    def test_HELD_N1_an_unstamped_entry_cannot_claim_a_header_slot_on_a_host(self):
        # Found by the independent review. An entry with no proof names
        # not_before = (979188, hash of real block 979155) and carries block
        # 979155's header under 979188.
        e = make_entry(key(60), box.sha256(b"slot squatter"),
                       not_before=(979188, bytes.fromhex(REAL_155["hash"])))
        bad = Ledger(self)
        bad.put(e)
        bad.header(979188, REAL_155["header"], real_shown(979155))
        os.makedirs(os.path.join(bad.dir, box.PROOFS_DIR))
        copy = os.path.join(tempfile.mkdtemp(), "copy")
        self.addCleanup(shutil.rmtree, os.path.dirname(copy))
        quiet = lambda *a, **k: None
        host.store(host.collect(host.folder_source(bad.dir), e["id"].hex(), say=quiet), copy, "host A", say=quiet)
        self.assertEqual(row(box.check_ledger(copy), e["id"])["not_before"]["status"], "unchecked")
        honest = host.collect(host.folder_source(FIRST), FIRST_ID, say=quiet)
        host.store(honest, copy, "host B", say=quiet)
        self.assertEqual(row(box.check_ledger(copy), FIRST_ID)["anchor"], 979188)


class HeightProof(unittest.TestCase):
    """Ways to pass off a block as a block of another height, on real block 979155."""

    def setUp(self):
        self.header = bytes.fromhex(REAL_155["header"])
        self.tx = bytes.fromhex(REAL_155["coinbase"])
        self.branch = [bytes.fromhex(b) for b in REAL_155["branch"]]

    def refused(self, height, tx, branch, why):
        with self.assertRaises(box.Bad) as caught:
            box.check_height(self.header, height, tx, branch)
        self.assertIn(why, str(caught.exception))

    def test_HELD_the_real_block_shows_its_real_height_and_no_other(self):
        box.check_height(self.header, 979155, self.tx, self.branch)
        for height in (979154, 979156, 979155 + 256, 979155 + 65536, 0, 227930, 2**32):
            self.refused(height, self.tx, self.branch, "height")

    def test_HELD_a_node_inside_the_tree_is_not_a_first_transaction(self):
        # The 64 bytes that hash to the second level of the tree, offered as
        # the transaction. They do hash up to the header's merkle root.
        inner = box.sha256(box.sha256(self.tx)) + self.branch[0]
        node = box.sha256(box.sha256(inner))
        for other in self.branch[1:]:
            node = box.sha256(box.sha256(node + other))
        self.assertEqual(node, self.header[36:68])
        self.refused(979155, inner, self.branch[1:], "not a block's first transaction")

    def test_HELD_the_transaction_with_its_witness_data(self):
        wide = self.tx[:4] + b"\x00\x01" + self.tx[4:-4] + b"\x01\x20" + bytes(32) + self.tx[-4:]
        self.refused(979155, wide, self.branch, "without witness data")
        self.assertEqual(stamper.strip_witness(wide), self.tx)
        self.assertEqual(stamper.strip_witness(self.tx), self.tx)

    def test_HELD_a_block_below_the_first_height_that_states_itself(self):
        old = box.MAX_TARGET
        box.MAX_TARGET = 2 ** 256                        # the work floor only; the height floor stays
        self.addCleanup(setattr, box, "MAX_TARGET", old)
        for height in (box.BIP34_HEIGHT - 1, box.BIP34_HEIGHT):
            raw, root, shown = proof_to_block(box.sha256(b"y"), height)
            header = mine_header(root)
            if height == box.BIP34_HEIGHT:
                box.check_height(header, height, *shown)
            else:
                with self.assertRaises(box.Bad):
                    box.check_height(header, height, *shown)

    def test_HELD_another_transaction_or_another_path(self):
        other_tx = self.tx[:-4] + b"\x01\x00\x00\x00"                      # one field changed
        self.refused(979155, other_tx, self.branch, "does not commit")
        self.refused(979155, self.tx, self.branch[:-1], "does not commit")
        self.refused(979155, self.tx, self.branch[::-1], "does not commit")
        self.refused(979155, self.tx, self.branch + [bytes(32)], "does not commit")
        self.refused(979155, self.tx, [b[:31] for b in self.branch], "32 bytes")

    def test_HELD_a_transaction_that_states_the_height_but_is_not_in_the_block(self):
        fake = coinbase(979000)
        self.refused(979000, fake, self.branch, "does not commit")
        self.refused(979000, fake, [], "does not commit")

    def test_HELD_a_header_without_the_work(self):
        broken = bytearray(self.header)
        broken[79] ^= 1
        with self.assertRaises(box.Bad):
            box.check_height(bytes(broken), 979155, self.tx, self.branch)

    def test_HELD_a_made_up_block_below_the_work_floor(self):
        with floor_raised():
            raw, root, shown = proof_to_block(box.sha256(b"x"), 979000)
            cheap = mine_header(root)
            box.check_height(cheap, 979000, *shown)                        # passes only with the floor raised
        with self.assertRaises(box.Bad):
            box.check_height(cheap, 979000, *shown)


class MinedLogic(unittest.TestCase):
    """What F1 did to priority and retirement, and F2, which is still open.
    Floor raised only to mine honest anchors offline; see the module docstring."""

    def setUp(self):
        cm = floor_raised()
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)

    def test_HELD_F1_priority_theft_without_the_content(self):
        content_fp = box.sha256(b"the victim's idea")       # attacker never holds the content
        L = Ledger(self)
        victim = make_entry(key(10), content_fp)
        thief = make_entry(key(11), content_fp)             # fingerprint copied from the victim's entry
        L.put(victim)
        L.put(thief)
        L.stamp(victim, 100)                                # honest: victim first, at 100
        L.stamp(thief, 200, label=50)                       # honest stamp at 200, relabeled to 50
        rep = L.check()
        self.assertEqual((row(rep, victim["id"])["anchor"], row(rep, thief["id"])["anchor"]), (100, None))
        self.assertTrue(row(rep, victim["id"])["counts"])
        self.assertFalse(row(rep, thief["id"])["counts"])

    def test_HELD_F1_key_thief_cannot_backdate_a_retirement(self):
        owner = key(20)
        L = Ledger(self)
        a = make_entry(owner, box.sha256(b"owner work 1"))
        b = make_entry(owner, box.sha256(b"owner work 2"), prev=a["id"])
        retire = make_entry(owner, box.retire_fp(bip340_pubkey(owner)))   # no prev: a fork is only flagged
        for e in (a, b, retire):
            L.put(e)
        L.stamp(a, 100)
        L.stamp(b, 150)
        L.stamp(retire, 300, label=99)                      # thief stamps now, relabels to 99
        rep = L.check()
        self.assertEqual((row(rep, a["id"])["anchor"], row(rep, b["id"])["anchor"]), (100, 150))
        self.assertTrue(row(rep, a["id"])["counts"])
        self.assertTrue(row(rep, b["id"])["counts"])
        self.assertIsNone(row(rep, retire["id"])["anchor"])

    def test_BREAK_F2_author_of_a_cited_entry_invalidates_the_citer(self):
        # T's author shows T's id; V builds on it and is stamped at 100.
        # T's author stamps T only afterwards (block 200). V becomes INVALID,
        # although V's own anchor already proves T's id existed by block 100.
        L = Ledger(self)
        T = make_entry(key(30), box.sha256(b"T"))
        V = make_entry(key(31), box.sha256(b"V"), built_on=[T["id"]])
        L.put(T)
        L.put(V)
        L.stamp(V, 100)
        rep = L.check()
        self.assertEqual(row(rep, V["id"])["status"], "invalid")      # T shown, no proof
        L.stamp(T, 200)
        rep = L.check()
        self.assertEqual(row(rep, V["id"])["status"], "invalid")      # T stamped late
        self.assertEqual(rep["summary"]["invalid"], 1)

    def test_BREAK_F2_host_withholding_a_cited_proof_turns_an_honest_entry_invalid(self):
        L = Ledger(self)
        T = make_entry(key(32), box.sha256(b"T2"))
        V = make_entry(key(33), box.sha256(b"V2"), built_on=[T["id"]])
        L.put(T)
        L.put(V)
        L.stamp(T, 50)
        L.stamp(V, 100)
        self.assertEqual(row(L.check(), V["id"])["status"], "valid")
        os.remove(os.path.join(L.dir, box.PROOFS_DIR,
                               box.stamp_digest(T["id"], T["sig"]).hex() + ".ots"))
        self.assertEqual(row(L.check(), V["id"])["status"], "invalid")
        # Removing T's entry file instead only flags V. Showing T without its
        # proof is worse for V than not showing T at all.
        L2 = Ledger(self)
        L2.put(V)
        L2.stamp(V, 100)
        self.assertEqual(row(L2.check(), V["id"])["status"], "valid")


class SimulatedAnchors(unittest.TestCase):

    def test_BREAK_F6_simulated_heights_pass_with_exit_code_0(self):
        L = Ledger(self)
        e = make_entry(key(40), box.sha256(b"anything"))
        L.put(e)
        d = box.stamp_digest(e["id"], e["sig"]).hex()
        with open(os.path.join(L.dir, box.TEST_ANCHORS_FILE), "w") as f:
            json.dump({"source": "anything", "anchors": {d: 0}}, f)
        code, _ = L.main_exit()
        self.assertEqual(code, 0)
        code, out = L.main_exit("--json")
        rep = json.loads(out)
        r = row(rep, e["id"])
        self.assertEqual((r["status"], r["anchor"], r["counts"]), ("valid", 0, True))
        self.assertEqual(rep["summary"]["count"], 1)
        # The only machine-readable sign is a free-text field.
        self.assertIn("simulated", rep["anchor_note"])


class Held(unittest.TestCase):
    """Attacks tried that the checker stopped."""

    def setUp(self):
        self.e = make_entry(key(50), box.sha256(b"held"))

    def bad(self, obj):
        with self.assertRaises(box.Bad):
            box.verify_entry(box.parse_entry(obj))

    def test_HELD_forged_signature(self):
        j = box.entry_to_json(self.e)
        j["sig"] = os.urandom(64).hex()
        self.bad(j)

    def test_HELD_signature_malleation(self):
        sig = self.e["sig"]
        s = int.from_bytes(sig[32:], "big")
        for s2 in (box._N - s, s + box._N if s + box._N < 2 ** 256 else s):
            j = box.entry_to_json(self.e)
            j["sig"] = (sig[:32] + s2.to_bytes(32, "big")).hex()
            if j["sig"] != sig.hex():
                self.bad(j)

    def test_HELD_swap_any_signed_field(self):
        for field in ("nonce", "content_fp", "pubkey"):
            j = box.entry_to_json(self.e)
            j[field] = os.urandom(32).hex()
            self.bad(j)
        j = box.entry_to_json(self.e)
        j["built_on"] = [os.urandom(32).hex()]
        self.bad(j)
        j = box.entry_to_json(self.e)
        j["not_before"] = {"height": 1, "block": "00" * 32}
        self.bad(j)

    def test_HELD_signature_from_another_entry_replayed(self):
        other = make_entry(key(50), box.sha256(b"other"))
        j = box.entry_to_json(self.e)
        j["sig"] = other["sig"].hex()
        self.bad(j)

    def test_HELD_another_entrys_proof_gives_no_date(self):
        with floor_raised():
            L = Ledger(self)
            other = make_entry(key(51), box.sha256(b"other"))
            L.put(self.e)
            raw, root, shown = proof_to_block(box.stamp_digest(other["id"], other["sig"]), 10)
            L.proof(raw, name=box.stamp_digest(self.e["id"], self.e["sig"]).hex())
            L.header(10, mine_header(root), shown)
            self.assertIsNone(row(L.check(), self.e["id"])["anchor"])

    def test_HELD_duplicate_json_key_and_uppercase_hex(self):
        raw = json.dumps(box.entry_to_json(self.e))
        dup = raw[:-1] + ', "sig": "' + "00" * 64 + '"}'
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write(dup)
        self.addCleanup(os.remove, f.name)
        with self.assertRaises(box.Bad):
            box.load_json(f.name)
        j = box.entry_to_json(self.e)
        j["sig"] = j["sig"].upper()
        with self.assertRaises(box.Bad):
            box.parse_entry(j)

    def test_HELD_cheap_header_at_a_made_up_difficulty(self):
        # Without the raised floor a mined regtest-difficulty header is refused.
        raw, root, _ = proof_to_block(box.stamp_digest(self.e["id"], self.e["sig"]), 10)
        with floor_raised():
            h = mine_header(root)
        with self.assertRaises(box.Bad):
            box.check_header(h, root)


if __name__ == "__main__":
    unittest.main()
