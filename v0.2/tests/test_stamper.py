"""Tests for the stamper and for proof checking, working construction v0.2.

Run from the box folder:   python3 -m unittest discover -s tests -v

Nothing here touches the internet. The network tests run made-up calendars
and block explorers on 127.0.0.1, with a made-up chain of easy blocks; those
tests lower the checker's work floor for themselves and say so. The real
Bitcoin test uses one real proof and one real block header kept in
tests/vectors/.
"""
import hashlib
import http.server
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

import checker as box          # noqa: E402
import signer                  # noqa: E402
import stamper                 # noqa: E402

try:
    from opentimestamps.core import notary as ref_notary, op as ref_op
    from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
    HAVE_REFERENCE = True
except ImportError:                                  # pragma: no cover
    HAVE_REFERENCE = False

VECTORS = os.path.join(HERE, "vectors")
with open(os.path.join(VECTORS, "real-proof-block-979155.ots"), "rb") as _f:
    REAL_PROOF = _f.read()
with open(os.path.join(VECTORS, "real-header-block-979155.json")) as _f:
    REAL = json.load(_f)
REAL_HEADER = bytes.fromhex(REAL["header"])
REAL_DIGEST = bytes.fromhex(REAL["proof_digest"])
EASY_BITS = 0x207FFFFF            # the easiest difficulty a header can state
REAL_HEIGHT_PROOF = (bytes.fromhex(REAL["coinbase"]), [bytes.fromhex(b) for b in REAL["branch"]])


# ----------------------------------------------------------------- helpers

def quiet(fn, *args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = fn(*args)
    return code, out.getvalue() + err.getvalue()


def mine(root, bits=EASY_BITS, when=1800000000):
    """An 80-byte header carrying `root` that meets the difficulty it states."""
    base = ((0x20000000).to_bytes(4, "little") + bytes(32) + root
            + when.to_bytes(4, "little") + bits.to_bytes(4, "little"))
    target = box.header_target(base + bytes(4))
    for nonce in range(2**32):
        header = base + nonce.to_bytes(4, "little")
        if int.from_bytes(box.sha256(box.sha256(header)), "little") <= target:
            return header


# merkle root -> (first transaction, branch): what shows a block's height
BLOCKS = {REAL_HEADER[36:68]: REAL_HEIGHT_PROOF}


def coinbase(height):
    """The first transaction of a made-up block: it states the block's height (BIP 34)."""
    script = box.height_script(height) + b"/made up/"
    return (bytes.fromhex("01000000") + b"\x01" + bytes(32) + b"\xff" * 4 + bytes([len(script)]) + script
            + b"\xff" * 4 + b"\x01" + bytes(8) + b"\x00" + bytes(4))


def with_witness(tx):
    """The same transaction the way an explorer sends it, with witness data."""
    return tx[:4] + b"\x00\x01" + tx[4:-4] + b"\x01\x20" + bytes(32) + tx[-4:]


def in_block(height, node):
    """Put the 32-byte `node` in a made-up block `height`, beside the block's
    first transaction. Returns (that transaction's id, the merkle root)."""
    tx = coinbase(height)
    txid = box.sha256(box.sha256(tx))
    root = box.sha256(box.sha256(txid + node))
    BLOCKS[root] = (tx, [node])
    return txid, root


def block(height, bits=EASY_BITS, when=1800000000):
    """A made-up block `height` that no proof arrives at."""
    return mine(in_block(height, os.urandom(32))[1], bits, when)


def headers_json(headers, source="MADE UP by a unit test"):
    """A headers file for made-up blocks, each with what shows its height.
    A header made by mine() alone has nothing that shows its height."""
    shown = {h: BLOCKS[v[36:68]] for h, v in headers.items() if v[36:68] in BLOCKS}
    return {"source": source, "headers": {str(h): v.hex() for h, v in headers.items()},
            "heights": {str(h): {"coinbase": tx.hex(), "branch": [b.hex() for b in branch]}
                        for h, (tx, branch) in shown.items()}}


def bitcoin_att(height):
    return (box.ATT_BITCOIN, stamper._varuint(height))


def pending_att(uri):
    return (box.ATT_PENDING, stamper._varbytes(uri.encode()))


def leaf(*atts):
    return {"att": list(atts), "ops": []}


def step(op, arg, child):
    return {"att": [], "ops": [(op, arg, child)]}


def made_up_proof(digest, height, salt=b"salt", first_hash=box.OP_SHA256):
    """A proof from `digest` to a made-up block. Returns (proof bytes, merkle root)."""
    first = hashlib.sha1 if first_hash == box.OP_SHA1 else hashlib.sha256
    txid, root = in_block(height, box.sha256(first(digest + salt).digest()))
    tree = step(box.OP_APPEND, salt, step(first_hash, None, step(box.OP_SHA256, None, step(
        box.OP_PREPEND, txid, step(box.OP_SHA256, None, step(box.OP_SHA256, None, leaf(bitcoin_att(height))))))))
    return stamper.serialize_proof(digest, tree), root


def lower_work_floor(case):
    """Let made-up easy blocks at made-up low heights pass, for this test only."""
    old = box.MAX_TARGET, box.BIP34_HEIGHT
    box.MAX_TARGET, box.BIP34_HEIGHT = 2**255, 0
    case.addCleanup(setattr, box, "MAX_TARGET", old[0])
    case.addCleanup(setattr, box, "BIP34_HEIGHT", old[1])


class RealLedger:
    """A scratch ledger folder that carries proofs, not simulated anchors."""

    def __init__(self, case):
        self._tmp = tempfile.TemporaryDirectory()
        case.addCleanup(self._tmp.cleanup)
        self.dir = os.path.join(self._tmp.name, "ledger")
        os.makedirs(os.path.join(self.dir, "entries"))
        os.makedirs(os.path.join(self.dir, "proofs"))
        self.headers = {}

    def put(self, entry):
        with open(os.path.join(self.dir, "entries", entry["id"].hex() + ".json"), "w") as f:
            json.dump(box.entry_to_json(entry), f)
        return box.stamp_digest(entry["id"], entry["sig"])

    def proof(self, raw, name):
        with open(os.path.join(self.dir, "proofs", name), "wb") as f:
            f.write(raw)

    def anchor(self, entry, height, **kw):
        """Give the entry a made-up proof and the made-up block it arrives at."""
        digest = self.put(entry)
        raw, root = made_up_proof(digest, height, **kw)
        self.proof(raw, digest.hex() + ".ots")
        self.headers[height] = mine(root)
        return digest

    def check(self):
        with open(os.path.join(self.dir, box.HEADERS_FILE), "w") as f:
            json.dump(headers_json(self.headers), f)
        rep = box.check_ledger(self.dir)
        return rep, {r["id"]: r for r in rep["entries"]}, {p["file"]: p for p in rep["proofs"]}

    def cli(self):
        return subprocess.run([sys.executable, "checker.py", "ledger", self.dir],
                              cwd=ROOT, capture_output=True, text=True)


def new_entry(text="an entry", secret=None, prev=None, built_on=()):
    secret = secret or signer.new_secret()
    return signer.make_entry(secret, text.encode(), prev, list(built_on))


# ---------------------------------------------------- one real Bitcoin block

class RealBitcoin(unittest.TestCase):
    """A real proof made by another program, and the real block it arrives at."""

    def test_replay_arrives_at_the_real_merkle_root(self):
        digest, tree = box.parse_proof(REAL_PROOF)
        self.assertEqual(digest, REAL_DIGEST)
        found = box.proof_attestations(digest, tree)
        blocks = {v: m for k, v, m in found if k == "bitcoin"}
        self.assertEqual(sorted(blocks), [979155, 979159, 979162])
        self.assertEqual(blocks[979155], REAL_HEADER[36:68])
        self.assertEqual(sum(k == "pending" for k, _, _ in found), 4)

    def test_real_header_checks_and_is_the_real_block(self):
        self.assertLess(box.header_target(REAL_HEADER), box.MAX_TARGET)
        block_hash = box.check_header(REAL_HEADER, REAL_HEADER[36:68])
        self.assertEqual(block_hash, REAL["hash"])
        self.assertEqual(box.header_time(REAL_HEADER), "2026-12-07T12:00:19Z")

    def test_any_changed_byte_of_the_header_is_refused(self):
        root = REAL_HEADER[36:68]
        for i in range(80):
            changed = bytearray(REAL_HEADER)
            changed[i] ^= 1
            with self.assertRaises(box.Bad, msg=f"byte {i}"):
                box.check_header(bytes(changed), root)

    def test_proof_replayed_from_any_other_digest_misses_the_block(self):
        _, tree = box.parse_proof(REAL_PROOF)
        real_roots = {m for k, _, m in box.proof_attestations(REAL_DIGEST, tree) if k == "bitcoin"}
        start = len(box.PROOF_MAGIC) + 2
        for i in range(32):
            changed = bytearray(REAL_PROOF)
            changed[start + i] ^= 1
            digest, tree2 = box.parse_proof(bytes(changed))
            roots = {m for k, _, m in box.proof_attestations(digest, tree2) if k == "bitcoin"}
            self.assertFalse(roots & real_roots)

    def test_ledger_reports_the_real_proof_as_a_seal_with_the_real_block(self):
        led = RealLedger(self)
        led.proof(REAL_PROOF, REAL["proof_digest"] + ".ots")
        led.headers[979155] = REAL_HEADER
        rep, _, proofs = led.check()
        self.assertEqual(rep["seals"], [{"stamp_digest": REAL["proof_digest"], "anchor": 979155}])
        self.assertEqual(rep["blocks"], {"979155": {"hash": REAL["hash"], "time": "2026-12-07T12:00:19Z"}})
        row = proofs[REAL["proof_digest"] + ".ots"]
        self.assertEqual((row["status"], row["anchor"]), ("anchored", 979155))
        self.assertTrue(any("979159: no header on file" in n for n in row["notes"]))
        self.assertEqual(led.cli().returncode, 0)


# ------------------------------------------------- the reference library

@unittest.skipUnless(HAVE_REFERENCE, "pip install opentimestamps to run the cross-checks")
class AgainstTheReferenceLibrary(unittest.TestCase):
    """python-opentimestamps is the program the format comes from. Ours must agree with it."""

    @staticmethod
    def ref_bytes(detached):
        ctx = BytesSerializationContext()
        detached.serialize(ctx)
        return ctx.getbytes()

    def test_real_proof_is_rewritten_byte_for_byte_like_the_reference(self):
        ref = DetachedTimestampFile.deserialize(BytesDeserializationContext(REAL_PROOF))
        digest, tree = box.parse_proof(REAL_PROOF)
        self.assertEqual(stamper.serialize_proof(digest, tree), self.ref_bytes(ref))
        ours = {(v, m) for k, v, m in box.proof_attestations(digest, tree) if k == "bitcoin"}
        theirs = {(a.height, m) for m, a in ref.timestamp.all_attestations()
                  if isinstance(a, ref_notary.BitcoinBlockHeaderAttestation)}
        self.assertEqual(ours, theirs)

    def test_random_proofs_read_and_written_the_same_way(self):
        rng = random.Random(20261207)
        sha_only = (ref_op.OpAppend, ref_op.OpPrepend, ref_op.OpSHA256)

        def grow(stamp, depth, clean, expect):
            if depth == 0 or rng.random() < 0.25:
                kind = rng.randrange(3)
                if kind == 0:
                    att = ref_notary.PendingAttestation("https://cal%d.example/x" % rng.randrange(99))
                    if clean:
                        expect.add(("pending", att.uri, stamp.msg))
                elif kind == 1 and len(stamp.msg) == 32:
                    att = ref_notary.BitcoinBlockHeaderAttestation(rng.randrange(2**31))
                    if clean:
                        expect.add(("bitcoin", att.height, stamp.msg))
                else:
                    att = ref_notary.UnknownAttestation(bytes(rng.randrange(256) for _ in range(8)),
                                                        bytes(rng.randrange(256) for _ in range(rng.randrange(40))))
                stamp.attestations.add(att)
                if depth == 0:
                    return
            for _ in range(rng.randrange(1, 3)):
                pick = rng.randrange(7)
                arg = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40)))
                op = (ref_op.OpAppend(arg), ref_op.OpPrepend(arg), ref_op.OpSHA256(), ref_op.OpSHA256(),
                      ref_op.OpSHA1(), ref_op.OpReverse(), ref_op.OpHexlify())[pick]
                if op not in stamp.ops:
                    grow(stamp.ops.add(op), depth - 1, clean and isinstance(op, sha_only), expect)

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for _ in range(300):
                digest = bytes(rng.randrange(256) for _ in range(32))
                stamp, expect = Timestamp(digest), set()
                grow(stamp, rng.randrange(1, 9), True, expect)
                if not stamp.attestations and not stamp.ops:
                    continue
                raw = self.ref_bytes(DetachedTimestampFile(ref_op.OpSHA256(), stamp))
                got_digest, tree = box.parse_proof(raw)
                self.assertEqual(got_digest, digest)
                self.assertEqual(stamper.serialize_proof(digest, tree), raw)
                found = {x for x in box.proof_attestations(digest, tree) if x[0] != "unread"}
                self.assertEqual(found, expect)

    def test_reference_reads_what_the_stamper_writes(self):
        digest = os.urandom(32)
        raw, root = made_up_proof(digest, 123456)
        ref = DetachedTimestampFile.deserialize(BytesDeserializationContext(raw))
        self.assertEqual([(a.height, m) for m, a in ref.timestamp.all_attestations()], [(123456, root)])


# ------------------------------------------------------ proofs in a ledger

class ProofRules(unittest.TestCase):
    """What gives an entry a date, and what does not."""

    def test_a_verified_proof_dates_the_entry_and_the_time_rules_run_on_it(self):
        lower_work_floor(self)
        led = RealLedger(self)
        a = new_entry("first")
        b = new_entry("second, built on first", built_on=[a["id"]])
        led.anchor(a, 700)
        led.anchor(b, 650)                      # built on an entry that is anchored later
        rep, rows, _ = led.check()
        self.assertEqual((rows[a["id"].hex()]["anchor"], rows[a["id"].hex()]["counts"]), (700, True))
        self.assertEqual(rows[b["id"].hex()]["status"], "invalid")
        self.assertEqual(sorted(rep["blocks"]), ["650", "700"])

    def test_cheap_made_up_block_is_refused_by_the_work_floor(self):
        led = RealLedger(self)                  # the floor is NOT lowered here
        e = new_entry()
        led.anchor(e, 700)
        _, rows, proofs = led.check()
        self.assertIsNone(rows[e["id"].hex()]["anchor"])
        self.assertFalse(rows[e["id"].hex()]["counts"])
        row = list(proofs.values())[0]
        self.assertEqual(row["status"], "bad")
        self.assertIn("too little work", " ".join(row["notes"]))
        self.assertEqual(led.cli().returncode, 1)

    def test_header_that_fails_its_own_work_is_refused(self):
        e = new_entry()
        digest = box.stamp_digest(e["id"], e["sig"])
        _, root = made_up_proof(digest, 700)
        fake = bytearray(REAL_HEADER)           # states real difficulty, but the work was not done
        fake[36:68] = root
        with self.assertRaisesRegex(box.Bad, "fails its own proof of work"):
            box.check_header(bytes(fake), root)

    def test_someone_elses_proof_gives_no_date(self):
        lower_work_floor(self)
        led = RealLedger(self)
        a, b = new_entry("a"), new_entry("b")
        led.anchor(a, 700)
        b_digest = led.put(b)
        with open(os.path.join(led.dir, "proofs", box.stamp_digest(a["id"], a["sig"]).hex() + ".ots"), "rb") as f:
            led.proof(f.read(), b_digest.hex() + ".ots")       # a's proof under b's name
        _, rows, proofs = led.check()
        self.assertEqual(rows[a["id"].hex()]["anchor"], 700)
        self.assertIsNone(rows[b["id"].hex()]["anchor"])
        self.assertIn("file name is not <stamp digest>.ots", proofs[b_digest.hex() + ".ots"]["notes"])

    def test_second_signature_for_one_id_does_not_inherit_the_proof(self):
        lower_work_floor(self)
        led = RealLedger(self)
        secret = signer.new_secret()
        e = signer.make_entry(secret, b"x", None, [], nonce=bytes(32))
        again = signer.make_entry(secret, b"x", None, [], nonce=bytes(32))
        self.assertEqual(e["id"], again["id"])
        self.assertNotEqual(e["sig"], again["sig"])
        led.anchor(e, 700)
        with open(os.path.join(led.dir, "entries", "copy.json"), "w") as f:
            json.dump(box.entry_to_json(again), f)
        rep, _, _ = led.check()
        by_file = {r["file"]: r for r in rep["entries"]}
        self.assertEqual(by_file[e["id"].hex() + ".json"]["anchor"], 700)
        self.assertIsNone(by_file["copy.json"]["anchor"])

    def test_pending_proof_is_not_a_date(self):
        led = RealLedger(self)
        e = new_entry()
        digest = led.put(e)
        tree = step(box.OP_APPEND, b"n", step(box.OP_SHA256, None, leaf(pending_att("https://cal.example"))))
        led.proof(stamper.serialize_proof(digest, tree), digest.hex() + ".ots")
        _, rows, proofs = led.check()
        row = rows[e["id"].hex()]
        self.assertIsNone(row["anchor"])
        self.assertFalse(row["counts"])
        self.assertTrue(any("waiting for Bitcoin" in f for f in row["flags"]))
        self.assertEqual(proofs[digest.hex() + ".ots"]["status"], "pending")
        self.assertEqual(led.cli().returncode, 0)

    def test_block_named_without_a_header_on_file_is_not_a_date(self):
        lower_work_floor(self)
        led = RealLedger(self)
        e = new_entry()
        led.anchor(e, 700)
        led.headers.clear()
        _, rows, proofs = led.check()
        self.assertIsNone(rows[e["id"].hex()]["anchor"])
        self.assertEqual(list(proofs.values())[0]["status"], "unchecked")

    def test_a_header_that_does_not_show_its_height_dates_nothing(self):
        lower_work_floor(self)
        led = RealLedger(self)
        e = new_entry()
        led.anchor(e, 700)
        root = led.headers[700][36:68]
        shown = BLOCKS.pop(root)                         # the header alone, as the file was before
        self.addCleanup(BLOCKS.__setitem__, root, shown)
        _, rows, proofs = led.check()
        self.assertIsNone(rows[e["id"].hex()]["anchor"])
        row = list(proofs.values())[0]
        self.assertEqual(row["status"], "unchecked")
        self.assertIn("nothing on file shows it is a block of that height", " ".join(row["notes"]))
        BLOCKS[root] = shown
        self.assertEqual(led.check()[1][e["id"].hex()]["anchor"], 700)

    def test_the_headers_file_must_be_well_formed(self):
        lower_work_floor(self)
        led = RealLedger(self)
        led.headers[700] = block(700)
        good = headers_json(led.headers)
        path = os.path.join(led.dir, box.HEADERS_FILE)

        def refused(change):
            obj = json.loads(json.dumps(good))
            change(obj)
            with open(path, "w") as f:
                json.dump(obj, f)
            with self.assertRaises(box.Bad):
                box.load_header_file(led.dir)

        refused(lambda o: o["heights"].update({"701": o["heights"]["700"]}))     # for a block that is not there
        refused(lambda o: o["heights"]["700"].update({"more": 1}))
        refused(lambda o: o["heights"]["700"].update({"coinbase": o["heights"]["700"]["coinbase"].upper()}))
        refused(lambda o: o["heights"]["700"].update({"branch": "x"}))
        refused(lambda o: o.update({"heights": []}))
        with open(path, "w") as f:
            json.dump(good, f)
        self.assertEqual(box.load_header_file(led.dir)[1], led.headers)

    def test_header_of_another_block_is_refused(self):
        lower_work_floor(self)
        led = RealLedger(self)
        e = new_entry()
        led.anchor(e, 700)
        led.headers[700] = block(700)                    # a valid block 700 that does not hold this proof
        _, rows, proofs = led.check()
        self.assertIsNone(rows[e["id"].hex()]["anchor"])
        self.assertEqual(list(proofs.values())[0]["status"], "bad")
        self.assertEqual(led.cli().returncode, 1)

    def test_path_through_another_hash_is_not_followed(self):
        lower_work_floor(self)
        led = RealLedger(self)
        e = new_entry()
        led.anchor(e, 700, first_hash=box.OP_SHA1)       # the header really carries the SHA-1 path's result
        _, rows, proofs = led.check()
        self.assertIsNone(rows[e["id"].hex()]["anchor"])
        self.assertIn("has a branch this checker does not follow", list(proofs.values())[0]["notes"])

    def test_earliest_verified_block_is_the_date(self):
        lower_work_floor(self)
        led = RealLedger(self)
        e = new_entry()
        digest = led.put(e)
        raws = {}
        for height, salt in ((705, b"late"), (700, b"early"), (690, b"no header")):
            raws[height], root = made_up_proof(digest, height, salt=salt)
            if height != 690:
                led.headers[height] = mine(root)
        _, tree = box.parse_proof(raws[705])
        for height in (700, 690):
            stamper.merge(tree, box.parse_proof(raws[height])[1])
        led.proof(stamper.serialize_proof(digest, tree), digest.hex() + ".ots")
        _, rows, _ = led.check()
        self.assertEqual(rows[e["id"].hex()]["anchor"], 700)   # not 705, and not the unchecked 690

    def test_real_proofs_and_simulated_anchors_are_never_mixed(self):
        led = RealLedger(self)
        led.put(new_entry())
        with open(os.path.join(led.dir, "anchors.test.json"), "w") as f:
            json.dump({"source": "SIMULATED", "anchors": {}}, f)
        with self.assertRaisesRegex(box.Bad, "never mixed"):
            box.check_ledger(led.dir)
        code, text = quiet(stamper.main, ["stamp", "--ledger", led.dir, "00" * 32])
        self.assertEqual(code, 1)
        self.assertIn("never mixed", text)

    def test_hostile_proof_files_are_reported_without_a_crash(self):
        led = RealLedger(self)
        magic = box.PROOF_MAGIC + b"\x01\x08" + bytes(32)
        deep = b"\x08" * 300 + b"\x00" + box.ATT_PENDING + b"\x02\x01x"
        bad = {
            "empty.ots": b"",
            "magic.ots": b"\x01" + REAL_PROOF[1:],
            "version.ots": box.PROOF_MAGIC + b"\x02" + REAL_PROOF[len(box.PROOF_MAGIC) + 1:],
            "sha1-file.ots": box.PROOF_MAGIC + b"\x01\x02" + bytes(20) + b"\x00" + box.ATT_PENDING + b"\x02\x01x",
            "trailing.ots": REAL_PROOF + b"\x00",
            "unknown-step.ots": magic + b"\x99",
            "repeat.ots": magic + b"\xff\x08\x00" + box.ATT_PENDING + b"\x02\x01x" + b"\x08\x00" + box.ATT_PENDING + b"\x02\x01y",
            "deep.ots": magic + deep,
            "huge.ots": REAL_PROOF + bytes(box.MAX_PROOF_BYTES),
            "bad-uri.ots": magic + b"\x00" + box.ATT_PENDING + b"\x03\x02 x",
            "bad-height.ots": magic + b"\x00" + box.ATT_BITCOIN + b"\x02\x01\x01",
            "no-leaf.ots": magic + b"\x00" + bytes(8) + b"\x00",
        }
        for cut in range(0, len(REAL_PROOF), 97):
            bad[f"cut-{cut}.ots"] = REAL_PROOF[:cut]
        for name, raw in bad.items():
            led.proof(raw, name)
        os.mkdir(os.path.join(led.dir, "proofs", "folder.ots"))
        os.symlink(os.path.join(VECTORS, "real-proof-block-979155.ots"), os.path.join(led.dir, "proofs", "link.ots"))
        rep, _, proofs = led.check()
        self.assertEqual(len(proofs), len(bad) + 2)
        for name, row in proofs.items():
            self.assertEqual(row["status"], "bad", name)
            self.assertTrue(row["notes"], name)
        self.assertEqual(rep["seals"], [])
        self.assertEqual(led.cli().returncode, 1)

    def test_bad_headers_file_is_refused(self):
        good = REAL_HEADER.hex()
        for headers in ({"007": good}, {"-1": good}, {"1.5": good}, {"x": good}, {"": good},
                        {"1": good[:-2]}, {"1": good.upper()}, {"1": 5}, {"99999999999": good}):
            led = RealLedger(self)
            with open(os.path.join(led.dir, box.HEADERS_FILE), "w") as f:
                json.dump({"source": "test", "headers": headers}, f)
            with self.assertRaises(box.Bad, msg=str(headers)[:20]):
                box.check_ledger(led.dir)


# --------------------------------------------------- the stamper, end to end

class FakeNet:
    """Made-up calendars and block explorers on 127.0.0.1, sharing one made-up chain."""

    def __init__(self, case):
        self.case = case
        self.chain = {}            # height -> header
        self.servers = []

    def _serve(self, handle):
        net = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _answer(self, body):
                status, data = handle(self.command, self.path, body)
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._answer(b"")

            def do_POST(self):
                self._answer(self.rfile.read(int(self.headers.get("Content-Length", 0))))

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        net.case.addCleanup(server.server_close)
        net.case.addCleanup(server.shutdown)
        return "http://127.0.0.1:%d" % server.server_address[1]

    def calendar(self, answer=None):
        cal = type("Calendar", (), {})()
        cal.got, cal.asked, cal.held, cal.mined = [], [], {}, {}

        def handle(method, path, body):
            if method == "POST" and path == "/digest":
                cal.got.append(body)
                if answer is not None:
                    return 200, answer
                salt = os.urandom(8)
                cal.held[box.sha256(salt + body)] = None
                return 200, stamper.serialize_node(
                    step(box.OP_PREPEND, salt, step(box.OP_SHA256, None, leaf(pending_att(cal.url)))))
            if method == "GET" and path.startswith("/timestamp/"):
                cal.asked.append(path)
                msg = bytes.fromhex(path.split("/")[-1])
                if cal.mined.get(msg) is None:
                    return 404, b"Pending confirmation in Bitcoin blockchain"
                tail, height, txid = cal.mined[msg]
                return 200, stamper.serialize_node(step(box.OP_APPEND, tail, step(
                    box.OP_SHA256, None, step(box.OP_SHA256, None, step(box.OP_PREPEND, txid, step(
                        box.OP_SHA256, None, step(box.OP_SHA256, None, leaf(bitcoin_att(height)))))))))
            return 404, b""

        def mine_at(height):
            for msg in list(cal.held):
                if msg not in cal.mined:
                    tail = os.urandom(32)
                    txid, root = in_block(height, box.sha256(box.sha256(msg + tail)))
                    cal.mined[msg] = (tail, height, txid)
                    self.chain[height] = mine(root)
                    height += 1

        cal.url, cal.mine = self._serve(handle), mine_at
        return cal

    def explorer(self, other_chain=None, swapped_header=None, no_height=False, wrong_height=False,
                 nested_answer=False):
        """other_chain: this explorer serves another block at a height, hash and header alike.
        swapped_header: it names the true block's hash but sends another block's header.
        no_height: it has nothing to show a block's height.
        wrong_height: it sends the first transaction of a block one higher.
        nested_answer: where the path to the header belongs, it sends brackets nested 4000 deep."""
        def handle(method, path, body):
            parts = path.strip("/").split("/")
            chain = dict(self.chain)
            chain.update(other_chain or {})
            shown = {}                                       # transaction id as text -> (height, transaction, branch)
            for height, header in chain.items():
                if header[36:68] in BLOCKS and not no_height:
                    tx, branch = BLOCKS[header[36:68]]
                    shown[box.sha256(box.sha256(tx))[::-1].hex()] = (height, tx, branch)
            if parts[0] == "block" and parts[-2:] == ["txid", "0"]:
                for txid, (height, _, _) in shown.items():
                    if box.header_work(chain[height]) == parts[1]:
                        return 200, txid.encode()
            if parts[0] == "tx" and parts[1] in shown and parts[2] == "hex":
                height, tx, _ = shown[parts[1]]
                return 200, with_witness(coinbase(height + 1) if wrong_height else tx).hex().encode()
            if parts[0] == "tx" and parts[1] in shown and parts[2] == "merkle-proof":
                height, _, branch = shown[parts[1]]
                if nested_answer:
                    return 200, b"[" * 4000 + b"]" * 4000
                return 200, json.dumps({"block_height": height, "pos": 0,
                                        "merkle": [b[::-1].hex() for b in branch]}).encode()
            if parts[0] == "block-height" and int(parts[1]) in chain:
                return 200, box.header_work(chain[int(parts[1])]).encode()
            if parts[0] == "block" and parts[-1] == "header":
                for height, header in chain.items():
                    if box.header_work(header) == parts[1]:
                        return 200, (swapped_header or {}).get(height, header).hex().encode()
            return 404, b""
        return self._serve(handle)


class StamperEndToEnd(unittest.TestCase):

    def setUp(self):
        lower_work_floor(self)                         # made-up easy blocks only
        self.net = FakeNet(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.home = os.path.join(self._tmp.name, "author")
        self.ledger = os.path.join(self._tmp.name, "ledger")
        self.alice = signer.Author(self.home, "alice")
        self.alice.keygen()

    def sign(self, text="hello", sealed=False):
        eid, digest = self.alice.sign(text.encode(), [], self.ledger, sealed)
        return eid, digest, self.alice.path("stamps", digest + ".stamp")

    def run_tool(self, *argv):
        return quiet(stamper.main, list(argv))

    def row(self, eid):
        return {r["id"]: r for r in box.check_ledger(self.ledger)["entries"]}[eid]

    def test_stamp_upgrade_headers_then_the_checker_dates_the_entry(self):
        c1, c2 = self.net.calendar(), self.net.calendar()
        cals = ["--calendar", c1.url, "--calendar", c2.url]
        eid, digest, stamp_file = self.sign()
        self.assertIsNone(self.row(eid)["anchor"])

        code, text = self.run_tool("stamp", "--ledger", self.ledger, *cals, stamp_file)
        self.assertEqual(code, 0, text)
        proof = os.path.join(self.ledger, "proofs", digest + ".ots")
        self.assertTrue(os.path.exists(proof))
        self.assertIsNone(self.row(eid)["anchor"])                         # stamped is not dated
        self.assertTrue(any("waiting for Bitcoin (2 calendars)" in f for f in self.row(eid)["flags"]))

        code, text = self.run_tool("upgrade", "--ledger", self.ledger, *cals)
        self.assertIn("0 of 1", text)                                      # nothing mined yet
        c1.mine(500)
        c2.mine(498)
        code, text = self.run_tool("upgrade", "--ledger", self.ledger, *cals)
        self.assertIn("1 of 1", text)
        self.assertIsNone(self.row(eid)["anchor"])                         # a named block is not a date either
        asked = len(c1.asked) + len(c2.asked)
        self.run_tool("upgrade", "--ledger", self.ledger, *cals)
        self.assertEqual(len(c1.asked) + len(c2.asked), asked)             # finished branches are left alone

        ex = ["--explorer", self.net.explorer(), "--explorer", self.net.explorer()]
        code, text = self.run_tool("headers", "--ledger", self.ledger, *ex)
        self.assertEqual(code, 0, text)
        row = self.row(eid)
        self.assertEqual((row["anchor"], row["counts"]), (498, True))      # the earlier of the two blocks
        rep = box.check_ledger(self.ledger)
        self.assertEqual(sorted(rep["blocks"]), ["498", "500"])
        with open(proof, "rb") as f:
            kinds = sorted(k for k, _, _ in box.proof_attestations(*box.parse_proof(f.read())))
        self.assertEqual(kinds, ["bitcoin", "bitcoin", "pending", "pending"])   # upgrade kept what was there
        code, text = self.run_tool("headers", "--ledger", self.ledger, *ex)
        self.assertIn("no new block headers", text)
        report = io.StringIO()
        box.print_report(rep, out=report)
        self.assertIn("BITCOIN BLOCKS USED", report.getvalue())
        done = subprocess.run([sys.executable, "checker.py", "ledger", self.ledger],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 1)                               # a fresh checker has the real work
        self.assertIn("too little work", done.stdout)                      # floor, and refuses made-up blocks

    def test_calendar_sees_only_a_commitment(self):
        c1, c2 = self.net.calendar(), self.net.calendar()
        eid, digest, stamp_file = self.sign("a secret idea", sealed=True)
        os.makedirs(os.path.join(self.ledger, "entries"))  # a sealed entry puts nothing in the public ledger
        code, text = self.run_tool("stamp", "--ledger", self.ledger, "--calendar", c1.url, "--calendar", c2.url, stamp_file)
        self.assertEqual(code, 0, text)
        with open(stamp_file, "rb") as f:
            stamp = f.read()
        with open(os.path.join(self.ledger, "proofs", digest + ".ots"), "rb") as f:
            d, tree = box.parse_proof(f.read())
        (op, nonce, _), = tree["ops"]
        self.assertEqual((op, len(nonce)), (box.OP_APPEND, 16))
        for body in c1.got + c2.got:
            self.assertEqual(body, box.sha256(d + nonce))
            self.assertNotEqual(body, d)
            self.assertNotIn(body, stamp)
        self.assertEqual(len(c1.got + c2.got), 2)
        self.assertEqual(c1.asked + c2.asked, [])
        rep = box.check_ledger(self.ledger)                # sealed: no entry shown, only the digest's proof
        self.assertEqual(rep["entries"], [])
        self.assertEqual([p["stamp_digest"] for p in rep["proofs"]], [digest])

    def test_digest_alone_can_be_stamped_by_someone_without_the_stamp_file(self):
        c1, c2 = self.net.calendar(), self.net.calendar()
        eid, digest, _ = self.sign()
        code, text = self.run_tool("stamp", "--ledger", self.ledger, "--calendar", c1.url, "--calendar", c2.url, digest)
        self.assertEqual(code, 0, text)
        self.assertTrue(any("waiting for Bitcoin" in f for f in self.row(eid)["flags"]))

    def test_too_few_calendars_writes_nothing(self):
        up = self.net.calendar()
        down = "http://127.0.0.1:9"                                        # nothing listens here
        eid, digest, stamp_file = self.sign()
        code, text = self.run_tool("stamp", "--ledger", self.ledger, "--timeout", "2",
                                   "--calendar", up.url, "--calendar", down, stamp_file)
        self.assertEqual(code, 1)
        self.assertIn("Nothing was written", text)
        self.assertFalse(os.path.exists(os.path.join(self.ledger, "proofs", digest + ".ots")))

    def test_hostile_calendar_answers_do_not_count(self):
        good = self.net.calendar()
        eid, digest, stamp_file = self.sign()
        for answer in (b"", b"\x99garbage", b"\x08" * 400, bytes(20000),
                       b"\x00" + bytes(8) + b"\x00",                        # reaches no attestation we know
                       stamper.serialize_node(step(box.OP_SHA1, None, leaf(pending_att("https://x.example"))))):
            bad = self.net.calendar(answer=answer)
            code, text = self.run_tool("stamp", "--ledger", self.ledger,
                                       "--calendar", good.url, "--calendar", bad.url, stamp_file)
            self.assertEqual(code, 1, repr(answer[:12]))
        self.assertFalse(os.path.exists(os.path.join(self.ledger, "proofs")))

    def test_only_stamp_files_and_only_once(self):
        c1, c2 = self.net.calendar(), self.net.calendar()
        cals = ["--calendar", c1.url, "--calendar", c2.url]
        eid, digest, stamp_file = self.sign()
        other = os.path.join(self._tmp.name, "note.txt")
        with open(other, "wb") as f:
            f.write(b"x" * 116)
        key = self.alice.path("key.json")
        for arg in (other, key, "ab" * 31, "AB" * 32):
            code, _ = self.run_tool("stamp", "--ledger", self.ledger, *cals, arg)
            self.assertEqual(code, 1, arg)
        self.assertEqual(c1.got, [])
        self.assertEqual(self.run_tool("stamp", "--ledger", self.ledger, *cals, stamp_file)[0], 0)
        code, text = self.run_tool("stamp", "--ledger", self.ledger, *cals, stamp_file)
        self.assertEqual(code, 1)
        self.assertIn("already stamped", text)
        self.assertEqual(len(c1.got), 1)

    def test_upgrade_only_asks_calendars_it_was_told_to_use(self):
        known, stranger = self.net.calendar(), self.net.calendar()
        eid, digest, _ = self.sign()
        d = bytes.fromhex(digest)
        tree = step(box.OP_APPEND, b"n", step(box.OP_SHA256, None, leaf(pending_att(stranger.url))))
        os.makedirs(os.path.join(self.ledger, "proofs"))
        with open(os.path.join(self.ledger, "proofs", digest + ".ots"), "wb") as f:
            f.write(stamper.serialize_proof(d, tree))
        code, text = self.run_tool("upgrade", "--ledger", self.ledger, "--calendar", known.url)
        self.assertEqual(stranger.asked, [])
        self.assertIn("not a calendar this tool was told to use", text)

    def test_calendar_cannot_swap_in_a_proof_for_something_else(self):
        cal = self.net.calendar()
        eid, digest, stamp_file = self.sign()
        self.run_tool("stamp", "--ledger", self.ledger, "--calendar", cal.url, "--min", "1", stamp_file)
        cal.mine(600)
        self.net.chain[600] = block(600)                    # the block does not hold what the calendar says
        self.run_tool("upgrade", "--ledger", self.ledger, "--calendar", cal.url)
        ex = ["--explorer", self.net.explorer(), "--explorer", self.net.explorer()]
        self.run_tool("headers", "--ledger", self.ledger, *ex)
        self.assertIsNone(self.row(eid)["anchor"])
        self.assertEqual(box.check_ledger(self.ledger)["proofs"][0]["status"], "bad")

    def test_explorers_must_agree(self):
        cal = self.net.calendar()
        eid, digest, stamp_file = self.sign()
        self.run_tool("stamp", "--ledger", self.ledger, "--calendar", cal.url, "--min", "1", stamp_file)
        cal.mine(600)
        self.run_tool("upgrade", "--ledger", self.ledger, "--calendar", cal.url)
        honest = self.net.explorer()
        liar = self.net.explorer(other_chain={600: mine(self.net.chain[600][36:68], when=1800000001)})
        code, text = self.run_tool("headers", "--ledger", self.ledger, "--explorer", honest, "--explorer", liar)
        self.assertEqual(code, 1)
        self.assertIn("explorers disagree", text)
        self.assertFalse(os.path.exists(os.path.join(self.ledger, box.HEADERS_FILE)))
        code, text = self.run_tool("headers", "--ledger", self.ledger, "--explorer", honest)
        self.assertEqual(code, 1)                                          # one explorer is not enough
        self.assertFalse(os.path.exists(os.path.join(self.ledger, box.HEADERS_FILE)))
        swap = {600: mine(os.urandom(32))}                                 # two explorers telling the same lie:
        liars = ["--explorer", self.net.explorer(swapped_header=swap),
                 "--explorer", self.net.explorer(swapped_header=swap)]
        code, text = self.run_tool("headers", "--ledger", self.ledger, *liars)
        self.assertEqual(code, 1)                                          # the header is not the block they named
        self.assertIn("not the block it named", text)
        self.assertFalse(os.path.exists(os.path.join(self.ledger, box.HEADERS_FILE)))

    def test_headers_writes_a_block_only_with_what_shows_its_height(self):
        cal = self.net.calendar()
        eid, digest, stamp_file = self.sign()
        self.run_tool("stamp", "--ledger", self.ledger, "--calendar", cal.url, "--min", "1", stamp_file)
        cal.mine(600)
        self.run_tool("upgrade", "--ledger", self.ledger, "--calendar", cal.url)
        path = os.path.join(self.ledger, box.HEADERS_FILE)
        bare = ["--explorer", self.net.explorer(no_height=True), "--explorer", self.net.explorer(no_height=True)]
        code, text = self.run_tool("headers", "--ledger", self.ledger, *bare)
        self.assertEqual(code, 1)
        self.assertIn("nothing shows the height of block 600", text)
        self.assertFalse(os.path.exists(path))
        lying = ["--explorer", self.net.explorer(wrong_height=True), "--explorer", self.net.explorer(wrong_height=True)]
        code, text = self.run_tool("headers", "--ledger", self.ledger, *lying)
        self.assertEqual(code, 1)
        self.assertIn("states another height", text)
        self.assertFalse(os.path.exists(path))
        nested = ["--explorer", self.net.explorer(nested_answer=True),
                  "--explorer", self.net.explorer(nested_answer=True)]
        code, text = self.run_tool("headers", "--ledger", self.ledger, *nested)
        self.assertEqual(code, 1)                          # refused like any other bad answer
        self.assertNotIn("Traceback", text)
        self.assertIn("nothing shows the height of block 600", text)
        self.assertFalse(os.path.exists(path))
        mixed = ["--explorer", self.net.explorer(wrong_height=True), "--explorer", self.net.explorer()]
        code, text = self.run_tool("headers", "--ledger", self.ledger, *mixed)
        self.assertEqual(code, 0, text)                    # one true answer is enough: it is checked here
        self.assertEqual(self.row(eid)["anchor"], 600)
        with open(path) as f:
            shown = json.load(f)["heights"]
        self.assertEqual(sorted(shown), ["600"])
        self.assertEqual(bytes.fromhex(shown["600"]["coinbase"]), coinbase(600))   # kept without witness data

    def test_add_header_checks_the_work_and_never_replaces_a_header(self):
        self.sign()
        os.makedirs(os.path.join(self.ledger, "proofs"))
        h1, h2 = block(7), block(7)

        def add(height, header, shown=None):
            tx, branch = shown or BLOCKS[header[36:68]]
            return self.run_tool("add-header", "--ledger", self.ledger, str(height), header.hex(),
                                 "--coinbase", tx.hex(), "--branch", *[b.hex() for b in branch])[0]

        self.assertEqual(add(7, h1), 0)
        self.assertEqual(add(7, h2), 1)                                  # a header is never replaced
        self.assertEqual(add(8, h1), 1)                                  # block 7 is not block 8
        self.assertEqual(add(9, mine(os.urandom(32)), (coinbase(9), [])), 1)   # the header does not hold that transaction
        broken = bytearray(REAL_HEADER)
        broken[0] ^= 1
        self.assertEqual(add(979155, bytes(broken), REAL_HEIGHT_PROOF), 1)     # no work
        self.assertEqual(box.load_headers(self.ledger)[1], {7: h1})


class Tools(unittest.TestCase):

    def imports(self, name):
        import ast
        with open(os.path.join(ROOT, name)) as f:
            tree = ast.parse(f.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or "").split(".")[0])
        return names

    def test_stamper_uses_the_standard_library_and_the_checker_only(self):
        self.assertEqual(self.imports("stamper.py"),
                         {"argparse", "http", "json", "os", "sys", "time", "urllib", "checker"})

    def test_stamper_holds_no_key_code(self):
        with open(os.path.join(ROOT, "stamper.py")) as f:
            src = f.read()
        for word in ("signer", "coincurve", "PrivateKey", "key.json", "secret"):
            self.assertNotIn(word, src)

    def test_checker_never_opens_a_connection(self):
        self.assertFalse(self.imports("checker.py") & {"urllib", "http", "socket", "ssl", "subprocess"})


if __name__ == "__main__":
    unittest.main()
