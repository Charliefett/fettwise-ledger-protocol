"""date.py and v0.2/checker.py must give the same verdict on every input.

date.py is the part of the checker that says "this stamp digest was in the
world no later than this Bitcoin block", cut out into one file. This test
does three things:

  1. Text. The functions cut out whole are compared with the checker's as
     text, and every limit as a value. They must be identical.
  2. Verdict. Both are run on the same proof files and the same headers
     file, and any difference fails: the status, the block, the block hash
     and time, and every note.
  3. Holds. A changed proof or a changed header never gives an earlier
     date, and a changed block gives no date at all.

Nothing in v0.2/ is changed: that folder is the signed release file.

Two kinds of input:
  * Real: the proofs and Bitcoin block headers in this repository. Both
    files run exactly as shipped, work floor included.
  * Made up: the work floor and the lowest height a block can state are
    moved in BOTH files for the length of the test, so a block can be mined
    here in milliseconds. This is only to build proofs that reach every
    branch of the code. Each made-up block states its true height.

Run from the top folder:   python3 -m unittest core.test_date -v
Standard library only.
"""
import contextlib
import copy
import glob
import inspect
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
from core import core as one        # noqa: E402  the entry check in one file
from core import date as two        # noqa: E402  the date check in one file

CUT_WHOLE = ["_Reader", "_read_node", "parse_proof", "apply_step", "proof_attestations",
             "header_target", "header_work", "check_header", "header_time", "height_script",
             "check_height", "_hex", "_no_dup_keys", "_height_key", "read_proof_file", "sha256"]
NAME_NOTE = "file name is not <stamp digest>.ots"   # a ledger-folder rule; date.py reads one file
FIRST = "4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe"
FIRST_PROOF = "df2068545f3d75364526e2c24a736a4d071a7356ce4bd5ed7f5a09eab1bf131d"
JUNK = [None, 0, 1, -1, True, False, 1.5, "", "00", "zz", [], {}, [[]], {"a": 1},
        "0" * 64, "f" * 64, "0" * 160]


# ------------------------------------------------------------- run both

def by_checker(proofs, headers_raw):
    """Run the checker on a ledger folder holding these proof files and this
    headers file. Returns one row per proof, or why the headers were refused."""
    with tempfile.TemporaryDirectory() as tmp:
        os.mkdir(os.path.join(tmp, "proofs"))
        for i, raw in enumerate(proofs):
            with open(os.path.join(tmp, "proofs", f"case-{i:07d}.ots"), "wb") as f:
                f.write(raw)
        if headers_raw is not None:
            with open(os.path.join(tmp, checker.HEADERS_FILE), "wb") as f:
                f.write(headers_raw)
        try:
            _, _, _, detail = checker.load_proofs(tmp)
        except checker.Bad as exc:
            return "headers refused: " + str(exc)
    rows = []
    for row in detail["files"]:
        rows.append({"stamp_digest": row["stamp_digest"], "status": row["status"], "anchor": row["anchor"],
                     "block": None if row["anchor"] is None else detail["blocks"][row["anchor"]],
                     "notes": [n for n in row["notes"] if n != NAME_NOTE]})
    return rows


def by_date(proofs, headers_raw):
    headers, refused = {}, {}
    if headers_raw is not None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, two.HEADERS_FILE)
            with open(path, "wb") as f:
                f.write(headers_raw)
            try:
                _, headers, refused = two.load_headers(path)
            except two.Bad as exc:
                return "headers refused: " + str(exc)
    return [two.date(raw, headers, refused) for raw in proofs]


@contextlib.contextmanager
def floor_moved():
    """Let a block be mined here in milliseconds, in both files alike."""
    old = [(m, m.MAX_TARGET, m.BIP34_HEIGHT) for m in (checker, two)]
    for m in (checker, two):
        m.MAX_TARGET, m.BIP34_HEIGHT = 2 ** 256, 0
    try:
        yield
    finally:
        for m, target, height in old:
            m.MAX_TARGET, m.BIP34_HEIGHT = target, height


# ------------------------------------------------------------- builders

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
    script = checker.height_script(height) + b"/date test/"
    return (b"\x01\x00\x00\x00" + b"\x01" + b"\x00" * 32 + b"\xff" * 4 + bytes([len(script)]) + script
            + b"\xff" * 4 + b"\x01" + b"\x00" * 8 + b"\x00" + b"\x00" * 4)


EASY_BITS = 0x207FFFFF          # about one hash in two passes


def mine_header(merkle_root, t=1_765_000_000):
    target = checker.header_target(b"\x00" * 72 + EASY_BITS.to_bytes(4, "little") + b"\x00" * 4)
    for nonce in range(1 << 20):
        h = (b"\x00\x00\x00\x20" + b"\x00" * 32 + merkle_root + t.to_bytes(4, "little")
             + EASY_BITS.to_bytes(4, "little") + nonce.to_bytes(4, "little"))
        if int.from_bytes(checker.sha256(checker.sha256(h)), "little") <= target:
            return h
    raise RuntimeError("could not mine")


def att(tag, payload):
    return b"\x00" + tag + varbytes(payload)


def join(items):
    """Several things at one point of a proof: all but the last are marked 0xff."""
    return b"".join(b"\xff" + i for i in items[:-1]) + items[-1]


def proof_file(digest, node):
    return checker.PROOF_MAGIC + b"\x01" + bytes([checker.OP_SHA256]) + digest + node


class World:
    """Made-up blocks, and the headers file that holds them."""

    def __init__(self, rng):
        self.rng, self.headers, self.heights, self.next = rng, {}, {}, 1000

    def block_for(self, beside, kind="true"):
        """A block whose merkle root is reached from `beside` by
        prepend(txid), sha256, sha256. Returns (txid, the height to name)."""
        height, self.next = self.next, self.next + self.rng.randint(1, 3)
        tx = coinbase(height)
        txid = checker.sha256(checker.sha256(tx))
        header = mine_header(checker.sha256(checker.sha256(txid + beside)))
        shown = {"coinbase": tx.hex(), "branch": [beside.hex()]}
        if kind == "no header":
            return txid, height
        self.headers[str(height)] = header.hex()
        if kind == "false height":                     # states another height than it is filed under
            shown["coinbase"] = coinbase(height + 7).hex()
        if kind != "nothing shown":
            self.heights[str(height)] = shown
        return txid, height

    def file(self):
        return json.dumps({"source": "made up for the date test", "headers": self.headers,
                           "heights": self.heights}).encode()

    def leaf(self, msg):
        """End a branch at message `msg`."""
        rng, c = self.rng, checker
        kind = rng.choice(["true"] * 5 + ["no header", "nothing shown", "false height", "wrong root",
                                          "pending", "pending", "bad uri", "unknown", "bad height"])
        if kind in ("true", "no header", "nothing shown", "false height"):
            beside = c.sha256(msg)
            txid, height = self.block_for(beside, kind)
            return (bytes([c.OP_SHA256, c.OP_PREPEND]) + varbytes(txid) + bytes([c.OP_SHA256, c.OP_SHA256])
                    + att(c.ATT_BITCOIN, varuint(height)))
        if kind == "wrong root":                       # names a block on file that this path does not reach
            names = sorted(self.heights) or ["1000"]
            return bytes([c.OP_SHA256]) + att(c.ATT_BITCOIN, varuint(int(rng.choice(names))))
        if kind == "pending":
            return att(c.ATT_PENDING, varbytes(b"https://calendar.example/" + bytes(rng.choices(c.URI_CHARS, k=5))))
        if kind == "bad uri":
            return att(c.ATT_PENDING, varbytes(b"https://calendar.example/?" + bytes([rng.randrange(256)])))
        if kind == "bad height":                       # a Bitcoin leaf where the message is not 32 bytes
            return att(c.ATT_BITCOIN, varuint(rng.randrange(2 ** 34)))
        return att(bytes(rng.randrange(256) for _ in range(8)), bytes(rng.randrange(256) for _ in range(rng.randint(0, 12))))

    def tree(self, msg, depth):
        """A random proof tree from message `msg`: steps, forks and leaves."""
        rng, c = self.rng, checker
        items = []
        for _ in range(rng.choice([1, 1, 1, 2, 2, 3]) if depth < 4 else 1):
            if depth >= 4 or rng.random() < 0.35:
                items.append(self.leaf(msg))
                continue
            op = rng.choice([c.OP_APPEND, c.OP_PREPEND, c.OP_SHA256, c.OP_SHA256,
                             rng.choice(c.OPS_NO_ARG), rng.choice([0x01, 0x09, 0x66, 0xF4])])
            arg = bytes(rng.randrange(256) for _ in range(rng.randint(1, 40))) if op in c.OPS_WITH_ARG else None
            nxt = c.apply_step(op, arg, msg)
            step = bytes([op]) + (varbytes(arg) if arg is not None else b"")
            # a step the checker does not follow still needs a well-formed branch after it
            items.append(step + self.tree(nxt if nxt is not None else msg, depth + 1))
        seen, unique = set(), []
        for i in items:                                # a repeated step is refused; keep some, drop most
            key = i[:1] if i[0] in c.OPS_NO_ARG else i
            if key in seen and rng.random() < 0.9:
                continue
            seen.add(key)
            unique.append(i)
        return join(unique)


# ---------------------------------------------------------------- tests

class SameText(unittest.TestCase):
    def test_the_functions_cut_out_whole_are_the_checkers_own_text(self):
        for name in CUT_WHOLE:
            self.assertEqual(inspect.getsource(getattr(two, name)), inspect.getsource(getattr(checker, name)), name)

    def test_every_limit_has_the_checkers_value(self):
        names = [n for n in dir(two) if n.isupper()]
        self.assertGreaterEqual(len(names), 25)
        for name in names:
            self.assertEqual(getattr(two, name), getattr(checker, name), name)

    def test_nothing_outside_python_is_used(self):
        with open(two.__file__) as f:
            lines = [ln.split()[1] for ln in f if ln.startswith(("import ", "from "))]
        self.assertEqual(sorted(lines), ["hashlib", "json", "os", "sys", "time"])


class RealData(unittest.TestCase):
    """The proofs and headers in this repository, both files as shipped."""

    @classmethod
    def setUpClass(cls):
        cls.paths = sorted(glob.glob(os.path.join(TOP, "**", "*.ots"), recursive=True))
        cls.proofs = []
        for p in cls.paths:
            with open(p, "rb") as f:
                cls.proofs.append(f.read())
        # one headers file holding every real block on hand
        merged = {"source": "the headers files and the test vector in this repository", "headers": {}, "heights": {}}
        for p in sorted(glob.glob(os.path.join(TOP, "**", checker.HEADERS_FILE), recursive=True)):
            with open(p) as f:
                obj = json.load(f)
            merged["headers"].update(obj["headers"])
            merged["heights"].update(obj["heights"])
        with open(os.path.join(TOP, "v0.2", "tests", "vectors", "real-header-block-979155.json")) as f:
            vec = json.load(f)
        merged["headers"][str(vec["height"])] = vec["header"]
        merged["heights"][str(vec["height"])] = {"coinbase": vec["coinbase"], "branch": vec["branch"]}
        cls.merged = merged
        cls.headers_raw = json.dumps(merged).encode()
        cls.base = by_date(cls.proofs, cls.headers_raw)

    def same(self, proofs, headers_raw, note=""):
        a, b = by_checker(proofs, headers_raw), by_date(proofs, headers_raw)
        if a != b:                                     # find the first case that differs, for the message
            if isinstance(a, str) or isinstance(b, str):
                self.assertEqual(a, b, note)
            for i, (x, y) in enumerate(zip(a, b)):
                self.assertEqual(x, y, f"checker and date disagree ({note}, case {i})")
        if not isinstance(b, str):
            self.assertEqual(len(b), len(proofs))
        return b

    def test_the_real_proofs_give_the_same_date_in_both(self):
        self.assertGreaterEqual(len(self.paths), 5)
        rows = self.same(self.proofs, self.headers_raw)
        anchored = {r["stamp_digest"]: r["anchor"] for r in rows if r["status"] == "anchored"}
        self.assertEqual(anchored.get(FIRST_PROOF), 979414)
        self.assertEqual(anchored.get("10ec264654559054e3a912fedd5ad076a1e8111133d850e1d1c1cb8ca9e559ca"), 979472)
        self.assertGreaterEqual(len(anchored), 4)
        self.assertIn("pending", [r["status"] for r in rows])

    def test_without_a_headers_file_nothing_is_dated(self):
        rows = self.same(self.proofs, None)
        self.assertNotIn("anchored", [r["status"] for r in rows])
        self.assertIn("unchecked", [r["status"] for r in rows])

    def test_the_date_file_meets_the_core_file_at_the_stamp_digest(self):
        e = one.parse(one.load(os.path.join(TOP, "ledger", "entries", FIRST + ".json")))
        one.verify(e)
        with open(os.path.join(TOP, "ledger", "proofs", one.stamp_digest(e).hex() + ".ots"), "rb") as f:
            raw = f.read()
        _, headers, refused = two.load_headers(os.path.join(TOP, "ledger", two.HEADERS_FILE))
        row = two.date(raw, headers, refused)
        self.assertEqual(row["stamp_digest"], one.stamp_digest(e).hex())
        self.assertEqual((row["status"], row["anchor"]), ("anchored", 979414))
        self.assertEqual(row["block"]["hash"], "000000000000000000012d1d44bd40bc7fc014a9081d52ca075d536aeec86f13")

    def test_every_one_byte_change_and_every_cut_of_every_real_proof(self):
        cases, origin = [], []
        for k, raw in enumerate(self.proofs):
            for i in range(len(raw)):
                for changed in {raw[i] ^ 0x01, raw[i] ^ 0x80, 0xFF, 0x00} - {raw[i]}:
                    cases.append(raw[:i] + bytes([changed]) + raw[i + 1:])
                    origin.append(k)
                cases.append(raw[:i])
                origin.append(k)
            cases.append(raw + b"\x00")
            origin.append(k)
        rows = self.same(cases, self.headers_raw, "changed real proof")
        self.assertGreaterEqual(len(rows), 30000)
        moved = 0
        for row, k in zip(rows, origin):
            if row["status"] == "anchored":            # a change off the path to a block leaves that block's date
                was = self.base[k]
                self.assertEqual(row["stamp_digest"], was["stamp_digest"], "a changed digest still gave a date")
                self.assertEqual(was["status"], "anchored", "a change gave a date to a proof that had none")
                self.assertGreaterEqual(row["anchor"], was["anchor"], "a changed proof gave an earlier date")
                moved += 1
        self.assertGreaterEqual(len(rows) - moved, 10000)   # the rest lost their date

    def test_every_one_character_change_to_the_headers_file(self):
        with open(os.path.join(TOP, "ledger", checker.HEADERS_FILE)) as f:
            good = json.load(f)
        with open(os.path.join(TOP, "ledger", "proofs", FIRST_PROOF + ".ots"), "rb") as f:
            first = f.read()
        proofs = [first] + [p for p in self.proofs if p != first]
        base = self.same(proofs, json.dumps(good).encode())
        self.assertEqual(base[0]["anchor"], 979414)
        spots = [("headers", h, None) for h in good["headers"]]
        spots += [("heights", h, "coinbase") for h in good["heights"]]
        spots += [("heights", h, j) for h in good["heights"] for j in range(len(good["heights"][h]["branch"]))]
        n = 0
        for part, h, sub in spots:
            val = good[part][h] if sub is None else (
                good[part][h]["coinbase"] if sub == "coinbase" else good[part][h]["branch"][sub])
            step = 1 if h == "979414" else 7           # every character of the first entry's block; a spread of the rest
            for i in range(0, len(val), step):
                m = copy.deepcopy(good)
                changed = val[:i] + ("0" if val[i] != "0" else "1") + val[i + 1:]
                if sub is None:
                    m[part][h] = changed
                elif sub == "coinbase":
                    m[part][h]["coinbase"] = changed
                else:
                    m[part][h]["branch"][sub] = changed
                rows = self.same(proofs, json.dumps(m).encode(), f"{part} {h} {sub} character {i}")
                for row, was in zip(rows, base):
                    if row["status"] == "anchored":
                        self.assertEqual(was["status"], "anchored", "a change gave a date to a proof that had none")
                        self.assertGreaterEqual(row["anchor"], was["anchor"], "a changed headers file gave an earlier date")
                        self.assertNotEqual(str(row["anchor"]), h, "a changed block still gave a date")
                n += 1
        self.assertGreaterEqual(n, 2500)

    def test_broken_headers_files(self):
        good = self.merged
        some = sorted(good["headers"])[0]
        cases = []
        for key in ("source", "headers", "heights", "extra"):
            m = copy.deepcopy(good)
            m.pop(key, None)
            cases.append(m)
            for junk in JUNK + ["x" * 200, "x" * 201]:
                m = copy.deepcopy(good)
                m[key] = junk
                cases.append(m)
        for bad_key in ("0" + some, " " + some, some + " ", "-1", "", "1e3", "0", "00", "9" * 10, "9" * 11,
                        "0x10", "979414.0", "٣"):
            for part in ("headers", "heights"):
                m = copy.deepcopy(good)
                m[part][bad_key] = m[part][some]
                cases.append(m)
                m = copy.deepcopy(m)
                del m[part][some]
                cases.append(m)
        for junk in JUNK + [good["headers"][some].upper(), good["headers"][some][:-2], good["headers"][some] + "00"]:
            m = copy.deepcopy(good)
            m["headers"][some] = junk
            cases.append(m)
            m = copy.deepcopy(good)
            m["heights"][some] = junk
            cases.append(m)
            for field in ("coinbase", "branch"):
                m = copy.deepcopy(good)
                m["heights"][some][field] = junk
                cases.append(m)
            m = copy.deepcopy(good)
            m["heights"][some]["branch"][0] = junk
            cases.append(m)
        tx, branch = good["heights"][some]["coinbase"], good["heights"][some]["branch"]
        others = sorted(good["headers"])[1:]
        for shown in ({"coinbase": tx}, {"branch": branch}, {"coinbase": tx, "branch": branch, "x": 1},
                      {"coinbase": tx.upper(), "branch": branch}, {"coinbase": tx[:-1], "branch": branch},
                      {"coinbase": tx + "00", "branch": branch}, {"coinbase": "", "branch": branch},
                      {"coinbase": tx, "branch": []}, {"coinbase": tx, "branch": branch[::-1]},
                      {"coinbase": tx, "branch": branch[:-1]}, {"coinbase": tx, "branch": branch + branch[:1]},
                      {"coinbase": tx, "branch": (branch * 3)[:32]}, {"coinbase": tx, "branch": (branch * 3)[:33]},
                      {"coinbase": "00" * 1000000, "branch": branch}, {"coinbase": "00" * 1000001, "branch": branch},
                      good["heights"][others[0]]):
            m = copy.deepcopy(good)
            m["heights"][some] = shown
            cases.append(m)
        for a in others:                               # one block's header or height proof filed under another height
            m = copy.deepcopy(good)
            m["headers"][some], m["headers"][a] = m["headers"][a], m["headers"][some]
            cases.append(m)
            m = copy.deepcopy(good)
            m["headers"][some] = m["headers"][a]
            m["heights"][some] = m["heights"][a]
            cases.append(m)
        text = json.dumps(good)
        raws = [json.dumps(m).encode() for m in cases]
        raws += [b"", b"[]", b"null", b"\xef\xbb\xbf" + text.encode(), text.encode("utf-16"),
                 text.encode() + b"\xff", text.encode() + b" x", text.encode() + b"\n",
                 (text[:-1] + ', "source": "twice"}').encode(),
                 text.replace('"headers": {', '"headers": {"%s": "%s", ' % (some, good["headers"][some]), 1).encode(),
                 text.replace('"source": "', '"source": NaN, "x": "', 1).encode(),
                 b"[" * 100000 + b"]" * 100000,
                 text.encode() + b" " * (checker.MAX_HEADERS_FILE_BYTES - len(text.encode())),
                 text.encode() + b" " * (checker.MAX_HEADERS_FILE_BYTES + 1 - len(text.encode()))]
        refused = dated = 0
        for i, raw in enumerate(raws):
            rows = self.same(self.proofs, raw, f"broken headers file {i}")
            refused += isinstance(rows, str)
            dated += not isinstance(rows, str) and any(r["status"] == "anchored" for r in rows)
        self.assertGreaterEqual(len(raws), 250)
        self.assertGreaterEqual(refused, 100)
        self.assertGreaterEqual(dated, 20)

    def test_a_link_or_a_folder_in_place_of_a_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = os.path.join(tmp, "good.json")
            with open(good, "wb") as f:
                f.write(self.headers_raw)
            link = os.path.join(tmp, "link.json")
            os.symlink(good, link)
            for path in (link, tmp, os.path.join(tmp, "none.json")):
                with self.assertRaises(two.Bad):
                    two.load_headers(path)
                with self.assertRaises(checker.Bad):
                    checker.load_json(path, checker.MAX_HEADERS_FILE_BYTES)
                for mod in (two, checker):
                    with self.assertRaises(mod.Bad):
                        mod.read_proof_file(path)
            big = os.path.join(tmp, "big.ots")
            with open(big, "wb") as f:
                f.write(self.proofs[0] + b"\x00" * two.MAX_PROOF_BYTES)
            for mod in (two, checker):
                with self.assertRaises(mod.Bad):
                    mod.read_proof_file(big)


class MadeUp(unittest.TestCase):
    """Proofs and blocks built here, to reach every branch of the code."""

    def same(self, proofs, headers_raw, note=""):
        return RealData.same(self, proofs, headers_raw, note)

    def test_random_proof_trees_into_made_up_blocks(self):
        rng = random.Random(979414)
        with floor_moved():
            world, proofs, digests = World(rng), [], []
            for _ in range(1500):
                digest = bytes(rng.randrange(256) for _ in range(32))
                proofs.append(proof_file(digest, world.tree(digest, 0)))
                digests.append(digest.hex())
            raw = world.file()
            self.assertLess(len(raw), checker.MAX_HEADERS_FILE_BYTES)
            rows = self.same(proofs, raw, "random tree")
            count = {s: sum(r["status"] == s for r in rows) for s in ("anchored", "pending", "unchecked", "bad")}
            for status, n in count.items():
                self.assertGreaterEqual(n, 40, f"too few {status} cases to mean anything: {count}")
            notes = {n.split(":")[0].rstrip("0123456789 ") for r in rows for n in r["notes"]}
            self.assertGreaterEqual(len(notes), 8, notes)
            # the same proofs, each with one byte changed, and with a cut
            changed, origin = [], []
            for k, p in enumerate(proofs):
                for _ in range(6):
                    i = rng.randrange(len(p))
                    changed.append(p[:i] + bytes([p[i] ^ (1 << rng.randrange(8))]) + p[i + 1:])
                    origin.append(k)
                changed.append(p[:rng.randrange(len(p))])
                origin.append(k)
            for row, k in zip(self.same(changed, raw, "changed random tree"), origin):
                if row["status"] == "anchored":        # a change can mend a broken leaf elsewhere; never the digest
                    self.assertEqual(row["stamp_digest"], digests[k], "a proof with a changed digest still gave a date")
        # with the floor back in place, no made-up block counts in either file
        back = self.same(proofs, raw, "random tree, floor in place")
        self.assertNotIn("anchored", [r["status"] for r in back])

    def test_the_lowest_block_wins_and_each_status_has_its_case(self):
        rng, c = random.Random(1), checker
        with floor_moved():
            world = World(rng)
            digest = bytes(range(32))

            def to_block(kind, salt=b""):
                salt = kind.encode() + salt
                msg = c.sha256(digest + salt)
                txid, height = world.block_for(c.sha256(msg), kind)
                node = (bytes([c.OP_APPEND]) + varbytes(salt) + bytes([c.OP_SHA256, c.OP_SHA256, c.OP_PREPEND])
                        + varbytes(txid) + bytes([c.OP_SHA256, c.OP_SHA256]) + att(c.ATT_BITCOIN, varuint(height)))
                return node, height

            low, low_h = to_block("true")
            high, high_h = to_block("true", b" again")
            none, _ = to_block("no header")
            bare, _ = to_block("nothing shown")
            false, _ = to_block("false height")
            pend = att(c.ATT_PENDING, varbytes(b"https://calendar.example"))
            odd = att(b"\x01" * 8, b"")
            deep = bytes([c.OP_SHA256]) * c.MAX_PROOF_DEPTH + pend
            wide = bytes([c.OP_APPEND]) + varbytes(b"\x00" * c.MAX_OP_BYTES) + pend
            cases = {
                "two blocks": (join([high, low]), "anchored", low_h),
                "two blocks, other order": (join([low, high]), "anchored", low_h),
                "a block and a calendar": (join([pend, high]), "anchored", high_h),
                "a block and a false block": (join([false, high]), "anchored", high_h),
                "calendar only": (pend, "pending", None),
                "two calendars": (join([pend, bytes([c.OP_SHA256]) + pend]), "pending", None),
                "no header on file": (none, "unchecked", None),
                "header on file, height not shown": (bare, "unchecked", None),
                "no header and a calendar": (join([pend, none]), "unchecked", None),
                "header on file states another height": (false, "bad", None),
                "false block and a calendar": (join([pend, false]), "bad", None),
                "a leaf nobody reads": (odd, "bad", None),
                "a hash this file does not follow": (bytes([c.OP_SHA1]) + low[low.index(bytes([c.OP_SHA256])):], "bad", None),
                "nested one step too deep": (bytes([c.OP_SHA256]) + deep, "bad", None),
                "nested as deep as allowed": (deep, "pending", None),
                "a message grown past the limit": (wide, "bad", None),
                "a repeated step": (join([bytes([c.OP_SHA256]) + pend, bytes([c.OP_SHA256]) + pend]), "bad", None),
                "a block named with a number too long": (att(c.ATT_BITCOIN, b"\x80" * 9 + b"\x01"), "bad", None),
                "a block height of 2^32": (bytes([c.OP_SHA256]) + att(c.ATT_BITCOIN, varuint(2 ** 32)), "bad", None),
                "bytes after the block height": (bytes([c.OP_SHA256]) + att(c.ATT_BITCOIN, varuint(5) + b"\x00"), "bad", None),
            }
            raw = world.file()
            rows = self.same([proof_file(digest, node) for node, _, _ in cases.values()], raw, "hand-built")
            for (name, (_, status, anchor)), row in zip(cases.items(), rows):
                self.assertEqual((row["status"], row["anchor"]), (status, anchor), f"{name}: {row['notes']}")
            # wrong first bytes of the file
            good = proof_file(digest, low)
            n = len(c.PROOF_MAGIC)
            heads = [good[:n] + b"\x02" + good[n + 1:], good[:n + 1] + bytes([c.OP_SHA1]) + good[n + 2:],
                     b"\x01" + good[1:], good + b"\x00", good[n:], b"", good * 600]
            self.assertGreater(len(heads[-1]), c.MAX_PROOF_BYTES)
            for row in self.same(heads, raw, "wrong first bytes"):
                self.assertEqual(row["status"], "bad")

    def test_header_and_height_checks_on_their_own(self):
        rng = random.Random(7)

        def both(fn, *args):
            out = []
            for mod in (checker, two):
                try:
                    out.append(("ok", getattr(mod, fn)(*args)))
                except mod.Bad as exc:
                    out.append(("refused", str(exc)))
            self.assertEqual(out[0], out[1], f"{fn}{args!r}"[:200])
            return out[0]

        with open(os.path.join(TOP, "v0.2", "tests", "vectors", "real-header-block-979155.json")) as f:
            vec = json.load(f)
        header, tx = bytes.fromhex(vec["header"]), bytes.fromhex(vec["coinbase"])
        branch = [bytes.fromhex(b) for b in vec["branch"]]
        self.assertEqual(both("header_work", header), ("ok", vec["hash"]))
        self.assertEqual(both("check_height", header, vec["height"], tx, branch), ("ok", None))
        for i in range(80):                            # every byte of a real header, three ways
            for x in (0x01, 0x80, 0xFF):
                h = header[:i] + bytes([header[i] ^ x]) + header[i + 1:]
                self.assertEqual(both("header_work", h)[0], "refused", f"header byte {i}")
                both("check_header", h, header[36:68])
                self.assertEqual(both("check_height", h, vec["height"], tx, branch)[0], "refused")
        for i in range(len(tx)):                       # every byte of the real first transaction
            t = tx[:i] + bytes([tx[i] ^ 0x01]) + tx[i + 1:]
            self.assertEqual(both("check_height", header, vec["height"], t, branch)[0], "refused", f"tx byte {i}")
        for height in list(range(0, 20)) + [127, 128, 255, 256, 32767, 32768, 2 ** 23 - 1, 2 ** 23,
                                             checker.BIP34_HEIGHT - 1, checker.BIP34_HEIGHT, vec["height"] - 1,
                                             vec["height"] + 1, 2 ** 31, 2 ** 32 - 1, 2 ** 32, -1, True, 1.0, "979155", None]:
            if isinstance(height, int) and not isinstance(height, bool) and 0 <= height < 2 ** 40:
                self.assertEqual(checker.height_script(height), two.height_script(height))
            if height != vec["height"]:
                self.assertEqual(both("check_height", header, height, tx, branch)[0], "refused", repr(height))
        for bad in (branch[:-1], branch[::-1], branch + [bytes(32)], [], [b"\x00"] * 12, branch * 3, ["00" * 32] * 12):
            self.assertEqual(both("check_height", header, vec["height"], tx, bad)[0], "refused")
        for _ in range(3000):                          # random headers; the difficulty field is where the rules are
            h = bytes(rng.randrange(256) for _ in range(rng.choice([80] * 8 + [0, 79, 81])))
            if len(h) == 80 and rng.random() < 0.7:
                bits = (rng.choice([0, 1, 2, 3, 4, 0x17, 0x1d, 0x20, 0x21, 0x22, 0xff]) << 24) | rng.randrange(1 << 24)
                h = h[:72] + bits.to_bytes(4, "little") + h[76:]
            both("header_work", h)
            both("check_header", h, h[36:68])
            both("check_height", h, rng.randrange(2 ** 33), tx, branch)
        with floor_moved():
            for _ in range(300):
                h = mine_header(bytes(rng.randrange(256) for _ in range(32)))
                self.assertEqual(both("header_work", h)[0], "ok")
        self.assertEqual(both("header_work", h)[0], "refused")


class CommandLine(unittest.TestCase):
    def run_date(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = two.main(["date.py", *args])
        return code, out.getvalue() + err.getvalue()

    def test_the_command_line(self):
        proof = os.path.join(TOP, "ledger", "proofs", FIRST_PROOF + ".ots")
        headers = os.path.join(TOP, "ledger", two.HEADERS_FILE)
        code, text = self.run_date(proof, headers)
        self.assertEqual(code, 0)
        self.assertIn("stamp digest " + FIRST_PROOF, text)
        self.assertIn("dated: this stamp digest existed no later than Bitcoin block 979414", text)
        self.assertIn("block hash   000000000000000000012d1d44bd40bc7fc014a9081d52ca075d536aeec86f13", text)
        self.assertIn("compare the block hash with a Bitcoin node", text)
        code, text = self.run_date(proof)
        self.assertEqual(code, 1)
        self.assertIn("NO DATE (unchecked)", text)
        self.assertIn("names Bitcoin block 979414: no header on file to check it", text)
        waiting = glob.glob(os.path.join(TOP, "v0.2", "first-post-rehearsal", "ledger", "proofs", "*.ots"))[0]
        code, text = self.run_date(waiting, headers)
        self.assertEqual(code, 1)
        self.assertIn("NO DATE (pending)", text)
        other = os.path.join(TOP, "v0.2", "first-stamp", "ledger", two.HEADERS_FILE)
        code, text = self.run_date(proof, other)       # a real headers file without this proof's block
        self.assertEqual(code, 1)
        self.assertIn("NO DATE (unchecked)", text)
        code, text = self.run_date(headers, headers)   # not a proof file
        self.assertEqual(code, 1)
        self.assertIn("NO DATE (bad)", text)
        code, text = self.run_date(proof, proof)       # not a headers file
        self.assertEqual(code, 1)
        self.assertIn("INVALID: not valid JSON", text)
        self.assertEqual(self.run_date()[0], 2)
        self.assertEqual(self.run_date(proof, headers, headers)[0], 2)


if __name__ == "__main__":
    unittest.main()
