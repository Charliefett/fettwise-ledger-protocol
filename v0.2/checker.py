#!/usr/bin/env python3
"""Fettwise box checker. Working construction v0.2.

Status: NOT FROZEN, NOT REVIEWED by a cryptographer. Read SPEC.md.

This file needs only the Python standard library and holds no private-key
code. It answers one question about a ledger folder: for each entry, did
key K sign an entry with id I, and what anchor (if any) covers that exact
signature. If the entry names a not-before block, it also says whether the
header on file confirms that block.

Anchors come from one of two places, never both:
  proofs/            OpenTimestamps proof files, one per stamp digest. The
                     checker replays each proof itself, from the entry's own
                     stamp digest to a Bitcoin block's merkle root, and
                     checks that root and the proof of work against the
                     block header in bitcoin-headers.json. A header is
                     used at a height only when the block's first
                     transaction, also on file, states that height and
                     hashes up to the header. It does not talk
                     to a Bitcoin node: it prints each block hash so you can
                     compare it with one.
  anchors.test.json  SIMULATED heights for test ledgers. Not Bitcoin.

Usage:
    python3 checker.py ledger <ledger-dir> [--json]
    python3 checker.py entry <entry.json>
    python3 checker.py content <entry.json> <content-file>
    python3 checker.py proof <proof.ots> [<header-hex>]
"""
import argparse
import hashlib
import json
import os
import sys
import time

VERSION = "0.2"
ENTRY_LABEL = b"fettwise/entry/v0.2\x00"
STAMP_LABEL = b"fettwise/stamp/v0.2\x00"
RETIRE_LABEL = b"fettwise/retire/v0.2\x00"

MAX_BUILT_ON = 256
MAX_FILE_BYTES = 256 * 1024
MAX_HEIGHT = 2**40

# OpenTimestamps proof files and Bitcoin block headers.
PROOF_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
ATT_BITCOIN = bytes.fromhex("0588960d73d71901")
ATT_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
OP_SHA1, OP_RIPEMD160, OP_SHA256, OP_KECCAK256 = 0x02, 0x03, 0x08, 0x67
OP_APPEND, OP_PREPEND, OP_REVERSE, OP_HEXLIFY = 0xF0, 0xF1, 0xF2, 0xF3
OPS_WITH_ARG = (OP_APPEND, OP_PREPEND)
OPS_NO_ARG = (OP_SHA1, OP_RIPEMD160, OP_SHA256, OP_KECCAK256, OP_REVERSE, OP_HEXLIFY)
MAX_PROOF_BYTES = 64 * 1024
MAX_PROOF_DEPTH = 256
MAX_OP_BYTES = 4096
MAX_ATT_PAYLOAD = 8192
MAX_URI_BYTES = 1000
URI_CHARS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:"
PROOFS_DIR = "proofs"
HEADERS_FILE = "bitcoin-headers.json"
TEST_ANCHORS_FILE = "anchors.test.json"
# Work floor. A header must claim at least this much work (a target at or
# below this number) or it is refused, so that a header mined cheaply at a
# made-up low difficulty cannot pass. Bitcoin block 979155 (December 2026)
# needed about 8 times more work than this. See SPEC.md sections 5 and 9.
MAX_TARGET = 2**180
ENTRY_KEYS = {"v", "nonce", "content_fp", "prev", "built_on", "pubkey", "id", "sig"}
OPTIONAL_ENTRY_KEYS = {"not_before"}
NOT_BEFORE_KEYS = {"height", "block"}

# Height. An 80-byte header does not state its own height. Since block
# 227931 the first transaction of every block does (BIP 34), and the header
# commits to that transaction. A header is used at a height only with that
# transaction and the hashes that lead from it to the header's merkle root.
BIP34_HEIGHT = 227931
MAX_COINBASE_BYTES = 1000000
MAX_BRANCH = 32
HEIGHT_KEYS = {"coinbase", "branch"}
NO_HEIGHT = "nothing on file shows it is a block of that height"
MAX_HEADERS_FILE_BYTES = 8 * 1024 * 1024


class Bad(Exception):
    """An entry or ledger file that breaks a rule."""


# ---------------------------------------------------------------- BIP-340
# Schnorr signature verification on secp256k1, written from BIP-340.
# Tested against the official vectors in tests/vectors/.

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        lam = (3 * a[0] * a[0] * pow(2 * a[1], -1, _P)) % _P
    else:
        lam = ((b[1] - a[1]) * pow(b[0] - a[0], -1, _P)) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return (x, (lam * (a[0] - x) - a[1]) % _P)


def _point_mul(pt, n):
    out = None
    for i in range(256):
        if (n >> i) & 1:
            out = _point_add(out, pt)
        pt = _point_add(pt, pt)
    return out


def _lift_x(x):
    if x >= _P:
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        return None
    return (x, y if y & 1 == 0 else _P - y)


def schnorr_verify(msg, pubkey, sig):
    """True only if sig is a valid BIP-340 signature of msg by pubkey."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(int.from_bytes(pubkey, "big"))
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if pt is None or r >= _P or s >= _N:
        return False
    e = int.from_bytes(
        _tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % _N
    R = _point_add(_point_mul(_G, s), _point_mul(pt, _N - e))
    if R is None or R[1] & 1 or R[0] != r:
        return False
    return True


# ------------------------------------------------------------- the format

def sha256(b):
    return hashlib.sha256(b).digest()


def entry_preimage(nonce, content_fp, prev, built_on, pubkey, not_before=None):
    """The exact bytes that are hashed to make an entry id.

    label | nonce(32) | content_fp(32) | prev flag(1) [prev id(32)]
          | count(4, big-endian) | built_on ids (32 each) | pubkey(32)
          [ 0x01 | height(4, big-endian) | block hash(32) ]   only with a not-before block

    not_before is None or (height, block hash). The block hash is the 32
    bytes in the order a block explorer shows them. Nothing is added when
    it is None, so an entry made before this field existed keeps its id.
    """
    for name, v in (("nonce", nonce), ("content_fp", content_fp), ("pubkey", pubkey)):
        if len(v) != 32:
            raise Bad(f"{name} must be 32 bytes")
    if prev is not None and len(prev) != 32:
        raise Bad("prev must be 32 bytes or absent")
    if len(built_on) > MAX_BUILT_ON:
        raise Bad(f"more than {MAX_BUILT_ON} built-on links")
    if any(len(b) != 32 for b in built_on):
        raise Bad("each built-on link must be 32 bytes")
    if len(set(built_on)) != len(built_on):
        raise Bad("a built-on link is repeated")
    out = ENTRY_LABEL + nonce + content_fp
    out += b"\x00" if prev is None else b"\x01" + prev
    out += len(built_on).to_bytes(4, "big") + b"".join(built_on) + pubkey
    if not_before is not None:
        try:
            height, block = not_before
        except (TypeError, ValueError):
            raise Bad("not-before must be a height and a block hash")
        if isinstance(height, bool) or not isinstance(height, int) or not 0 <= height < 2**32:
            raise Bad("not-before height must be a whole number below 2^32")
        if not isinstance(block, bytes) or len(block) != 32:
            raise Bad("not-before block hash must be 32 bytes")
        out += b"\x01" + height.to_bytes(4, "big") + block
    return out


def entry_id(nonce, content_fp, prev, built_on, pubkey, not_before=None):
    return sha256(entry_preimage(nonce, content_fp, prev, built_on, pubkey, not_before))


def stamp_preimage(eid, sig):
    """label | id(32) | exact signature(64). 116 bytes."""
    if len(eid) != 32 or len(sig) != 64:
        raise Bad("stamp needs a 32-byte id and a 64-byte signature")
    return STAMP_LABEL + eid + sig


def stamp_digest(eid, sig):
    """The only thing a timestamp server ever sees."""
    return sha256(stamp_preimage(eid, sig))


def retire_statement(pubkey):
    """Public content of the entry that retires `pubkey`."""
    return RETIRE_LABEL + pubkey


def retire_fp(pubkey):
    return sha256(retire_statement(pubkey))


# ------------------------------------------------------------ entry files

def _hex(v, nbytes, what):
    if (not isinstance(v, str) or len(v) != 2 * nbytes
            or any(c not in "0123456789abcdef" for c in v)):
        raise Bad(f"{what}: need {nbytes} bytes as lowercase hex")
    return bytes.fromhex(v)


def _no_dup_keys(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise Bad(f"key {k!r} appears twice")
        d[k] = v
    return d


def load_json(path, max_bytes=MAX_FILE_BYTES):
    if os.path.islink(path) or not os.path.isfile(path):
        raise Bad("not a regular file")
    if os.path.getsize(path) > max_bytes:
        raise Bad("file too large")
    with open(path, "rb") as f:
        raw = f.read(max_bytes + 1)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys)
    except Bad:
        raise
    except Exception as exc:  # malformed, too deep, wrong encoding
        raise Bad(f"not valid JSON ({type(exc).__name__})")


def _parse_not_before(obj):
    """The optional not-before block: left out, or {"height": N, "block": hash}."""
    if "not_before" not in obj:
        return None
    nb = obj["not_before"]
    if not isinstance(nb, dict) or set(nb) != NOT_BEFORE_KEYS:
        raise Bad("not_before must be an object with exactly the keys block, height "
                  "(leave it out when there is none)")
    height = nb["height"]
    if isinstance(height, bool) or not isinstance(height, int) or not 0 <= height < 2**32:
        raise Bad("not_before height must be a whole number below 2^32")
    return (height, _hex(nb["block"], 32, "not_before block"))


def parse_entry(obj):
    """JSON object -> dict of bytes. Checks shape only."""
    if not isinstance(obj, dict):
        raise Bad("entry is not an object")
    if not ENTRY_KEYS <= set(obj) <= ENTRY_KEYS | OPTIONAL_ENTRY_KEYS:
        raise Bad("entry must have exactly the keys: " + ", ".join(sorted(ENTRY_KEYS))
                  + " (and may have: " + ", ".join(sorted(OPTIONAL_ENTRY_KEYS)) + ")")
    if obj["v"] != VERSION:
        raise Bad(f"version is not {VERSION}")
    if not isinstance(obj["built_on"], list):
        raise Bad("built_on must be a list (it may be empty)")
    if len(obj["built_on"]) > MAX_BUILT_ON:
        raise Bad(f"more than {MAX_BUILT_ON} built-on links")
    return {
        "nonce": _hex(obj["nonce"], 32, "nonce"),
        "content_fp": _hex(obj["content_fp"], 32, "content_fp"),
        "prev": None if obj["prev"] is None else _hex(obj["prev"], 32, "prev"),
        "built_on": [_hex(b, 32, "built_on") for b in obj["built_on"]],
        "pubkey": _hex(obj["pubkey"], 32, "pubkey"),
        "not_before": _parse_not_before(obj),
        "id": _hex(obj["id"], 32, "id"),
        "sig": _hex(obj["sig"], 64, "sig"),
    }


def verify_entry(e):
    """Raise Bad unless the id matches the fields and the signature holds."""
    real = entry_id(e["nonce"], e["content_fp"], e["prev"], e["built_on"], e["pubkey"],
                    e.get("not_before"))
    if real != e["id"]:
        raise Bad("id does not match the fields")
    if not schnorr_verify(e["id"], e["pubkey"], e["sig"]):
        raise Bad("signature does not verify")


def entry_to_json(e):
    out = {
        "v": VERSION,
        "nonce": e["nonce"].hex(),
        "content_fp": e["content_fp"].hex(),
        "prev": None if e["prev"] is None else e["prev"].hex(),
        "built_on": [b.hex() for b in e["built_on"]],
        "pubkey": e["pubkey"].hex(),
    }
    if e.get("not_before") is not None:
        out["not_before"] = {"height": e["not_before"][0], "block": e["not_before"][1].hex()}
    out["id"] = e["id"].hex()
    out["sig"] = e["sig"].hex()
    return out


# ----------------------------------------------------------------- proofs
# OpenTimestamps proof files, read and replayed with the standard library.
# Written from the format of python-opentimestamps 0.5.0. Tested against
# that library and against a real proof (tests/vectors/).
#
# A proof is a tree. It starts at a digest. Each step changes the message
# (append bytes, prepend bytes, hash). A leaf says what the message at that
# point is: the merkle root of Bitcoin block N, or "still waiting at this
# calendar". Replaying the steps from the digest and landing on a real
# block's merkle root shows the digest existed before that block.

class _Reader:
    def __init__(self, raw):
        self.raw, self.pos = raw, 0

    def take(self, n):
        if self.pos + n > len(self.raw):
            raise Bad("proof is cut short")
        out = self.raw[self.pos:self.pos + n]
        self.pos += n
        return out

    def byte(self):
        return self.take(1)[0]

    def varuint(self):
        value = shift = 0
        for _ in range(9):
            b = self.byte()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7
        raise Bad("proof: a number is too long")

    def varbytes(self, max_len, min_len=0):
        n = self.varuint()
        if not min_len <= n <= max_len:
            raise Bad("proof: a field length is out of range")
        return self.take(n)


def _read_node(rd, depth):
    """One point in the proof tree: {"att": [(tag, payload)], "ops": [(op, arg, node)]}."""
    if depth > MAX_PROOF_DEPTH:
        raise Bad("proof is nested too deep")
    node = {"att": [], "ops": []}

    def item(tag):
        if tag == 0x00:
            att = (rd.take(8), rd.varbytes(MAX_ATT_PAYLOAD))
            if att not in node["att"]:
                node["att"].append(att)
        elif tag in OPS_WITH_ARG or tag in OPS_NO_ARG:
            arg = rd.varbytes(MAX_OP_BYTES, 1) if tag in OPS_WITH_ARG else None
            if any(t == tag and a == arg for t, a, _ in node["ops"]):
                raise Bad("proof repeats a step")
            node["ops"].append((tag, arg, _read_node(rd, depth + 1)))
        else:
            raise Bad(f"proof has an unknown step 0x{tag:02x}")

    tag = rd.byte()
    while tag == 0xFF:
        item(rd.byte())
        tag = rd.byte()
    item(tag)
    return node


def parse_proof(raw):
    """Bytes of a detached OpenTimestamps file -> (digest, tree). Shape only."""
    if len(raw) > MAX_PROOF_BYTES:
        raise Bad("proof file too large")
    rd = _Reader(raw)
    if rd.take(len(PROOF_MAGIC)) != PROOF_MAGIC:
        raise Bad("not an OpenTimestamps proof file")
    if rd.byte() != 1:
        raise Bad("proof file version is not 1")
    if rd.byte() != OP_SHA256:
        raise Bad("proof is not for a SHA-256 digest")
    digest = rd.take(32)
    node = _read_node(rd, 0)
    if rd.pos != len(raw):
        raise Bad("proof file has extra bytes at the end")
    return digest, node


def parse_timestamp(raw):
    """Bytes of a bare timestamp (what a calendar sends) -> tree. Shape only."""
    if len(raw) > MAX_PROOF_BYTES:
        raise Bad("timestamp too large")
    rd = _Reader(raw)
    node = _read_node(rd, 0)
    if rd.pos != len(raw):
        raise Bad("timestamp has extra bytes at the end")
    return node


def apply_step(op, arg, msg):
    """The message after one step, or None for a step this checker does not follow.

    Only append, prepend and SHA-256 are followed. A path through any other
    hash would rest on that hash, and the ledger rests on SHA-256 alone.
    """
    if op == OP_APPEND:
        out = msg + arg
    elif op == OP_PREPEND:
        out = arg + msg
    elif op == OP_SHA256:
        out = sha256(msg)
    else:
        return None
    return out if len(out) <= MAX_OP_BYTES else None


def proof_attestations(digest, node):
    """Replay the tree from `digest`. Returns a list of what the leaves say:

        ("bitcoin", height, merkle_root)   message is the merkle root of block `height`
        ("pending", uri, commitment)       a calendar at `uri` still holds `commitment`
        ("unread", None, None)             a branch this checker does not follow
    """
    out, stack = [], [(digest, node)]
    while stack:
        msg, cur = stack.pop()
        for tag, payload in cur["att"]:
            rd = _Reader(payload)
            if tag == ATT_BITCOIN:
                height = rd.varuint()
                if rd.pos != len(payload) or height >= 2**32 or len(msg) != 32:
                    raise Bad("proof: malformed Bitcoin attestation")
                out.append(("bitcoin", height, msg))
            elif tag == ATT_PENDING:
                uri = rd.varbytes(MAX_URI_BYTES)
                if rd.pos != len(payload) or any(c not in URI_CHARS for c in uri):
                    raise Bad("proof: malformed pending attestation")
                out.append(("pending", uri.decode("ascii"), msg))
            else:
                out.append(("unread", None, None))
        for op, arg, child in cur["ops"]:
            nxt = apply_step(op, arg, msg)
            if nxt is None:
                out.append(("unread", None, None))
            else:
                stack.append((nxt, child))
    return out


def header_target(header):
    bits = int.from_bytes(header[72:76], "little")
    exp, mant = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000 or mant == 0:
        raise Bad("block header has a malformed difficulty field")
    return mant << (8 * (exp - 3)) if exp >= 3 else mant >> (8 * (3 - exp))


def header_work(header):
    """Return the block hash if this 80-byte header claims enough work and
    meets its own claim. Else raise Bad."""
    if len(header) != 80:
        raise Bad("a block header is 80 bytes")
    target = header_target(header)
    if target > MAX_TARGET:
        raise Bad("the header claims too little work to be a Bitcoin block")
    block_hash = sha256(sha256(header))
    if int.from_bytes(block_hash, "little") > target:
        raise Bad("the header fails its own proof of work")
    return block_hash[::-1].hex()


def check_header(header, merkle_root):
    """Return the block hash if this Bitcoin header carries `merkle_root`
    and its work holds. Else raise Bad.

    This does not show the header is in Bitcoin's chain. Compare the hash
    it returns with a Bitcoin node.
    """
    if header[36:68] != merkle_root or len(merkle_root) != 32:
        raise Bad("the header on file does not carry the merkle root the proof arrives at")
    return header_work(header)


def header_time(header):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int.from_bytes(header[68:72], "little")))


def height_script(height):
    """The bytes the script of a block's first transaction begins with to
    state `height` (BIP 34): the number, shortest form, low byte first,
    after one byte that says how long it is."""
    if height <= 16:                       # one byte each; no block that states its height is this low
        return bytes([0x50 + height if height else 0])
    n = height.to_bytes((height.bit_length() + 7) // 8, "little")
    if n[-1] & 0x80:
        n += b"\x00"
    return bytes([len(n)]) + n


def check_height(header, height, coinbase, branch):
    """Raise Bad unless this header is shown to be a block of this height.

    `coinbase` is the block's first transaction without witness data.
    `branch` is the list of hashes beside its path up to the merkle root,
    lowest first, in the byte order the block uses. The transaction is
    always the left side, so only the first transaction of a block fits.

    This does not show the header is in Bitcoin's chain. A header with real
    work outside the chain can state any height its miner chose.
    """
    header_work(header)                    # a header without the work is no block at any height
    if isinstance(height, bool) or not isinstance(height, int) or not BIP34_HEIGHT <= height < 2**32:
        raise Bad(f"only a block from {BIP34_HEIGHT} on states its height")
    if len(coinbase) > MAX_COINBASE_BYTES or len(branch) > MAX_BRANCH:
        raise Bad("the height proof is larger than a block allows")
    # version (4) | one input (1) | no earlier output: 32 zero bytes and
    # ffffffff (36) | script length (1) | script. No hash of two hashes can
    # pass for this, so a node inside the tree cannot stand in for it.
    if len(coinbase) < 42 or coinbase[4:5] != b"\x01" or coinbase[5:41] != bytes(32) + b"\xff" * 4:
        raise Bad("the transaction given is not a block's first transaction without witness data")
    script = coinbase[42:42 + coinbase[41]]
    if not 2 <= coinbase[41] <= 100 or len(script) != coinbase[41]:
        raise Bad("the first transaction's script is cut short or longer than a block allows")
    if not script.startswith(height_script(height)):
        raise Bad("the block's first transaction states another height")
    node = sha256(sha256(coinbase))
    for other in branch:
        if not isinstance(other, bytes) or len(other) != 32:
            raise Bad("a hash in the height proof is not 32 bytes")
        node = sha256(sha256(node + other))
    if node != header[36:68]:
        raise Bad("the header does not commit to the transaction given")


def _height_key(k):
    if (not isinstance(k, str) or not k or len(k) > 10 or any(c not in "0123456789" for c in k)
            or (k[0] == "0" and k != "0")):
        raise Bad(f"{HEADERS_FILE}: {str(k)[:12]!r} is not a block height")
    return int(k)


def load_header_file(ledger_dir):
    """Read bitcoin-headers.json. Return (source, headers, heights, refused).

        headers  {height: 80 header bytes}  only headers shown to be a block
                                            of that height
        heights  {height: (first transaction, branch)}  what shows it
        refused  {height: why}  headers on file that are not used

    A header that does not show its height is not an error in the file. It
    is left out, and nothing is dated by it.
    """
    path = os.path.join(ledger_dir, HEADERS_FILE)
    if not os.path.exists(path):
        return "no block headers on file", {}, {}, {}
    obj = load_json(path, MAX_HEADERS_FILE_BYTES)
    if not isinstance(obj, dict) or not isinstance(obj.get("headers"), dict):
        raise Bad(f"{HEADERS_FILE}: need an object with a 'headers' object")
    source = obj.get("source")
    if not isinstance(source, str) or len(source) > 200:
        raise Bad(f"{HEADERS_FILE}: need a short 'source' string")
    proofs = obj.get("heights", {})
    if not isinstance(proofs, dict):
        raise Bad(f"{HEADERS_FILE}: 'heights' must be an object")
    on_file = {_height_key(k): _hex(v, 80, f"{HEADERS_FILE} header {k}") for k, v in obj["headers"].items()}
    shown = {}
    for k, v in proofs.items():
        height = _height_key(k)
        if height not in on_file:
            raise Bad(f"{HEADERS_FILE}: a height proof for block {height}, which has no header")
        if not isinstance(v, dict) or set(v) != HEIGHT_KEYS:
            raise Bad(f"{HEADERS_FILE}: height proof {height} must have exactly the keys branch, coinbase")
        tx, branch = v["coinbase"], v["branch"]
        if (not isinstance(tx, str) or len(tx) % 2 or len(tx) > 2 * MAX_COINBASE_BYTES
                or any(c not in "0123456789abcdef" for c in tx)):
            raise Bad(f"{HEADERS_FILE}: height proof {height}: coinbase must be lowercase hex")
        if not isinstance(branch, list) or len(branch) > MAX_BRANCH:
            raise Bad(f"{HEADERS_FILE}: height proof {height}: branch must be a short list")
        shown[height] = (bytes.fromhex(tx),
                         [_hex(b, 32, f"{HEADERS_FILE} height proof {height} branch") for b in branch])
    headers, heights, refused = {}, {}, {}
    for height, header in on_file.items():
        if height not in shown:
            refused[height] = NO_HEIGHT
            continue
        try:
            check_height(header, height, *shown[height])
        except Bad as exc:
            refused[height] = str(exc)
            continue
        headers[height], heights[height] = header, shown[height]
    return source, headers, heights, refused


def load_headers(ledger_dir):
    """Return (source, {height: 80 header bytes}): the headers on file that
    are shown to be a block of the height they are filed under."""
    source, headers, _, _ = load_header_file(ledger_dir)
    return source, headers


def read_proof_file(path):
    if os.path.islink(path) or not os.path.isfile(path):
        raise Bad("not a regular file")
    if os.path.getsize(path) > MAX_PROOF_BYTES:
        raise Bad("proof file too large")
    with open(path, "rb") as f:
        return f.read(MAX_PROOF_BYTES + 1)


def load_proofs(ledger_dir):
    """Real anchors. Return (source, note, {stamp_digest: height}, detail).

    An anchor is the lowest Bitcoin height that a proof reaches from its own
    digest and that a header on file confirms. Anything less is no anchor.
    """
    hsource, headers, _, refused_headers = load_header_file(ledger_dir)
    anchors, notes, blocks, files = {}, {}, {}, []
    proofs_dir = os.path.join(ledger_dir, PROOFS_DIR)
    for name in sorted(os.listdir(proofs_dir)):
        if not name.endswith(".ots"):
            continue
        row = {"file": name, "stamp_digest": None, "status": "bad", "anchor": None, "notes": []}
        files.append(row)
        try:
            digest, node = parse_proof(read_proof_file(os.path.join(proofs_dir, name)))
            leaves = proof_attestations(digest, node)
        except Bad as exc:
            row["notes"].append(str(exc))
            continue
        row["stamp_digest"] = digest.hex()
        if name != digest.hex() + ".ots":
            row["notes"].append("file name is not <stamp digest>.ots")
        heights, pending, unchecked, refused = [], 0, 0, 0
        for kind, value, msg in leaves:
            if kind == "pending":
                pending += 1
            elif kind == "unread":
                if "has a branch this checker does not follow" not in row["notes"]:
                    row["notes"].append("has a branch this checker does not follow")
            else:
                header = headers.get(value)
                if header is None and value in refused_headers:
                    # Nothing shown is no date. Something shown that is false is a bad file.
                    if refused_headers[value] == NO_HEIGHT:
                        unchecked += 1
                    else:
                        refused += 1
                    row["notes"].append(f"names Bitcoin block {value}: the header on file is not used: "
                                        f"{refused_headers[value]}")
                    continue
                if header is None:
                    unchecked += 1
                    row["notes"].append(f"names Bitcoin block {value}: no header on file to check it")
                    continue
                try:
                    block_hash = check_header(header, msg)
                except Bad as exc:
                    refused += 1
                    row["notes"].append(f"Bitcoin block {value} refused: {exc}")
                    continue
                heights.append(value)
                blocks[value] = {"hash": block_hash, "time": header_time(header)}
        if heights:
            row["status"], row["anchor"] = "anchored", min(heights)
            cur = anchors.get(digest)
            anchors[digest] = row["anchor"] if cur is None else min(cur, row["anchor"])
        elif refused:
            row["status"] = "bad"
        elif unchecked:
            row["status"] = "unchecked"
        elif pending:
            row["status"] = "pending"
            row["notes"].append(f"stamped, waiting for Bitcoin ({pending} calendar"
                                + ("s" if pending != 1 else "") + ")")
        else:
            row["notes"].append("reaches no Bitcoin block and no calendar")
        notes.setdefault(digest, []).extend(n for n in row["notes"] if n not in notes.get(digest, []))
    source = (f"OpenTimestamps proofs in {PROOFS_DIR}/, replayed by this checker; "
              f"Bitcoin block headers from {HEADERS_FILE} ({hsource})")
    note = ("each header's merkle root, proof of work and height are checked; that the header is in "
            "Bitcoin's chain is not: compare the block hashes below with a Bitcoin node")
    return source, note, anchors, {"files": files, "blocks": blocks, "notes": notes,
                                   "headers": headers, "refused_headers": refused_headers}


# ----------------------------------------------------------------- ledger

def check_not_before(not_before, headers, simulated, refused=None):
    """Compare an entry's not-before block with the header on file.

    Returns (status, note, block):
        "confirmed"    the header on file at that height is the block named
        "unconfirmed"  the header on file at that height is another block
        "unchecked"    no usable header on file at that height
        "simulated"    a test ledger: the height is taken as written
    Only "confirmed" and "simulated" are used by the time rule. Like an
    anchor, "confirmed" does not show the header is in Bitcoin's chain.
    """
    height, block = not_before
    if simulated:
        return "simulated", None, None
    header = headers.get(height)
    if header is None and height in (refused or {}):
        return ("unchecked", f"not-before block {height}: the header on file is not used: "
                f"{refused[height]}", None)
    if header is None:
        return "unchecked", f"not-before block {height}: no header on file to check it", None
    try:
        block_hash = header_work(header)
    except Bad as exc:
        return "unchecked", f"not-before block {height}: the header on file was refused: {exc}", None
    if block_hash != block.hex():
        return ("unconfirmed", f"not-before block {height}: the header on file is another block "
                f"({block_hash[:12]}), so the not-before is not confirmed", None)
    return "confirmed", None, {"hash": block_hash, "time": header_time(header)}


def load_anchors(ledger_dir):
    """Return (source, note, {stamp_digest_bytes: height}, proof detail or None).

    A ledger with a proofs/ folder is real: its anchors come from proofs and
    nothing else. A ledger without one may carry anchors.test.json, which
    holds SIMULATED heights for tests. The two are never mixed.
    """
    name = TEST_ANCHORS_FILE
    path = os.path.join(ledger_dir, name)
    if os.path.isdir(os.path.join(ledger_dir, PROOFS_DIR)):
        if os.path.exists(path):
            raise Bad(f"this ledger has both {PROOFS_DIR}/ and {name}: real proofs and simulated anchors are never mixed")
        return load_proofs(ledger_dir)
    if not os.path.exists(path):
        return "none", "no anchors: nothing has a date", {}, None
    obj = load_json(path)
    if not isinstance(obj, dict) or not isinstance(obj.get("anchors"), dict):
        raise Bad(f"{name}: need an object with an 'anchors' object")
    source = obj.get("source")
    if not isinstance(source, str) or len(source) > 200:
        raise Bad(f"{name}: need a short 'source' string")
    out = {}
    for k, h in obj["anchors"].items():
        if isinstance(h, bool) or not isinstance(h, int) or not 0 <= h < MAX_HEIGHT:
            raise Bad(f"{name}: height for {k[:12]} is not a whole number in range")
        out[_hex(k, 32, f"{name} digest")] = h
    return source, "simulated heights from a file: not Bitcoin, nothing is verified", out, None


def check_ledger(ledger_dir):
    """Check every entry file under <ledger_dir>/entries. Returns a report dict."""
    entries_dir = os.path.join(ledger_dir, "entries")
    if not os.path.isdir(entries_dir):
        raise Bad(f"no entries folder in {ledger_dir}")
    source, anchor_note, anchors, proofs = load_anchors(ledger_dir)
    proof_notes = proofs["notes"] if proofs else {}
    simulated = proofs is None and source != "none"
    if proofs:
        headers, refused = proofs["headers"], proofs["refused_headers"]
    elif simulated:
        headers, refused = {}, {}
    else:               # nothing stamped yet: a not-before block can already be on file
        _, headers, _, refused = load_header_file(ledger_dir)
    nb_blocks = {}

    rows = []       # one per file
    for name in sorted(os.listdir(entries_dir)):
        if not name.endswith(".json"):
            continue
        row = {"file": name, "id": None, "pubkey": None, "status": "invalid",
               "reasons": [], "flags": [], "anchor": None, "not_before": None, "counts": False}
        rows.append(row)
        try:
            e = parse_entry(load_json(os.path.join(entries_dir, name)))
            row["id"], row["pubkey"] = e["id"].hex(), e["pubkey"].hex()
            verify_entry(e)
        except Bad as exc:
            row["reasons"].append(str(exc))
            continue
        row["status"] = "valid"
        row["_e"] = e
        row["_digest"] = stamp_digest(e["id"], e["sig"])
        row["stamp_digest"] = row["_digest"].hex()
        row["anchor"] = anchors.get(row["_digest"])
        row["flags"].extend("proof: " + n for n in proof_notes.get(row["_digest"], []))
        if e["not_before"] is not None:
            status, note, block = check_not_before(e["not_before"], headers, simulated, refused)
            row["not_before"] = {"height": e["not_before"][0], "block": e["not_before"][1].hex(),
                                 "status": status}
            if note:
                row["flags"].append(note)
            if block:
                nb_blocks[e["not_before"][0]] = block
        if name != row["id"] + ".json":
            row["flags"].append("file name is not <id>.json")

    # One id can be signed more than once. The copy whose exact signature
    # was anchored first is the entry; other copies are only flagged.
    by_id = {}
    for row in rows:
        if row["status"] == "valid":
            by_id.setdefault(row["_e"]["id"], []).append(row)
    index = {}
    for eid, copies in by_id.items():
        copies.sort(key=lambda r: (r["anchor"] is None, r["anchor"] or 0, r["_e"]["sig"]))
        index[eid] = copies[0]
        for extra in copies[1:]:
            same = extra["_e"]["sig"] == copies[0]["_e"]["sig"]
            extra["status"] = "duplicate"
            extra["flags"].append(
                "same entry stored twice" if same else
                "another signature for an id that is already on record: "
                "this copy has its own stamp digest and does not inherit the anchor")

    live = list(index.values())

    # Link rules.
    for row in live:
        e, h = row["_e"], row["anchor"]
        if h is None:
            row["flags"].append("unanchored: no date, time rules not checked")
        nb = row["not_before"]
        if nb and h is not None and nb["status"] in ("confirmed", "simulated") and nb["height"] >= h:
            row["reasons"].append(f"anchored at {h}, which is not after its own not-before block {nb['height']}")
        for target in e["built_on"]:
            t = index.get(target)
            if t is None:
                row["flags"].append(f"built-on {target.hex()[:12]} not shown (sealed, removed or elsewhere)")
            elif h is not None:
                if t["anchor"] is None or t["anchor"] > h:
                    row["reasons"].append(f"builds on {target.hex()[:12]}, which is not anchored earlier")
                elif t["anchor"] == h:
                    row["flags"].append(f"same block as built-on {target.hex()[:12]}: order undefined (open gap 20)")
        if e["prev"] is not None:
            p = index.get(e["prev"])
            if p is None:
                row["flags"].append("chain gap: previous entry not shown (sealed or removed)")
            elif p["_e"]["pubkey"] != e["pubkey"]:
                row["reasons"].append("previous entry belongs to another key")
            elif h is not None and p["anchor"] is not None and p["anchor"] > h:
                row["reasons"].append("previous entry is anchored later than this one")

    # Forks: two different entries by one key that follow the same entry.
    followers = {}
    for row in live:
        followers.setdefault((row["_e"]["pubkey"], row["_e"]["prev"]), []).append(row)
    for group in followers.values():
        if len(group) > 1:
            for row in group:
                row["flags"].append("fork: this key signed more than one entry after the same previous entry")

    for row in live:
        if row["reasons"]:
            row["status"] = "invalid"
    for row in live:
        e = row["_e"]
        for target in e["built_on"] + ([e["prev"]] if e["prev"] else []):
            t = index.get(target)
            if t is not None and t["status"] == "invalid":
                row["flags"].append(f"points to {target.hex()[:12]}, which is invalid")
    live = [r for r in live if r["status"] == "valid"]

    # Key retirement. A valid, anchored entry whose content fingerprint is
    # the retirement statement for its own key retires that key.
    retired = {}
    for row in live:
        e = row["_e"]
        if e["content_fp"] == retire_fp(e["pubkey"]):
            row["retires"] = True
            if row["anchor"] is None:
                row["flags"].append("retirement is not anchored: no effect yet")
            else:
                cur = retired.get(e["pubkey"])
                retired[e["pubkey"]] = row["anchor"] if cur is None else min(cur, row["anchor"])
    for row in live:
        cut = retired.get(row["_e"]["pubkey"])
        if row["anchor"] is None:
            row["counts"] = False
            if cut is not None:
                row["flags"].append("key is retired: a stamp made now would not count")
        elif cut is not None and row["anchor"] > cut:
            row["counts"] = False
            row["flags"].append(f"stamped after its key was retired at {cut}: does not count")
        else:
            row["counts"] = True
            if cut is not None and row["anchor"] == cut and not row.get("retires"):
                row["flags"].append("same block as the key's retirement: order undefined (open gap 20)")

    # Priority: same content fingerprint, earliest anchor wins.
    priority = []
    by_fp = {}
    for row in live:
        if row["counts"]:
            by_fp.setdefault(row["_e"]["content_fp"], []).append(row)
    for fp, group in sorted(by_fp.items()):
        if len(group) < 2:
            continue
        first = min(r["anchor"] for r in group)
        winners = [r["id"] for r in group if r["anchor"] == first]
        priority.append({
            "content_fp": fp.hex(),
            "entries": [{"id": r["id"], "pubkey": r["pubkey"], "anchor": r["anchor"]}
                        for r in sorted(group, key=lambda r: (r["anchor"], r["id"]))],
            "first": winners[0] if len(winners) == 1 else None,
            "tie": winners if len(winners) > 1 else [],
        })

    known = {r["_digest"] for r in rows if "_digest" in r}
    seals = sorted(({"stamp_digest": d.hex(), "anchor": h}
                    for d, h in anchors.items() if d not in known),
                   key=lambda s: (s["anchor"], s["stamp_digest"]))

    for row in rows:
        row.pop("_e", None)
        row.pop("_digest", None)
    count = lambda pred: sum(1 for r in rows if pred(r))
    return {
        "checker": "fettwise box checker, working construction v" + VERSION,
        "warning": "v0.2 is not frozen and has not been reviewed by a cryptographer",
        "anchor_source": source,
        "anchor_note": anchor_note,
        "proofs": proofs["files"] if proofs else [],
        "blocks": {str(h): b for h, b in
                   sorted({**nb_blocks, **(proofs["blocks"] if proofs else {})}.items())},
        "entries": rows,
        "seals": seals,
        "retired_keys": {k.hex(): h for k, h in sorted(retired.items())},
        "priority": priority,
        "summary": {
            "files": len(rows),
            "count": count(lambda r: r["status"] == "valid" and r["counts"]),
            "unanchored": count(lambda r: r["status"] == "valid" and r["anchor"] is None),
            "do_not_count": count(lambda r: r["status"] == "valid" and r["anchor"] is not None and not r["counts"]),
            "duplicate": count(lambda r: r["status"] == "duplicate"),
            "invalid": count(lambda r: r["status"] == "invalid"),
            "seals": len(seals),
        },
    }


# ------------------------------------------------------------------ print

def _short(h):
    return "-" * 12 if h is None else h[:12]


def print_report(rep, out=sys.stdout):
    w = lambda s="": print(s, file=out)
    w(rep["checker"])
    w("WARNING: " + rep["warning"])
    w(f"Anchors: {rep['anchor_source']} ({rep['anchor_note']})")
    w()
    w("ENTRIES")
    for r in rep["entries"]:
        if r["status"] == "invalid":
            state = "INVALID"
        elif r["status"] == "duplicate":
            state = "copy   "
        elif r["anchor"] is None:
            state = "no date"
        elif not r["counts"]:
            state = "NO COUNT"
        else:
            state = "ok     "
        anchor = "-" if r["anchor"] is None else str(r["anchor"])
        w(f"  {state:8} id {_short(r['id'])}  key {_short(r['pubkey'])}  anchor {anchor}"
          + ("  [retires its key]" if r.get("retires") else ""))
        nb = r.get("not_before")
        if nb and nb["status"] == "confirmed":
            w(f"           + signed after Bitcoin block {nb['height']}")
        elif nb and nb["status"] == "simulated":
            w(f"           + not before height {nb['height']} (simulated)")
        for reason in r["reasons"]:
            w(f"           ! {reason}  ({r['file']})")
        for flag in r["flags"]:
            w(f"           - {flag}")
    if rep["seals"]:
        w()
        w("SEALS (anchored, not revealed: only the digest and its date exist)")
        for s in rep["seals"]:
            w(f"  digest {s['stamp_digest'][:12]}  anchor {s['anchor']}")
    loose = [p for p in rep["proofs"] if p["status"] != "anchored" or p["notes"]]
    if loose:
        w()
        w("PROOF FILES (not anchored, or with something to note)")
        for p in loose:
            w(f"  {p['status']:9} digest {_short(p['stamp_digest'])}  ({p['file']})")
            for n in p["notes"]:
                w(f"           - {n}")
    if rep["blocks"]:
        w()
        w("BITCOIN BLOCKS USED (compare each hash with a Bitcoin node)")
        for h, b in rep["blocks"].items():
            w(f"  block {h}  {b['time']}  {b['hash']}")
    if rep["retired_keys"]:
        w()
        w("RETIRED KEYS")
        for k, h in rep["retired_keys"].items():
            w(f"  key {k[:12]}  retired at {h}")
    if rep["priority"]:
        w()
        w("PRIORITY (one fingerprint, more than one entry)")
        for p in rep["priority"]:
            head = (f"first: {p['first'][:12]}" if p["first"]
                    else "TIE in one block: order undefined (open gap 20)")
            w(f"  fingerprint {p['content_fp'][:12]}  {head}")
            for e in p["entries"]:
                w(f"    id {e['id'][:12]}  key {e['pubkey'][:12]}  anchor {e['anchor']}")
    s = rep["summary"]
    w()
    w(f"SUMMARY: {s['files']} entry files: {s['count']} count, {s['unanchored']} unanchored, "
      f"{s['do_not_count']} do not count, {s['duplicate']} extra copies, {s['invalid']} invalid. "
      f"{s['seals']} seals.")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Fettwise box checker (working construction v0.2)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("ledger", help="check every entry in a ledger folder")
    a.add_argument("dir")
    a.add_argument("--json", action="store_true")
    b = sub.add_parser("entry", help="check one entry file on its own")
    b.add_argument("file")
    c = sub.add_parser("content", help="check that a file is the content an entry points to")
    c.add_argument("file")
    c.add_argument("content")
    d = sub.add_parser("proof", help="replay one proof file; with a block header, check it too")
    d.add_argument("file")
    d.add_argument("header", nargs="?")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "ledger":
            rep = check_ledger(args.dir)
            if args.json:
                json.dump(rep, sys.stdout, indent=2)
                print()
            else:
                print_report(rep)
            bad_proofs = any(p["status"] == "bad" for p in rep["proofs"])
            return 1 if rep["summary"]["invalid"] or bad_proofs else 0
        if args.cmd == "proof":
            digest, node = parse_proof(read_proof_file(args.file))
            print("stamp digest " + digest.hex())
            for kind, value, msg in proof_attestations(digest, node):
                if kind == "pending":
                    print(f"pending      at {value}")
                elif kind == "unread":
                    print("unread       a branch this checker does not follow")
                else:
                    print(f"bitcoin      block {value}, merkle root {msg[::-1].hex()}")
                    if args.header:
                        header = _hex(args.header, 80, "header")
                        if header[36:68] == msg:
                            print(f"             header checks: block hash {check_header(header, msg)}, "
                                  f"time {header_time(header)}")
                        else:
                            print("             the header given is not this block's")
            print("A Bitcoin line only means the proof arrives at that merkle root. The height on it is "
                  "the proof's own label and is not checked here: the ledger check does that. It counts "
                  "once a header from a Bitcoin node confirms the root.")
            return 0
        e = parse_entry(load_json(args.file))
        verify_entry(e)
        if args.cmd == "entry":
            print("valid: the id matches the fields and the signature holds")
            print("id           " + e["id"].hex())
            print("key          " + e["pubkey"].hex())
            print("stamp digest " + stamp_digest(e["id"], e["sig"]).hex())
            if e["not_before"] is not None:
                print(f"not before   block {e['not_before'][0]}, hash {e['not_before'][1].hex()} "
                      "(signed, not checked here: the ledger check compares it with the header on file)")
            print("This says nothing about when it was made. A date needs an anchor.")
            return 0
        with open(args.content, "rb") as f:
            match = sha256(f.read()) == e["content_fp"]
        print("match: this file is the content the entry points to" if match
              else "NO MATCH: this file is not the content the entry points to")
        return 0 if match else 1
    except Bad as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"cannot read: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
