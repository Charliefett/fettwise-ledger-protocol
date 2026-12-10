#!/usr/bin/env python3
"""FLP date, v0.2: check one date proof. DRAFT, not part of the signed release.

A proof says one thing: this stamp digest was in the world no later than
this Bitcoin block. This file checks that and nothing else. It checks no
signature, applies no ledger rule, opens no connection and uses nothing
outside Python.

    python3 core/date.py <proof.ots> <bitcoin-headers.json>
    python3 core/date.py <proof.ots>          what the proof names, no date

The stamp digest is the line core/core.py prints for an entry. If the two
match, the date is the date of that exact signature.

Every check here is cut out of v0.2/checker.py (parse_proof,
proof_attestations, check_header, check_height, load_header_file,
load_proofs) so the date can be read in one sitting. Four parts: read,
replay, block, verdict. core/test_date.py shows it gives the same verdict
as the checker.

It does not show a header is in Bitcoin's chain. It prints the block hash:
compare it with a Bitcoin node.
"""
import hashlib
import json
import os
import sys
import time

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
# Work floor. A header must claim at least this much work (a target at or
# below this number) or it is refused, so a header mined cheaply at a
# made-up low difficulty cannot pass.
MAX_TARGET = 2**180
# Height. An 80-byte header does not state its own height. Since block
# 227931 the first transaction of every block does (BIP 34), and the header
# commits to that transaction.
BIP34_HEIGHT = 227931
MAX_COINBASE_BYTES = 1000000
MAX_BRANCH = 32
HEIGHT_KEYS = {"coinbase", "branch"}
NO_HEIGHT = "nothing on file shows it is a block of that height"
MAX_HEADERS_FILE_BYTES = 8 * 1024 * 1024
HEADERS_FILE = "bitcoin-headers.json"


class Bad(Exception):
    """The proof or the headers file breaks a rule."""


def sha256(b):
    return hashlib.sha256(b).digest()


# ------------------------------------------------------------------ 1. read
# An OpenTimestamps proof file is a tree. It starts at a digest. Each step
# changes the message (append bytes, prepend bytes, hash). A leaf says what
# the message at that point is: the merkle root of Bitcoin block N, or
# "still waiting at this calendar".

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


def read_proof_file(path):
    if os.path.islink(path) or not os.path.isfile(path):
        raise Bad("not a regular file")
    if os.path.getsize(path) > MAX_PROOF_BYTES:
        raise Bad("proof file too large")
    with open(path, "rb") as f:
        return f.read(MAX_PROOF_BYTES + 1)


# ---------------------------------------------------------------- 2. replay
# Start at the digest, do each step, and see where the message lands.
# Landing on a real block's merkle root shows the digest existed before
# that block.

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


# ----------------------------------------------------------------- 3. block
# The proof names a block by height and arrives at a merkle root. A header
# on file is used for that height only if it carries the work, and the
# block's first transaction, also on file, states that height and hashes up
# to the header.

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


def _height_key(k):
    if (not isinstance(k, str) or not k or len(k) > 10 or any(c not in "0123456789" for c in k)
            or (k[0] == "0" and k != "0")):
        raise Bad(f"{HEADERS_FILE}: {str(k)[:12]!r} is not a block height")
    return int(k)


def load_headers(path):
    """Read a bitcoin-headers.json file. Return (source, headers, refused).

        headers  {height: 80 header bytes}  only headers shown to be a block
                                            of that height
        refused  {height: why}  headers on file that are not used

    A header that does not show its height is not an error in the file. It
    is left out, and nothing is dated by it.
    """
    if os.path.islink(path) or not os.path.isfile(path):
        raise Bad("not a regular file")
    if os.path.getsize(path) > MAX_HEADERS_FILE_BYTES:
        raise Bad("file too large")
    with open(path, "rb") as f:
        raw = f.read(MAX_HEADERS_FILE_BYTES + 1)
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys)
    except Bad:
        raise
    except Exception as exc:
        raise Bad(f"not valid JSON ({type(exc).__name__})")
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
    headers, refused = {}, {}
    for height, header in on_file.items():
        if height not in shown:
            refused[height] = NO_HEIGHT
            continue
        try:
            check_height(header, height, *shown[height])
        except Bad as exc:
            refused[height] = str(exc)
            continue
        headers[height] = header
    return source, headers, refused


# --------------------------------------------------------------- 4. verdict
# The date is the lowest Bitcoin height that the proof reaches from its own
# digest and that a header on file confirms. Anything less is no date.

def date(raw, headers, refused_headers):
    """Bytes of one proof file -> what it shows.

        status  "anchored"   a block on file confirms it: `anchor` is its height
                "pending"    stamped, no Bitcoin block yet
                "unchecked"  names a block, and nothing on file can check it
                "bad"        the proof or a block it names is refused
    """
    row = {"stamp_digest": None, "status": "bad", "anchor": None, "block": None, "notes": []}
    try:
        digest, node = parse_proof(raw)
        found = proof_attestations(digest, node)
    except Bad as exc:
        row["notes"].append(str(exc))
        return row
    row["stamp_digest"] = digest.hex()
    blocks, pending, unchecked, refused = {}, 0, 0, 0
    for kind, value, msg in found:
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
            blocks[value] = {"hash": block_hash, "time": header_time(header)}
    if blocks:
        row["status"], row["anchor"] = "anchored", min(blocks)
        row["block"] = blocks[row["anchor"]]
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
    return row


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__)
        return 2
    try:
        source, headers, refused = "no block headers given", {}, {}
        if len(argv) == 3:
            source, headers, refused = load_headers(argv[2])
        row = date(read_proof_file(argv[1]), headers, refused)
    except Bad as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    if row["stamp_digest"]:
        print("stamp digest " + row["stamp_digest"])
    if row["status"] != "anchored":
        print(f"NO DATE ({row['status']})", file=sys.stderr)
        for note in row["notes"]:
            print("  " + note, file=sys.stderr)
        return 1
    print(f"dated: this stamp digest existed no later than Bitcoin block {row['anchor']}")
    print("block hash   " + row["block"]["hash"])
    print("block time   " + row["block"]["time"] + " (the miner's clock)")
    print("headers from " + source)
    for note in row["notes"]:
        print("note         " + note)
    print("The merkle root, the proof of work and the height are checked. That the "
          "header is in Bitcoin's chain is not: compare the block hash with a Bitcoin node.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
