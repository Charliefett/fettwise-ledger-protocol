#!/usr/bin/env python3
"""Fettwise box stamper. Working construction v0.2.

Status: NOT FROZEN, NOT REVIEWED by a cryptographer. Read SPEC.md.

Gets a stamp digest committed in Bitcoin through OpenTimestamps calendar
servers, and brings the proof back into the ledger folder.

This file holds no key code and never reads a key. Anyone who has a stamp
file, or only its digest, can stamp it: the author, a host, a stranger.

What leaves this machine:
  stamp     one 32-byte commitment per stamp, sent to each calendar:
            SHA-256(stamp digest | 16 random bytes). Not the entry, the id,
            the signature or the stamp digest itself.
  upgrade   the same commitments, sent back to the calendars that hold them.
  headers   Bitcoin block heights and hashes, sent to block explorers.

Standard library only. The checker (checker.py) reads every proof this tool
writes before it is saved, and is the judge of what a proof shows.

Usage:
    python3 stamper.py stamp      --ledger DIR <file.stamp | 64-hex digest> ...
    python3 stamper.py upgrade    --ledger DIR
    python3 stamper.py headers    --ledger DIR [--height N ...]
    python3 stamper.py add-header --ledger DIR <height> <160-hex header>
                                  --coinbase <first transaction hex> [--branch <hash> ...]

Files (in the ledger folder):
    proofs/<stamp digest>.ots     one standard OpenTimestamps proof per stamp
    bitcoin-headers.json          the block headers the proofs arrive at, and the
                                  blocks that entries name as their not-before
"""
import argparse
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import checker as box

DEFAULT_CALENDARS = (
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
    "https://btc.calendar.catallaxy.com",
)
DEFAULT_EXPLORERS = (
    "https://mempool.space/api",
    "https://blockstream.info/api",
)
MAX_RESPONSE_BYTES = 10000
MAX_TX_RESPONSE_BYTES = 2 * box.MAX_COINBASE_BYTES + 16      # a transaction as hex text
NET_ERRORS = (OSError, http.client.HTTPException)   # URLError and timeouts are OSError


# ---------------------------------------------------------------- network

class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to the same scheme, host and port."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlparse(req.full_url), urllib.parse.urlparse(newurl)
        if (new.scheme, new.hostname, new.port) != (old.scheme, old.hostname, old.port):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_SameHostRedirects)


def fetch(url, data=None, timeout=20, max_bytes=MAX_RESPONSE_BYTES):
    """GET (or POST when data is given). Returns (status, body). Body is capped."""
    req = urllib.request.Request(url, data=data, headers={
        "Accept": "application/vnd.opentimestamps.v1",
        "User-Agent": "fettwise-box-stamper/" + box.VERSION})
    try:
        with _opener.open(req, timeout=timeout) as resp:
            body = resp.read(max_bytes + 1)
            status = resp.status
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    if len(body) > max_bytes:
        raise box.Bad("answer is larger than any calendar or explorer should send")
    return status, body


def clean_url(url):
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.params or u.query or u.fragment:
        raise box.Bad(f"not a plain http(s) address: {url[:80]}")
    return url.rstrip("/")


# --------------------------------------------------------- the proof tree
# Trees are the ones checker.parse_proof returns:
#   {"att": [(tag, payload)], "ops": [(op, arg, node)]}

def _varuint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | 0x80 if n else b)
        if not n:
            return bytes(out)


def _varbytes(b):
    return _varuint(len(b)) + b


def _att_key(att):
    tag, payload = att
    if tag == box.ATT_BITCOIN:
        return (tag, 0, box._Reader(payload).varuint(), b"")
    return (tag, 1, 0, payload)     # a pending payload is varbytes(uri): same order as the uri for uris under 128 bytes


def serialize_node(node):
    """Tree -> bytes, in the same order python-opentimestamps writes."""
    atts = sorted(node["att"], key=_att_key)
    ops = sorted(node["ops"], key=lambda o: (o[0], o[1] or b""))
    if not atts and not ops:
        raise box.Bad("an empty proof cannot be written")

    def op_bytes(op, arg, child):
        return bytes([op]) + (b"" if arg is None else _varbytes(arg)) + serialize_node(child)

    att_bytes = [tag + _varbytes(payload) for tag, payload in atts]
    if not ops:
        return b"".join(b"\xff\x00" + a for a in att_bytes[:-1]) + b"\x00" + att_bytes[-1]
    return (b"".join(b"\xff\x00" + a for a in att_bytes)
            + b"".join(b"\xff" + op_bytes(*o) for o in ops[:-1]) + op_bytes(*ops[-1]))


def serialize_proof(digest, node):
    return box.PROOF_MAGIC + b"\x01" + bytes([box.OP_SHA256]) + digest + serialize_node(node)


def merge(into, other):
    """Add every step and attestation of `other` to `into`. Both start from the same message."""
    for att in other["att"]:
        if att not in into["att"]:
            into["att"].append(att)
    for op, arg, child in other["ops"]:
        for op2, arg2, child2 in into["ops"]:
            if (op, arg) == (op2, arg2):
                merge(child2, child)
                break
        else:
            into["ops"].append((op, arg, child))


def walk(msg, node):
    """Every (message, node) the checker can reach from msg."""
    stack = [(msg, node)]
    while stack:
        msg, cur = stack.pop()
        yield msg, cur
        for op, arg, child in cur["ops"]:
            nxt = box.apply_step(op, arg, msg)
            if nxt is not None:
                stack.append((nxt, child))


def has_bitcoin(node):
    return any(tag == box.ATT_BITCOIN for tag, _ in node["att"]) or any(
        has_bitcoin(child) for _, _, child in node["ops"])


def leaves(digest, node):
    return sorted(box.proof_attestations(digest, node), key=repr)


# ------------------------------------------------------------------ files

def proofs_dir(ledger):
    if os.path.exists(os.path.join(ledger, box.TEST_ANCHORS_FILE)):
        raise box.Bad(f"{ledger} is a simulated test ledger ({box.TEST_ANCHORS_FILE}). "
                      "Real proofs and simulated anchors are never mixed.")
    if not os.path.isdir(ledger):
        raise box.Bad(f"{ledger} is not a folder")
    return os.path.join(ledger, box.PROOFS_DIR)


def read_digest(arg):
    """A .stamp file (116 bytes, the v0.2 stamp label) or 64 lowercase hex characters."""
    if len(arg) == 64 and all(c in "0123456789abcdef" for c in arg) and not os.path.exists(arg):
        return bytes.fromhex(arg)
    if os.path.islink(arg) or not os.path.isfile(arg):
        raise box.Bad(f"{arg}: not a stamp file and not a 64-character digest")
    with open(arg, "rb") as f:
        raw = f.read(200)
    if len(raw) != len(box.STAMP_LABEL) + 96 or not raw.startswith(box.STAMP_LABEL):
        raise box.Bad(f"{arg}: not a v{box.VERSION} stamp file")
    return box.sha256(raw)


def write_new(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def replace(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


# ------------------------------------------------------------------ stamp

def stamp_digest(digest, calendars, min_ok=2, timeout=20, say=print):
    """Send a commitment to the calendars. Returns the proof file's bytes."""
    nonce = os.urandom(16)
    commitment = box.sha256(digest + nonce)
    commit_node = {"att": [], "ops": []}
    ok = 0
    for url in calendars:
        try:
            status, body = fetch(clean_url(url) + "/digest", data=commitment, timeout=timeout)
            if status != 200:
                raise box.Bad(f"answered {status}")
            answer = box.parse_timestamp(body)
            if not any(k in ("pending", "bitcoin") for k, _, _ in box.proof_attestations(commitment, answer)):
                raise box.Bad("its answer reaches no attestation")
        except (box.Bad,) + NET_ERRORS as exc:
            say(f"  no     {url}: {exc}")
            continue
        merge(commit_node, answer)
        ok += 1
        say(f"  ok     {url}")
    if ok < min_ok:
        raise box.Bad(f"only {ok} calendar(s) took the commitment; {min_ok} are needed. Nothing was written.")
    tree = {"att": [], "ops": [(box.OP_APPEND, nonce, {"att": [], "ops": [(box.OP_SHA256, None, commit_node)]})]}
    raw = serialize_proof(digest, tree)
    back_digest, back = box.parse_proof(raw)        # the checker must read what we wrote
    if back_digest != digest or leaves(digest, back) != leaves(digest, tree):
        raise box.Bad("the proof did not read back the same. Nothing was written.")
    return raw


def cmd_stamp(args):
    pdir = proofs_dir(args.ledger)
    calendars = args.calendar or DEFAULT_CALENDARS
    failed = 0
    for arg in args.what:
        try:
            digest = read_digest(arg)
            path = os.path.join(pdir, digest.hex() + ".ots")
            if os.path.exists(path):
                raise box.Bad("already stamped: " + path + " (use upgrade)")
            print("stamping " + digest.hex())
            write_new(path, stamp_digest(digest, calendars, args.min, args.timeout))
            print("  proof  " + path)
            print("  It has no date yet. Run upgrade in an hour or two, then headers.")
        except (box.Bad, OSError) as exc:
            failed += 1
            print(f"failed: {exc}", file=sys.stderr)
    return 1 if failed else 0


# ---------------------------------------------------------------- upgrade

def upgrade_proof(raw, allowed, timeout=20, say=print):
    """Ask the calendars for the Bitcoin part of a proof. Returns new bytes, or None if nothing changed."""
    digest, tree = box.parse_proof(raw)
    before = leaves(digest, tree)
    changed = False
    for msg, node in list(walk(digest, tree)):
        if has_bitcoin(node):
            continue
        for tag, payload in list(node["att"]):
            if tag != box.ATT_PENDING:
                continue
            uri = box._Reader(payload).varbytes(box.MAX_URI_BYTES).decode("ascii", "replace").rstrip("/")
            if uri not in allowed:
                say(f"  skip   {uri}: not a calendar this tool was told to use")
                continue
            try:
                status, body = fetch(uri + "/timestamp/" + msg.hex(), timeout=timeout)
                if status == 404:
                    say(f"  wait   {uri}: not in Bitcoin yet")
                    continue
                if status != 200:
                    raise box.Bad(f"answered {status}")
                answer = box.parse_timestamp(body)
                got = box.proof_attestations(msg, answer)
            except (box.Bad,) + NET_ERRORS as exc:
                say(f"  no     {uri}: {exc}")
                continue
            blocks = sorted(v for k, v, _ in got if k == "bitcoin")
            if not blocks:
                say(f"  wait   {uri}: no Bitcoin block in its answer yet")
                continue
            merge(node, answer)
            changed = True
            say(f"  block  {uri}: names Bitcoin block {blocks[0]}")
    if not changed:
        return None
    out = serialize_proof(digest, tree)
    back_digest, back = box.parse_proof(out)
    after = leaves(digest, back)
    if back_digest != digest or any(leaf not in after for leaf in before):
        raise box.Bad("the upgraded proof lost something. The file was left as it was.")
    return out


def cmd_upgrade(args):
    pdir = proofs_dir(args.ledger)
    allowed = {clean_url(u) for u in (args.calendar or DEFAULT_CALENDARS)}
    names = sorted(n for n in os.listdir(pdir) if n.endswith(".ots")) if os.path.isdir(pdir) else []
    upgraded = 0
    for name in names:
        path = os.path.join(pdir, name)
        print("proof " + name)
        try:
            out = upgrade_proof(box.read_proof_file(path), allowed, args.timeout)
        except box.Bad as exc:
            print(f"  left alone: {exc}")
            continue
        if out is not None:
            replace(path, out)
            upgraded += 1
    print(f"{upgraded} of {len(names)} proof file(s) gained a Bitcoin block. "
          "A block counts once its header is on file: run headers.")
    return 0


# ---------------------------------------------------------------- headers

def merge_source(old, new):
    if not old or old == new or new in old:
        return old or new
    return (old + " + " + new)[:200]


def save_headers(ledger, headers, source, heights):
    """Add headers to the ledger's headers file. `heights` holds, for every
    header, what shows it is a block of that height: (first transaction,
    branch). A header that does not show its height is never written, and a
    header on file that does not show its height is dropped, so it cannot
    hold the place of the real block."""
    path = os.path.join(ledger, box.HEADERS_FILE)
    old_source, have, shown = None, {}, {}
    if os.path.exists(path):
        old_source, have, shown, _ = box.load_header_file(ledger)
    for height, header in headers.items():
        if height not in heights:
            raise box.Bad(f"nothing shows that the header given is block {height}. Nothing was written.")
        box.check_height(header, height, *heights[height])
        if have.get(height, header) != header:
            raise box.Bad(f"a different header for block {height} is already on file. Nothing was written.")
        have[height], shown[height] = header, heights[height]
    data = (json.dumps({
        "source": merge_source(old_source, source),
        "headers": {str(h): have[h].hex() for h in sorted(have)},
        "heights": {str(h): {"coinbase": shown[h][0].hex(), "branch": [b.hex() for b in shown[h][1]]}
                    for h in sorted(have)}}, indent=2) + "\n").encode()
    if len(data) > box.MAX_HEADERS_FILE_BYTES:
        raise box.Bad(f"{box.HEADERS_FILE} would be larger than the checker reads. Nothing was written.")
    replace(path, data)
    return path


def _compact(raw, pos):
    """Bitcoin's variable-length count at raw[pos]. Returns (value, next position)."""
    first = raw[pos]
    if first < 0xfd:
        return first, pos + 1
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}[first]
    return int.from_bytes(raw[pos + 1:pos + 1 + size], "little"), pos + 1 + size


def strip_witness(raw):
    """A transaction as explorers send it, without its witness data: the
    form its id is the hash of. One that has none is returned as it is."""
    if raw[4:6] != b"\x00\x01":
        return raw
    try:
        count, pos = _compact(raw, 6)
        for _ in range(count):                       # inputs
            size, pos = _compact(raw, pos + 36)
            pos += size + 4
        count, pos = _compact(raw, pos)
        for _ in range(count):                       # outputs
            size, pos = _compact(raw, pos + 8)
            pos += size
    except IndexError:
        raise box.Bad("the transaction sent is cut short")
    if pos > len(raw) - 4:
        raise box.Bad("the transaction sent is cut short")
    return raw[:4] + raw[6:pos] + raw[-4:]


def _hash_text(body):
    text = body.decode("ascii", "replace").strip()
    return text if len(text) == 64 and all(c in "0123456789abcdef" for c in text) else None


def fetch_height_proof(height, header, explorers, timeout=20, say=print):
    """Ask the explorers for what shows `header` is block `height`: the
    block's first transaction and the hashes beside its path. The answer is
    checked against the header here, so one good answer is enough and a
    wrong one is refused. Returns (first transaction, branch)."""
    block_hash = box.header_work(header)
    why = "no explorer was asked"
    for base in explorers:
        base = clean_url(base)
        try:
            status, body = fetch(f"{base}/block/{block_hash}/txid/0", timeout=timeout)
            txid = _hash_text(body)
            if status != 200 or txid is None:
                raise box.Bad("gave no first transaction for the block")
            status, body = fetch(f"{base}/tx/{txid}/hex", timeout=timeout, max_bytes=MAX_TX_RESPONSE_BYTES)
            text = body.decode("ascii", "replace").strip()
            if status != 200 or len(text) % 2 or any(c not in "0123456789abcdef" for c in text):
                raise box.Bad("gave no transaction")
            coinbase = strip_witness(bytes.fromhex(text))
            status, body = fetch(f"{base}/tx/{txid}/merkle-proof", timeout=timeout)
            try:
                obj = json.loads(body.decode("utf-8"))
                merkle, pos = obj["merkle"], obj["pos"]
            except (ValueError, KeyError, TypeError, RecursionError):
                merkle, pos = None, None
            if status != 200 or pos != 0 or not isinstance(merkle, list) or len(merkle) > box.MAX_BRANCH:
                raise box.Bad("gave no path from the first transaction to the header")
            branch = []
            for item in merkle:                      # explorers print hashes back to front
                if not isinstance(item, str) or _hash_text(item.encode()) is None:
                    raise box.Bad("gave a path that is not a list of hashes")
                branch.append(bytes.fromhex(item)[::-1])
            box.check_height(header, height, coinbase, branch)
        except (box.Bad,) + NET_ERRORS as exc:
            why = f"{base}: {exc}"
            say(f"  no     {why}")
            continue
        say(f"  ok     {base}: the block's first transaction states height {height}")
        return coinbase, branch
    raise box.Bad(f"nothing shows the height of block {height} ({why})")


def fetch_header(height, explorers, timeout=20, say=print):
    """Ask every explorer for the header at `height`. All must answer and agree."""
    seen = set()
    for base in explorers:
        base = clean_url(base)
        status, body = fetch(f"{base}/block-height/{height}", timeout=timeout)
        block_hash = body.decode("ascii", "replace").strip()
        if status != 200 or len(block_hash) != 64 or any(c not in "0123456789abcdef" for c in block_hash):
            raise box.Bad(f"{base} gave no block hash for height {height}")
        status, body = fetch(f"{base}/block/{block_hash}/header", timeout=timeout)
        if status != 200:
            raise box.Bad(f"{base} gave no header for block {height}")
        header = box._hex(body.decode("ascii", "replace").strip(), 80, f"{base} header")
        if box.header_work(header) != block_hash:
            raise box.Bad(f"{base}: the header it sent is not the block it named")
        seen.add(header)
        say(f"  ok     {base}: block {height} is {block_hash}")
    if len(seen) != 1:
        raise box.Bad(f"the explorers disagree about block {height}. Nothing was written.")
    return seen.pop()


def cmd_headers(args):
    pdir = proofs_dir(args.ledger)
    explorers = args.explorer or DEFAULT_EXPLORERS
    if len(explorers) < 2:
        raise box.Bad("two explorers or more are needed, so that one cannot make up a block")
    _, have = box.load_headers(args.ledger)
    need = set()
    for name in sorted(os.listdir(pdir)) if os.path.isdir(pdir) else []:
        if not name.endswith(".ots"):
            continue
        try:
            digest, node = box.parse_proof(box.read_proof_file(os.path.join(pdir, name)))
            need |= {v for k, v, _ in box.proof_attestations(digest, node) if k == "bitcoin"}
        except box.Bad as exc:
            print(f"skipped {name}: {exc}")
    edir = os.path.join(args.ledger, "entries")
    for name in sorted(os.listdir(edir)) if os.path.isdir(edir) else []:
        if not name.endswith(".json"):
            continue
        try:
            nb = box.parse_entry(box.load_json(os.path.join(edir, name)))["not_before"]
        except box.Bad:
            continue
        if nb is not None:
            need.add(nb[0])                # the block an entry names as its not-before
    for height in getattr(args, "height", None) or []:
        if not 0 <= height < 2**32:
            raise box.Bad("a block height is a whole number below 2^32")
        need.add(height)
    need -= set(have)
    if not need:
        print("no new block headers are needed")
        return 0
    got, shown, failed = {}, {}, 0
    for height in sorted(need):
        print(f"block {height}")
        try:
            header = fetch_header(height, explorers, args.timeout)
            shown[height] = fetch_height_proof(height, header, explorers, args.timeout)
            got[height] = header
        except (box.Bad,) + NET_ERRORS as exc:
            failed += 1
            print(f"  failed: {exc}", file=sys.stderr)
    if got:
        hosts = ", ".join(urllib.parse.urlparse(e).hostname for e in explorers)
        path = save_headers(args.ledger, got,
                            f"public block explorers ({hosts}), which agreed; not a Bitcoin node", shown)
        print(f"{len(got)} header(s) written to {path}")
        print("Now run: python3 checker.py ledger " + args.ledger)
    return 1 if failed else 0


def cmd_add_header(args):
    proofs_dir(args.ledger)
    header = box._hex(args.header, 80, "header")
    block_hash = box.header_work(header)
    text = args.coinbase
    if len(text) % 2 or any(c not in "0123456789abcdef" for c in text):
        raise box.Bad("--coinbase: need the block's first transaction as lowercase hex")
    shown = (strip_witness(bytes.fromhex(text)), [box._hex(b, 32, "--branch") for b in args.branch or []])
    path = save_headers(args.ledger, {args.height: header}, "added by hand; where each came from is not recorded",
                        {args.height: shown})
    print(f"block {args.height} = {block_hash} written to {path}")
    print("The block's first transaction states height " + str(args.height) + ". That the block is in "
          "Bitcoin's chain is not shown. Compare the hash with a Bitcoin node.")
    return 0


# ------------------------------------------------------------------- cli

def main(argv=None):
    ap = argparse.ArgumentParser(description="Fettwise box stamper (working construction v0.2)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--ledger", required=True)
        p.add_argument("--timeout", type=float, default=20)
        return p

    s = common(sub.add_parser("stamp", help="send stamp digests to the calendars"))
    s.add_argument("what", nargs="+", metavar="STAMP-FILE-OR-DIGEST")
    s.add_argument("--calendar", action="append", metavar="URL")
    s.add_argument("--min", type=int, default=2, help="calendars that must take it (default 2)")
    u = common(sub.add_parser("upgrade", help="fetch the Bitcoin part of pending proofs"))
    u.add_argument("--calendar", action="append", metavar="URL")
    h = common(sub.add_parser("headers", help="fetch the block headers the proofs arrive at"))
    h.add_argument("--explorer", action="append", metavar="URL")
    h.add_argument("--height", action="append", type=int, metavar="N",
                   help="also fetch this block, to sign as a not-before block")
    a = common(sub.add_parser("add-header", help="add a block header from your own Bitcoin node"))
    a.add_argument("height", type=int)
    a.add_argument("header")
    a.add_argument("--coinbase", required=True, metavar="HEX",
                   help="the block's first transaction")
    a.add_argument("--branch", nargs="*", metavar="HASH",
                   help="the hashes beside its path to the merkle root, lowest first, in the block's byte order")
    args = ap.parse_args(argv)
    try:
        return {"stamp": cmd_stamp, "upgrade": cmd_upgrade, "headers": cmd_headers,
                "add-header": cmd_add_header}[args.cmd](args)
    except box.Bad as exc:
        print(f"failed: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"cannot read or write: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
