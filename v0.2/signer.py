#!/usr/bin/env python3
"""Fettwise box signer. Working construction v0.2.

Status: NOT FROZEN, NOT REVIEWED by a cryptographer. Read SPEC.md.

Makes entries and signs them. It never contacts a timestamp server: it
writes the 116-byte stamp file and prints its digest, and stops there.

Keys made by this tool are THROWAWAY TEST KEYS, stored unencrypted. Do not
use one for a real entry.

Needs: pip install coincurve   (libsecp256k1, the library Bitcoin Core uses)

Usage:
    python3 signer.py keygen <name>
    python3 signer.py sign <name> <content-file> [--built-on ID ...] [--sealed] [--not-before HEIGHT]
    python3 signer.py reveal <name> <id>
    python3 signer.py retire <name>

Folders (under --home, default ./author and --ledger, default ./ledger):
    author/<name>/key.json        the test key (private)
    author/<name>/state.json      the id of this key's last entry
    author/<name>/sealed/         sealed entries, private until reveal
    author/<name>/stamps/         <digest>.stamp files, private, not yet stamped
    ledger/entries/<id>.json      public entries
"""
import argparse
import json
import os
import sys

from coincurve import PrivateKey

import checker as box

KEY_WARNING = "THROWAWAY TEST KEY. Stored unencrypted. Never use for a real entry."


# ---------------------------------------------------------------- library

def new_secret():
    while True:
        secret = os.urandom(32)
        try:
            PrivateKey(secret)
            return secret
        except ValueError:
            continue


def pubkey_of(secret):
    return PrivateKey(secret).public_key_xonly.format()


def make_entry(secret, content, prev, built_on, nonce=None, aux=None, not_before=None):
    """Build and sign one entry. Returns the entry as a dict of bytes.

    content   the bytes being fingerprinted (they stay with the author)
    prev      id of this key's previous entry, or None for its first
    built_on  list of ids this entry builds on (may be empty)
    not_before  None, or (height, block hash) of a Bitcoin block that existed
                before signing. It is signed, so the signature cannot be older
                than that block.
    """
    key = PrivateKey(secret)
    pubkey = key.public_key_xonly.format()
    nonce = os.urandom(32) if nonce is None else nonce
    content_fp = box.sha256(content)
    eid = box.entry_id(nonce, content_fp, prev, list(built_on), pubkey, not_before)
    sig = key.sign_schnorr(eid, os.urandom(32) if aux is None else aux)
    entry = {"nonce": nonce, "content_fp": content_fp, "prev": prev,
             "built_on": list(built_on), "pubkey": pubkey, "not_before": not_before,
             "id": eid, "sig": sig}
    box.verify_entry(entry)   # the independent checker must agree before anything is written
    return entry


def make_retirement(secret, prev):
    """The entry that retires this key. Its content is a public statement."""
    return make_entry(secret, box.retire_statement(pubkey_of(secret)), prev, [])


def not_before_from_ledger(ledger, height):
    """(height, block hash) for the block at `height`, read from the ledger's
    block headers file. Nothing is contacted: the header must already be there."""
    _, headers = box.load_headers(ledger)
    header = headers.get(height)
    if header is None:
        raise box.Bad(f"no header for block {height} in {box.HEADERS_FILE}. Fetch it first: "
                      f"python3 stamper.py headers --ledger {ledger} --height {height}")
    return height, bytes.fromhex(box.header_work(header))


# -------------------------------------------------------------- files

def _write_new(path, data, private=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _json_bytes(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


class Author:
    def __init__(self, home, name):
        if not name or not all(c.isalnum() or c in "-_" for c in name):
            raise SystemExit("name: letters, digits, - and _ only")
        self.dir = os.path.join(home, name)
        self.name = name

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def keygen(self):
        secret = new_secret()
        _write_new(self.path("key.json"), _json_bytes({
            "warning": KEY_WARNING, "secret": secret.hex(),
            "pubkey": pubkey_of(secret).hex()}), private=True)
        self._save_state(None)
        return pubkey_of(secret)

    def secret(self):
        obj = box.load_json(self.path("key.json"))
        return bytes.fromhex(obj["secret"])

    def last_id(self):
        v = box.load_json(self.path("state.json"))["last_id"]
        return None if v is None else bytes.fromhex(v)

    def _save_state(self, last_id):
        tmp = self.path("state.json.tmp")
        with open(tmp, "wb") as f:
            f.write(_json_bytes({"last_id": None if last_id is None else last_id.hex()}))
        os.replace(tmp, self.path("state.json"))

    def record(self, entry, ledger, sealed):
        """Write the entry (public or sealed), its stamp file, and advance the chain."""
        eid, digest = entry["id"].hex(), box.stamp_digest(entry["id"], entry["sig"]).hex()
        body = _json_bytes(box.entry_to_json(entry))
        if sealed:
            _write_new(self.path("sealed", eid + ".json"), body, private=True)
        else:
            _write_new(os.path.join(ledger, "entries", eid + ".json"), body)
        _write_new(self.path("stamps", digest + ".stamp"),
                   box.stamp_preimage(entry["id"], entry["sig"]), private=True)
        self._save_state(entry["id"])
        return eid, digest

    def sign(self, content, built_on, ledger, sealed=False, not_before=None):
        entry = make_entry(self.secret(), content, self.last_id(), built_on, not_before=not_before)
        return self.record(entry, ledger, sealed)

    def retire(self, ledger):
        entry = make_retirement(self.secret(), self.last_id())
        return self.record(entry, ledger, sealed=False)

    def reveal(self, eid, ledger):
        src = self.path("sealed", eid + ".json")
        entry = box.parse_entry(box.load_json(src))
        box.verify_entry(entry)
        _write_new(os.path.join(ledger, "entries", eid + ".json"),
                   _json_bytes(box.entry_to_json(entry)))
        os.replace(src, self.path("sealed", eid + ".revealed.json"))
        return box.stamp_digest(entry["id"], entry["sig"]).hex()


# ------------------------------------------------------------------- cli

def _id_arg(s):
    try:
        b = bytes.fromhex(s)
    except ValueError:
        b = b""
    if len(b) != 32 or s != s.lower():
        raise argparse.ArgumentTypeError("an id is 64 lowercase hex characters")
    return b


def main(argv=None):
    ap = argparse.ArgumentParser(description="Fettwise box signer (working construction v0.2, test keys only)")
    ap.add_argument("--home", default="author")
    ap.add_argument("--ledger", default="ledger")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("name")
    s = sub.add_parser("sign")
    s.add_argument("name")
    s.add_argument("content")
    s.add_argument("--built-on", nargs="*", default=[], type=_id_arg, metavar="ID")
    s.add_argument("--sealed", action="store_true")
    s.add_argument("--not-before", type=int, metavar="HEIGHT",
                   help="sign the hash of this Bitcoin block, read from the ledger's headers file")
    r = sub.add_parser("reveal")
    r.add_argument("name")
    r.add_argument("id", type=_id_arg)
    sub.add_parser("retire").add_argument("name")
    args = ap.parse_args(argv)
    who = Author(args.home, args.name)
    try:
        if args.cmd == "keygen":
            print("test key made. public key " + who.keygen().hex())
            print(KEY_WARNING)
            return 0
        if args.cmd == "reveal":
            digest = who.reveal(args.id.hex(), args.ledger)
            print("revealed. It keeps the date of the stamp on digest " + digest)
            return 0
        nb = None
        if args.cmd == "retire":
            eid, digest = who.retire(args.ledger)
        else:
            with open(args.content, "rb") as f:
                content = f.read()
            if args.not_before is not None:
                nb = not_before_from_ledger(args.ledger, args.not_before)
            eid, digest = who.sign(content, args.built_on, args.ledger, args.sealed, nb)
        print(("sealed " if getattr(args, "sealed", False) else "signed ") + "entry " + eid)
        print("stamp digest " + digest)
        if nb is not None:
            print(f"not before block {nb[0]}, hash {nb[1].hex()}")
        print("NOT STAMPED. The stamp file is " + who.path("stamps", digest + ".stamp"))
        return 0
    except FileExistsError as exc:
        print(f"refusing to overwrite {exc.filename}", file=sys.stderr)
        return 1
    except (box.Bad, OSError) as exc:
        print(f"failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
