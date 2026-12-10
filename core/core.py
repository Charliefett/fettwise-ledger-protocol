#!/usr/bin/env python3
"""FLP core, v0.2: check one entry. DRAFT, not part of the signed release.

An entry says one thing: this key signed this fingerprint, after these
entries. This file checks that and nothing else. It gives no date, applies
no ledger rule, opens no connection and uses nothing outside Python.

    python3 core/core.py <entry.json>            is the entry what it says it is?
    python3 core/core.py <entry.json> <file>     and is this the file it names?

Every check here is cut out of v0.2/checker.py (parse_entry, verify_entry)
so the core can be read in one sitting. Four parts: read, id, signature,
verdict. core/test_core.py shows it gives the same verdict as the checker.
"""
import hashlib
import json
import os
import sys

VERSION = "0.2"
ENTRY_LABEL = b"fettwise/entry/v0.2\x00"
STAMP_LABEL = b"fettwise/stamp/v0.2\x00"
MAX_BUILT_ON = 256
MAX_FILE_BYTES = 256 * 1024
KEYS = {"v", "nonce", "content_fp", "prev", "built_on", "pubkey", "id", "sig"}
OPTIONAL_KEYS = {"not_before"}


class Bad(Exception):
    """The entry breaks a rule."""


def sha256(b):
    return hashlib.sha256(b).digest()


# ------------------------------------------------------------------ 1. read
# An entry file is JSON. Every value is lowercase hex of a fixed size, so
# there is one way to write an entry and one way to read it.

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


def load(path):
    if os.path.islink(path) or not os.path.isfile(path):
        raise Bad("not a regular file")
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise Bad("file too large")
    with open(path, "rb") as f:
        raw = f.read(MAX_FILE_BYTES + 1)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dup_keys)
    except Bad:
        raise
    except Exception as exc:
        raise Bad(f"not valid JSON ({type(exc).__name__})")


def parse(obj):
    """JSON object -> the entry's fields as bytes. Shape only."""
    if not isinstance(obj, dict):
        raise Bad("entry is not an object")
    if not KEYS <= set(obj) <= KEYS | OPTIONAL_KEYS:
        raise Bad("entry has a missing or an extra key")
    if obj["v"] != VERSION:
        raise Bad(f"version is not {VERSION}")
    if not isinstance(obj["built_on"], list) or len(obj["built_on"]) > MAX_BUILT_ON:
        raise Bad(f"built_on must be a list of at most {MAX_BUILT_ON} ids")
    not_before = None
    if "not_before" in obj:
        nb = obj["not_before"]
        if not isinstance(nb, dict) or set(nb) != {"height", "block"}:
            raise Bad("not_before must hold exactly a height and a block")
        h = nb["height"]
        if isinstance(h, bool) or not isinstance(h, int) or not 0 <= h < 2**32:
            raise Bad("not_before height must be a whole number below 2^32")
        not_before = (h, _hex(nb["block"], 32, "not_before block"))
    return {
        "nonce": _hex(obj["nonce"], 32, "nonce"),
        "content_fp": _hex(obj["content_fp"], 32, "content_fp"),
        "prev": None if obj["prev"] is None else _hex(obj["prev"], 32, "prev"),
        "built_on": [_hex(b, 32, "built_on") for b in obj["built_on"]],
        "pubkey": _hex(obj["pubkey"], 32, "pubkey"),
        "not_before": not_before,
        "id": _hex(obj["id"], 32, "id"),
        "sig": _hex(obj["sig"], 64, "sig"),
    }


# -------------------------------------------------------------------- 2. id
# The id is the SHA-256 of the fields, laid end to end in a fixed order.
# Change one byte of any field and the id is a different id.

def entry_id(e):
    if len(set(e["built_on"])) != len(e["built_on"]):
        raise Bad("a built-on link is repeated")
    b = ENTRY_LABEL + e["nonce"] + e["content_fp"]
    b += b"\x00" if e["prev"] is None else b"\x01" + e["prev"]
    b += len(e["built_on"]).to_bytes(4, "big") + b"".join(e["built_on"]) + e["pubkey"]
    if e["not_before"] is not None:
        height, block = e["not_before"]
        b += b"\x01" + height.to_bytes(4, "big") + block
    return sha256(b)


def stamp_digest(e):
    """What gets dated: the id and the exact signature. Nothing else leaves."""
    return sha256(STAMP_LABEL + e["id"] + e["sig"])


# ------------------------------------------------------------- 3. signature
# Schnorr on secp256k1, as Bitcoin defines it in BIP-340. Verify only.

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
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


def _mul(pt, n):
    out = None
    for i in range(256):
        if (n >> i) & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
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
    tag = sha256(b"BIP0340/challenge")
    e = int.from_bytes(sha256(tag + tag + sig[:32] + pubkey + msg), "big") % _N
    R = _add(_mul(_G, s), _mul(pt, _N - e))
    return R is not None and R[1] & 1 == 0 and R[0] == r


# --------------------------------------------------------------- 4. verdict

def verify(e):
    """Raise Bad unless the id matches the fields and the key signed the id."""
    if entry_id(e) != e["id"]:
        raise Bad("id does not match the fields")
    if not schnorr_verify(e["id"], e["pubkey"], e["sig"]):
        raise Bad("signature does not verify")


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__)
        return 2
    try:
        e = parse(load(argv[1]))
        verify(e)
    except Bad as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print("valid: the id matches the fields and the signature holds")
    print("id           " + e["id"].hex())
    print("key          " + e["pubkey"].hex())
    print("fingerprint  " + e["content_fp"].hex())
    print("stamp digest " + stamp_digest(e).hex())
    print("This says nothing about when it was made. A date needs an anchor.")
    if len(argv) == 3:
        with open(argv[2], "rb") as f:
            match = sha256(f.read()) == e["content_fp"]
        print("match: this file is the content the entry points to" if match
              else "NO MATCH: this file is not the content the entry points to")
        return 0 if match else 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
