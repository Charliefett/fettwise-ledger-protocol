#!/usr/bin/env python3
"""Fettwise box host tool. Working construction v0.2.

Status: NOT FROZEN, NOT REVIEWED by a cryptographer. Read SPEC.md section 11.

A host is a web address that serves files. It holds no key and decides
nothing: every file it serves is checked by whoever takes it. This tool does
the two things a host and a member need.

  publish   Copy one entry, its proof, the block headers the proof arrives
            at, the header of the block the entry names as its not-before
            (if it names one) and (if given) its content into a folder laid
            out the way a host serves it. Any static web server can serve
            that folder.
  fetch     Get one entry, and what dates it, from a host. Every file is
            checked before it is written. The result is the member's own
            copy. It is laid out the same way, so it checks offline
            (checker.py ledger <copy>) and another host can serve it as it is.

The layout, under a folder or a web address:

    entries/<entry id>.json
    proofs/<stamp digest>.ots
    bitcoin-headers.json
    content/<content fingerprint>

That is a ledger folder plus content/. The checker reads it unchanged.

Python standard library only. No key code. fetch is the only part that
opens a connection. Neither command replaces a file that is already there,
with one exception: a proof still waiting at the calendars is replaced by
one that arrives at a checked Bitcoin block.

Usage:
    python3 host.py publish --ledger <ledger-dir> --to <host-dir> <entry-id> [--content <file>]
    python3 host.py fetch --from <url> --to <copy-dir> <entry-id> [--content]
"""
import argparse
import os
import sys
import tempfile
import urllib.error
import urllib.request

import checker as box
import stamper

CONTENT_DIR = "content"
ENTRIES_DIR = "entries"
MAX_CONTENT_BYTES = 64 * 1024 * 1024
HEX = "0123456789abcdef"


# ---------------------------------------------------------------- sources
# A source answers read(path, cap) with the file's bytes, or None when it
# does not have the file. Anything else is refused with box.Bad.

def folder_source(root, content_file=None):
    """A ledger folder. The content comes from the author's own file."""

    def read(path, cap):
        if path.startswith(CONTENT_DIR + "/"):
            full = content_file
        else:
            full = os.path.join(root, *path.split("/"))
        if full is None or not os.path.lexists(full):
            return None
        if os.path.islink(full) or not os.path.isfile(full):
            raise box.Bad(f"{path}: not a regular file")
        with open(full, "rb") as f:
            body = f.read(cap + 1)
        if len(body) > cap:
            raise box.Bad(f"{path}: larger than {cap} bytes. Refused.")
        return body

    return read


def web_source(base, timeout=20):
    """A host. Redirects are followed only to the same scheme, host and port."""

    def read(path, cap):
        req = urllib.request.Request(base + "/" + path, headers={
            "User-Agent": "fettwise-box-host/" + box.VERSION})
        try:
            with stamper._opener.open(req, timeout=timeout) as resp:
                status = resp.status
                body = resp.read(cap + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise box.Bad(f"{path}: the host answered {exc.code}")
        except stamper.NET_ERRORS as exc:
            raise box.Bad(f"cannot reach the host: {exc}")
        if status != 200:
            raise box.Bad(f"{path}: the host answered {status}")
        if len(body) > cap:
            raise box.Bad(f"{path}: larger than {cap} bytes. Refused.")
        return body

    return read


# ------------------------------------------------------------------ check

def _put(folder, name, data):
    path = os.path.join(folder, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def collect(read, eid, want_content=False, max_content=MAX_CONTENT_BYTES, say=print):
    """Read one entry and what dates it from a source, and check every file.

    Returns the checked files. Raises box.Bad when the entry, a proof that
    was sent, or content that was asked for does not check. A block header
    that does not check is left behind and said so: the entry then has no
    date from that block, or its not-before block stays unchecked.
    """
    raw_entry = read(f"{ENTRIES_DIR}/{eid}.json", box.MAX_FILE_BYTES)
    if raw_entry is None:
        raise box.Bad(f"entry {eid} is not there")
    with tempfile.TemporaryDirectory() as tmp:
        # The checker's own readers decide what a well-formed file is.
        e = box.parse_entry(box.load_json(_put(tmp, "entry.json", raw_entry)))
        box.verify_entry(e)
        if e["id"].hex() != eid:
            raise box.Bad("the file there is a different entry, not the one asked for")
        say(f"entry    {eid}")
        say("         the id matches the fields and the signature holds")
        digest = box.stamp_digest(e["id"], e["sig"])
        found = {"id": eid, "entry": raw_entry, "digest": digest.hex(), "proof": None,
                 "headers": {}, "named_block": {}, "heights": {}, "headers_source": None,
                 "fp": e["content_fp"].hex(), "content": None}

        # The blocks the proof arrives at, and the one block the entry may name.
        named, nb = [], e["not_before"]
        raw_proof = read(f"{box.PROOFS_DIR}/{digest.hex()}.ots", box.MAX_PROOF_BYTES)
        if raw_proof is None:
            say("proof    none there. No date from this source.")
        else:
            got, node = box.parse_proof(raw_proof)
            if got != digest:
                raise box.Bad("the proof there is for something else, not this entry's stamp digest")
            found["proof"] = raw_proof
            named = sorted({(h, root) for kind, h, root in box.proof_attestations(got, node)
                            if kind == "bitcoin"})
            if not named:
                say("proof    still waiting at the calendars. No date yet.")
        on_file, shown, unused = {}, {}, {}
        raw_headers = (read(box.HEADERS_FILE, box.MAX_HEADERS_FILE_BYTES)
                       if named or nb is not None else None)
        if raw_headers is not None:
            try:
                _put(tmp, box.HEADERS_FILE, raw_headers)
                # Only headers shown to be a block of their height come back in on_file.
                found["headers_source"], on_file, shown, unused = box.load_header_file(tmp)
            except box.Bad as exc:
                say(f"headers  the block headers file there was refused: {exc}")
        for height, root in named:
            header = on_file.get(height)
            if header is None:
                say(f"proof    names block {height}; " + (f"the header there is not used: {unused[height]}"
                    if height in unused else "no header for it there") + ". No date from that block.")
                continue
            try:
                block_hash = box.check_header(header, root)
            except box.Bad as exc:
                say(f"proof    names block {height}; the header there was refused: {exc}")
                continue
            found["headers"][height], found["heights"][height] = header, shown[height]
            say(f"proof    arrives at block {height}, hash {block_hash}, time {box.header_time(header)}")
        if nb is not None:
            # Kept only if it is the very block the entry signed, with real work.
            height, block = nb
            header = on_file.get(height)
            try:
                if header is None:
                    raise box.Bad(f"the header there is not used: {unused[height]}" if height in unused
                                  else "no header for it there")
                block_hash = box.header_work(header)
                if block_hash != block.hex():
                    raise box.Bad("the header there is another block")
            except box.Bad as exc:
                say(f"after    names block {height}; {exc}. The copy cannot confirm that block.")
            else:
                found["named_block"][height], found["heights"][height] = header, shown[height]
                say(f"after    signed after block {height}, hash {block_hash}, time {box.header_time(header)}")

        if want_content:
            raw = read(f"{CONTENT_DIR}/{found['fp']}", max_content)
            if raw is None:
                raise box.Bad("the content is not there")
            if box.sha256(raw) != e["content_fp"]:
                raise box.Bad("the content there does not match the entry's fingerprint")
            found["content"] = raw
            say("content  matches the entry's fingerprint")
    return found


# ------------------------------------------------------------------ store

def _on_disk(path):
    """Bytes of a file that is already there, or None."""
    if not os.path.lexists(path):
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        raise box.Bad(f"{path}: not a regular file. Nothing was written.")
    with open(path, "rb") as f:
        return f.read()


def _has_block(raw):
    try:
        return any(kind == "bitcoin" for kind, _, _ in box.proof_attestations(*box.parse_proof(raw)))
    except box.Bad:
        return False


def store(found, to, source, say=print):
    """Write checked files into a folder laid out as a host serves it."""
    if os.path.exists(os.path.join(to, box.TEST_ANCHORS_FILE)):
        raise box.Bad(f"{to} is a simulated test ledger ({box.TEST_ANCHORS_FILE}). "
                      "Real proofs and simulated anchors are never mixed.")
    entry_path = os.path.join(to, ENTRIES_DIR, found["id"] + ".json")
    proof_path = os.path.join(to, box.PROOFS_DIR, found["digest"] + ".ots")
    content_path = os.path.join(to, CONTENT_DIR, found["fp"])
    old_entry, old_proof, old_content = _on_disk(entry_path), _on_disk(proof_path), _on_disk(content_path)
    if old_entry is not None and old_entry != found["entry"]:
        raise box.Bad("a different file for this entry id is already there. Nothing was written.")
    if found["content"] is not None and old_content is not None and old_content != found["content"]:
        raise box.Bad("a different file is already there under this content fingerprint. Nothing was written.")

    os.makedirs(to, exist_ok=True)
    headers = {**found["named_block"], **found["headers"]}
    if headers:
        stamper.save_headers(to, headers, source[:200], found["heights"])   # refuses to replace a header
    if old_entry is None:
        stamper.write_new(entry_path, found["entry"])
    if found["proof"] is not None:
        if old_proof is None:
            stamper.write_new(proof_path, found["proof"])
        elif old_proof == found["proof"]:
            pass
        elif _has_block(old_proof) or not found["headers"]:
            say("proof    kept the proof that was already there")
        else:
            stamper.replace(proof_path, found["proof"])
            say("proof    replaced a waiting proof by one that arrives at a checked block")
    if found["content"] is not None and old_content is None:
        stamper.write_new(content_path, found["content"])
    say(f"stored in {to}")
    say(f"check it offline: python3 checker.py ledger {to}")


# -------------------------------------------------------------------- cli

def cmd_publish(args):
    stamper.proofs_dir(args.ledger)                # refuses a simulated test ledger
    found = collect(folder_source(args.ledger, args.content), args.id,
                    want_content=args.content is not None, max_content=args.max_content)
    store(found, args.to, found["headers_source"] or "block headers published with the entry")
    print("Any static web server can serve that folder. It holds no key.")
    return 0


def cmd_fetch(args):
    base = stamper.clean_url(args.url)
    found = collect(web_source(base, args.timeout), args.id,
                    want_content=args.content, max_content=args.max_content)
    store(found, args.to, "from a host; each header checked against the proof it dates "
                          "or the block hash the entry signed. " + (found["headers_source"] or ""))
    return 0


def _id_arg(s):
    if len(s) != 64 or any(c not in HEX for c in s):
        raise argparse.ArgumentTypeError("an entry id is 64 lowercase hex characters")
    return s


def main(argv=None):
    ap = argparse.ArgumentParser(description="Fettwise box host tool (working construction v0.2)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("publish", help="lay out one entry the way a host serves it")
    p.add_argument("--ledger", required=True)
    p.add_argument("--to", required=True, metavar="HOST-DIR")
    p.add_argument("--content", metavar="FILE", help="the content file, to publish it too")
    f = sub.add_parser("fetch", help="get one entry from a host, checked, into your own copy")
    f.add_argument("--from", dest="url", required=True, metavar="URL")
    f.add_argument("--to", required=True, metavar="COPY-DIR")
    f.add_argument("--content", action="store_true", help="get the content too")
    f.add_argument("--timeout", type=float, default=20)
    for q in (p, f):
        q.add_argument("--max-content", type=int, default=MAX_CONTENT_BYTES, metavar="BYTES")
        q.add_argument("id", type=_id_arg, metavar="ENTRY-ID")
    args = ap.parse_args(argv)
    try:
        return {"publish": cmd_publish, "fetch": cmd_fetch}[args.cmd](args)
    except box.Bad as exc:
        print(f"failed: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"cannot read or write: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
