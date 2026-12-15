"""Proposed fixes in the host tool: H1, H2 and T2.

H1, H2  A fetch takes the proof it is given when that proof arrives at an
        earlier checked block than the proof already in the copy, or when
        the proof in the copy arrives at no checked block. A date in a copy
        can then only move earlier. It can never be taken away.
T2      `host.py publish` refuses an entry that has no date from a checked
        block, unless `--undated` is given.
"""

PATCHES = {"host.py": [
    ('''\
def store(found, to, source, say=print):
''', '''\
def _earliest(raw, folder):
    """The lowest block a proof arrives at that a header in the folder
    confirms, or None. The same reading the checker gives the proof."""
    try:
        leaves = box.proof_attestations(*box.parse_proof(raw))
        headers = (box.load_header_file(folder)[1]
                   if os.path.exists(os.path.join(folder, box.HEADERS_FILE)) else {})
    except box.Bad:
        return None
    good = []
    for kind, height, root in leaves:
        if kind == "bitcoin" and height in headers:
            try:
                box.check_header(headers[height], root)
            except box.Bad:
                continue
            good.append(height)
    return min(good) if good else None


def store(found, to, source, say=print):
'''),
    ('''\
        elif _has_block(old_proof) or not found["headers"]:
            say("proof    kept the proof that was already there")
        else:
            stamper.replace(proof_path, found["proof"])
            say("proof    replaced a waiting proof by one that arrives at a checked block")
''', '''\
        else:
            was, now = _earliest(old_proof, to), _earliest(found["proof"], to)
            if now is None or (was is not None and was <= now):
                say("proof    kept the proof that was already there")
            elif not _has_block(old_proof):
                stamper.replace(proof_path, found["proof"])
                say("proof    replaced a waiting proof by one that arrives at a checked block")
            else:
                stamper.replace(proof_path, found["proof"])
                gave = "no date" if was is None else f"block {was}"
                say(f"proof    replaced a proof that gave {gave} by one that arrives at checked block {now}")
'''),
    # T2
    ('''\
                    want_content=args.content is not None, max_content=args.max_content)
    store(found, args.to, found["headers_source"] or "block headers published with the entry")
''', '''\
                    want_content=args.content is not None, max_content=args.max_content)
    if not found["headers"] and not args.undated:
        raise box.Bad("this entry has no date from a checked Bitcoin block yet. Publishing it shows the "
                      "entry before its anchor, and a copier could get the earlier date (BREAKS.md, A1 "
                      "and T2). Stamp it, upgrade the proof and fetch the headers first. To publish it "
                      "as it is, add --undated. Nothing was written.")
    store(found, args.to, found["headers_source"] or "block headers published with the entry")
'''),
    ('''\
    p.add_argument("--content", metavar="FILE", help="the content file, to publish it too")
''', '''\
    p.add_argument("--content", metavar="FILE", help="the content file, to publish it too")
    p.add_argument("--undated", action="store_true",
                   help="publish an entry that has no date from a checked block yet")
'''),
]}
