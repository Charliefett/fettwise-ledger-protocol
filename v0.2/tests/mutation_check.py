#!/usr/bin/env python3
"""Break the box on purpose, one rule at a time, and confirm the tests notice.

A passing test suite only means something if it fails when a rule is removed.
This copies the box to a scratch folder, removes one rule from checker.py
(or from stamper.py or host.py, where a break names it), runs the tests, and reports
whether the break was caught.

Run from the box folder:   python3 tests/mutation_check.py [word]
With a word, only the breaks whose name contains it are tried.

Not included: dropping the "s < group order" range check in schnorr_verify.
That break cannot be shown by a test, because a signature that exploits it
cannot be built on purpose (it needs s below about 2^128).

Not included: dropping the work check at one of the places that run it. A
header's work is checked when the headers file is read (check_height) and
again where a header is used, for a not-before block and in the host tool.
Removing one of the two cannot be shown by a test. The breaks inside
header_work itself ("proof of work is not checked", "work floor removed")
remove the rule everywhere and are caught.

The break "an anchor in the named block itself is allowed" is caught on the
simulated ledger only. With real headers that case cannot be built, because
the block's hash would have to be known before the block was made.
"""
from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BREAKS = [
    ("stamp digest ignores the signature",
     'return sha256(stamp_preimage(eid, sig))', 'return sha256(STAMP_LABEL + eid)'),
    ("signature check always passes",
     '    if R is None or R[1] & 1 or R[0] != r:\n        return False\n    return True', '    return True'),
    ("id is not recomputed", '    if real != e["id"]:', '    if False:'),
    ("retirement cutoff removed",
     'elif cut is not None and row["anchor"] > cut:', 'elif False:'),
    ("built-on time rule removed",
     'if t["anchor"] is None or t["anchor"] > h:', 'if False:'),
    ("previous entry may belong to another key",
     'elif p["_e"]["pubkey"] != e["pubkey"]:', 'elif False:'),
    ("previous entry may be anchored later",
     'elif h is not None and p["anchor"] is not None and p["anchor"] > h:', 'elif False:'),
    ("any key can retire any key",
     'if e["content_fp"] == retire_fp(e["pubkey"]):',
     'if any(e["content_fp"] == retire_fp(r["_e"]["pubkey"]) for r in live):'),
    ("unanchored retirement takes effect",
     '                row["flags"].append("retirement is not anchored: no effect yet")\n            else:',
     '                retired[e["pubkey"]] = 0\n            else:'),
    ("nonce left out of the id",
     'out = ENTRY_LABEL + nonce + content_fp', 'out = ENTRY_LABEL + content_fp'),
    ("public key left out of the id",
     '+ b"".join(built_on) + pubkey', '+ b"".join(built_on)'),
    ("built-on links left out of the id",
     'out += len(built_on).to_bytes(4, "big") + b"".join(built_on) + pubkey', 'out += pubkey'),
    ("previous link left out of the id",
     'out += b"\\x00" if prev is None else b"\\x01" + prev', 'out += b""'),
    ("duplicate JSON keys allowed", 'object_pairs_hook=_no_dup_keys', 'object_pairs_hook=dict'),
    ("even-y check dropped from the signature",
     'if R is None or R[1] & 1 or R[0] != r:', 'if R is None or R[0] != r:'),
    ("a second signature inherits the first one's anchor",
     'row["anchor"] = anchors.get(row["_digest"])',
     'row["anchor"] = anchors.get(row["_digest"]) or next(iter(anchors.values()), None)'),
    ("forks not flagged", '        if len(group) > 1:\n            for row in group:\n                row["flags"].append("fork',
     '        if False:\n            for row in group:\n                row["flags"].append("fork'),
    ("priority goes to the latest anchor",
     'first = min(r["anchor"] for r in group)', 'first = max(r["anchor"] for r in group)'),
    ("file size limit removed", 'if os.path.getsize(path) > max_bytes:', 'if False:'),
    ("uppercase hex accepted",
     'or any(c not in "0123456789abcdef" for c in v)):', 'or any(c not in "0123456789abcdefABCDEF" for c in v)):'),
    # --- proofs and block headers
    ("proof: merkle root not compared with the block header",
     'if header[36:68] != merkle_root or len(merkle_root) != 32:', 'if False:'),
    ("proof: a header's proof of work is not checked",
     'if int.from_bytes(block_hash, "little") > target:', 'if False:'),
    ("proof: work floor removed", 'if target > MAX_TARGET:', 'if False:'),
    ("proof: a path through SHA-1 is followed",
     '    else:\n        return None\n    return out if len(out) <= MAX_OP_BYTES else None',
     '    elif op == OP_SHA1:\n        out = hashlib.sha1(msg).digest()\n    else:\n        return None\n'
     '    return out if len(out) <= MAX_OP_BYTES else None'),
    ("proof: the latest verified block is the date",
     'row["status"], row["anchor"] = "anchored", min(heights)', 'row["status"], row["anchor"] = "anchored", max(heights)'),
    ("proof: a block with no header on file counts",
     '                if header is None:\n                    unchecked += 1',
     '                if header is None:\n                    heights.append(value)\n                    unchecked += 1'),
    ("proof: real proofs and simulated anchors can be mixed",
     '        if os.path.exists(path):\n            raise Bad(f"this ledger has both',
     '        if False:\n            raise Bad(f"this ledger has both'),
    ("proof: extra bytes after a proof are allowed",
     '    if rd.pos != len(raw):\n        raise Bad("proof file has extra bytes at the end")',
     '    if False:\n        raise Bad("proof file has extra bytes at the end")'),
    ("proof: nesting limit removed", 'if depth > MAX_PROOF_DEPTH:', 'if False:'),
    ("proof: a repeated step is allowed",
     'if any(t == tag and a == arg for t, a, _ in node["ops"]):', 'if False:'),
    ("proof: a linked proof file is read",
     '    if os.path.islink(path) or not os.path.isfile(path):\n        raise Bad("not a regular file")\n'
     '    if os.path.getsize(path) > MAX_PROOF_BYTES:',
     '    if not os.path.isfile(path):\n        raise Bad("not a regular file")\n'
     '    if os.path.getsize(path) > MAX_PROOF_BYTES:'),
    ("proof: a bad proof file does not fail the run",
     'bad_proofs = any(p["status"] == "bad" for p in rep["proofs"])', 'bad_proofs = False'),
    # --- the not-before block
    ("not-before: the block is left out of the id",
     'out += b"\\x01" + height.to_bytes(4, "big") + block', 'out += b""'),
    ("not-before: the height is left out of the id",
     'out += b"\\x01" + height.to_bytes(4, "big") + block', 'out += b"\\x01" + block'),
    ("not-before: the time rule is removed",
     'if nb and h is not None and nb["status"] in ("confirmed", "simulated") and nb["height"] >= h:', 'if False:'),
    ("not-before: an anchor in the named block itself is allowed",
     'and nb["height"] >= h:', 'and nb["height"] > h:'),
    ("not-before: a block that is not confirmed is used by the time rule",
     'nb["status"] in ("confirmed", "simulated") and', 'nb["status"] in ("confirmed", "simulated", "unconfirmed") and'),
    ("not-before: the hash is not compared with the header on file",
     '    if block_hash != block.hex():', '    if False:'),
    ("not-before: a simulated height is reported as a Bitcoin block",
     '        if nb and nb["status"] == "confirmed":', '        if nb:'),
    ("not-before: extra keys are read",
     'if not isinstance(nb, dict) or set(nb) != NOT_BEFORE_KEYS:',
     'if not isinstance(nb, dict) or not NOT_BEFORE_KEYS <= set(nb):'),
    ("not-before: a block on file is not looked up until something is stamped",
     '        _, headers, _, refused = load_header_file(ledger_dir)', '        headers, refused = {}, {}'),
    # --- the stamper
    ("stamper: the blocks that entries name are not fetched",
     '            need.add(nb[0])                # the block an entry names as its not-before',
     '            pass', "stamper.py"),
    ("stamper: the stamp digest itself is sent to the calendar",
     'commitment = box.sha256(digest + nonce)', 'commitment = digest', "stamper.py"),
    ("stamper: fewer calendars than asked for is enough", '    if ok < min_ok:', '    if False:', "stamper.py"),
    ("stamper: a calendar answer that reaches nothing counts",
     'if not any(k in ("pending", "bitcoin") for k, _, _ in box.proof_attestations(commitment, answer)):',
     'if False:', "stamper.py"),
    ("stamper: upgrade asks any calendar a proof names",
     '            if uri not in allowed:', '            if False:', "stamper.py"),
    ("stamper: finished branches are asked again",
     '        if has_bitcoin(node):\n            continue', '        if False:\n            continue', "stamper.py"),
    ("stamper: explorers need not agree", '    if len(seen) != 1:', '    if False:', "stamper.py"),
    ("stamper: one explorer is enough", '    if len(explorers) < 2:', '    if False:', "stamper.py"),
    ("stamper: an explorer's header need not be the block it named",
     'if box.header_work(header) != block_hash:', 'if False:', "stamper.py"),
    ("stamper: a header on file can be replaced",
     'if have.get(height, header) != header:', 'if False:', "stamper.py"),
    # --- the host tool
    ("host: an entry is taken without checking its id and signature",
     '        box.verify_entry(e)\n', '', "host.py"),
    ("host: the entry sent need not be the one asked for",
     'if e["id"].hex() != eid:', 'if False:', "host.py"),
    ("host: a proof of something else is kept", '            if got != digest:', '            if False:', "host.py"),
    ("host: a block header is kept without checking it against the proof",
     'block_hash = box.check_header(header, root)', 'block_hash = "not checked"', "host.py"),
    ("host: the header of another block is kept as the block an entry names",
     'if block_hash != block.hex():', 'if False:', "host.py"),
    ("host: content is kept without checking its fingerprint",
     'if box.sha256(raw) != e["content_fp"]:', 'if False:', "host.py"),
    ("host: an answer of any size is taken",
     '            raise box.Bad(f"{path}: the host answered {status}")\n        if len(body) > cap:',
     '            raise box.Bad(f"{path}: the host answered {status}")\n        if False:', "host.py"),
    ("host: another signature can stand beside the one in the copy",
     'if old_entry is not None and old_entry != found["entry"]:', 'if False:', "host.py"),
    ("host: a dated proof gives way to a waiting one",
     'elif _has_block(old_proof) or not found["headers"]:', 'elif False:', "host.py"),
    ("host: a waiting proof is never replaced by a dated one",
     '            stamper.replace(proof_path, found["proof"])\n', '            pass\n', "host.py"),
    ("host: a simulated test ledger can be published into",
     '    if os.path.exists(os.path.join(to, box.TEST_ANCHORS_FILE)):', '    if False:', "host.py"),
    ("host: a simulated test ledger can be published",
     '    stamper.proofs_dir(args.ledger)                # refuses a simulated test ledger\n', '', "host.py"),
    # --- the height of a block
    ("height: a header on file is used without anything that shows its height",
     '            refused[height] = NO_HEIGHT\n            continue\n',
     '            headers[height] = header\n            continue\n'),
    ("height: a header is used although what is shown for its height is false",
     '            refused[height] = str(exc)\n            continue\n', '            pass\n'),
    ("height: the first transaction is not asked to state the height",
     'if not script.startswith(height_script(height)):', 'if False:'),
    ("height: the first transaction is not hashed up to the header",
     'if node != header[36:68]:', 'if False:'),
    ("height: any bytes pass for a block's first transaction",
     ' or coinbase[4:5] != b"\\x01" or coinbase[5:41] != bytes(32) + b"\\xff" * 4:', ':'),
    ("height: a block from before blocks stated their height is taken at its word",
     'not BIP34_HEIGHT <= height < 2**32:', 'not 0 <= height < 2**32:'),
    ("stamper: a header is written without checking what shows its height",
     '        box.check_height(header, height, *heights[height])\n', '', "stamper.py"),
]


def try_break(tmp, i, name, old, new, target="checker.py"):
    work = os.path.join(tmp, f"m{i}")
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(
        "__pycache__", "testledger", "mytest"))      # the two real stamps go along: a test reads them
    path = os.path.join(work, target)
    with open(path) as f:
        src = f.read()
    if src.count(old) != 1:
        return f"STALE   {name}: the line to break was not found exactly once in {target}"
    with open(path, "w") as f:
        f.write(src.replace(old, new))
    run = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                         cwd=work, capture_output=True, text=True)
    return ("caught  " if run.returncode != 0 else "MISSED  ") + name


def main():
    word = sys.argv[1] if len(sys.argv) > 1 else ""
    breaks = [b for b in BREAKS if word in b[0]]
    with tempfile.TemporaryDirectory() as tmp:
        with ThreadPoolExecutor(max_workers=os.cpu_count() or 2) as pool:
            results = list(pool.map(lambda job: try_break(tmp, job[0], *job[1]), enumerate(breaks)))
    for line in results:
        print(line)
    missed = sum(not line.startswith("caught") for line in results)
    print(f"{len(breaks) - missed} of {len(breaks)} breaks caught")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
