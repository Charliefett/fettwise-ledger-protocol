# Fettwise box (working construction v0.2)

The box is the ledger and the rules, as running code: make an entry, sign it (after a named Bitcoin block, if you choose), compute its stamp digest, stamp it into Bitcoin, seal it, reveal it, retire a key, and check all of it.

**Status.** A test build. v0.2 is not frozen and has not been reviewed by a cryptographer. All keys are throwaway test keys. One throwaway entry has been stamped for real and is committed in Bitcoin block 979188 (`first-stamp/`). The anchor heights in the generated test ledger are simulated, not Bitcoin.

## What is here

| File | What it does |
| --- | --- |
| `SPEC.md` | The construction as built, byte for byte, and the choices still open |
| `checker.py` | Checks a ledger, and replays every proof itself down to a Bitcoin block header. Python standard library only. No private-key code. No network. |
| `signer.py` | Makes and signs entries with test keys. Writes the stamp file and stops. |
| `stamper.py` | Sends a commitment to a stamp digest to OpenTimestamps calendars, brings the proof back, and fetches block headers. Python standard library only. No key code. |
| `host.py` | Lays out one entry the way a host serves it, and fetches one entry from a host into a member's own copy. Every file is checked before it is written. Python standard library only. No key code. |
| `build_test_ledger.py` | Builds a throwaway ledger with fresh throwaway keys and simulated anchors |
| `tests/test_box.py` | The attacks on entries, the official BIP-340 vectors, the tools end to end |
| `tests/test_stamper.py` | One real Bitcoin block, the reference OpenTimestamps library, made-up calendars and explorers, the attacks on proofs |
| `tests/test_first_post.py` | The first post and the first host, start to finish: sign, stamp, check from a clean checkout, publish, fetch, check with the host gone. Then what a host cannot do. |
| `tests/test_not_before.py` | The not-before block: it is inside the id, entries without one keep their id, the time rule, one real Bitcoin block, the tools end to end |
| `tests/test_break.py` | A break attempt, kept as tests. An attack that fails is named HELD. An attack that still works is named BREAK. Runs without coincurve |
| `tests/mutation_check.py` | Removes one rule at a time from the checker, the stamper or the host tool and confirms the tests notice |
| `first-stamp/` | The first real v0.2 stamp: one throwaway entry, its stamp file and its proof |
| `first-post-rehearsal/` | The five steps of the first post, run for real on a stand-in file with a throwaway key |
| `testledger/` | One generated ledger to look at. Rebuild it any time; it is not kept in git. |

## Run it

```
pip install coincurve                         # for the signer and the tests only
pip install opentimestamps                    # for the tests only: the cross-check against the reference library
python3 build_test_ledger.py mytest           # fresh keys, fresh ledger, simulated anchors
python3 checker.py ledger mytest/ledger       # the report
python3 -m unittest discover -s tests -v      # the attacks
python3 tests/mutation_check.py               # several minutes
```

The checker and the stamper need nothing installed.

## Stamp an entry

```
python3 signer.py --home me --ledger myledger keygen test1
python3 signer.py --home me --ledger myledger sign test1 note.txt     # prints where the stamp file is
python3 stamper.py stamp --ledger myledger me/test1/stamps/<digest>.stamp
# an hour or two later
python3 stamper.py upgrade --ledger myledger
python3 stamper.py headers --ledger myledger
python3 checker.py ledger myledger
```

A stamp cannot be undone. It sends one 32-byte commitment to public servers, and they put it in Bitcoin. The commitment says nothing about the entry.

## Sign an entry after a Bitcoin block

An anchor says an entry is no later than a block. A not-before block says its signature is no earlier than a block. Together they put the signature between two blocks.

```
mkdir -p myledger
python3 stamper.py headers --ledger myledger --height <N>             # two explorers must agree on block N
python3 signer.py --home me --ledger myledger sign test1 note.txt --not-before <N>
# then stamp, upgrade and headers as above
python3 checker.py ledger myledger                                    # "+ signed after Bitcoin block N"
```

Pick a block about six blocks below the newest, so it is not replaced later. The signer reads the block from the headers file and contacts nothing. The field is optional: an entry without it is unchanged. `SPEC.md` section 5 says what this shows and what it does not.

## Publish an entry and fetch it back

```
python3 host.py publish --ledger myledger --to hostfolder <entry-id> --content note.txt
# serve hostfolder with any static web server, then, as a member:
python3 host.py fetch --from https://a-host.example/ledger --to mycopy <entry-id> --content
python3 checker.py ledger mycopy
```

The copy is checked offline and does not need the host again. `SPEC.md` section 11 says what is checked and what a host can still do.

## What the tests show

Closed, as the v0.2 hole table says:

- **Pre-stamp forgery.** An entry stamped unsigned and signed later gets no old date.
- **A seal claimed by another key.** The other key's entry has a different stamp digest. The real author's reveal takes the seal's date and wins priority.
- **Guessing a low-entropy seal.** The id cannot be confirmed by guessing the content; the test also shows the guess succeeds when the nonce is known, which is why the nonce is there.
- **A second signature for one id.** It has its own digest and does not inherit the anchor, simulated or real.

Also rejected or made visible: changed fields, a signature by the wrong key, building on an entry that is not anchored earlier, grafting onto another key's chain, one key retiring another, stamps after retirement, forks, removed entries, copies of a revealed idea, malformed and oversized files.

Proofs and stamping:

- **A real block.** A real proof made by another program replays to the merkle root of Bitcoin block 979155, and that block's real header checks. Any changed byte of the header is refused.
- **Agreement with the reference library.** The checker reads proofs, and the stamper writes them, the same way python-opentimestamps does: byte for byte on the real proof and on 300 random ones.
- **No date from less than a full proof.** A proof still waiting at the calendars, a block with no header on file, someone else's proof, a path through SHA-1, a cheap made-up block, the header of another block.
- **What a calendar and an explorer can do.** A calendar sees only the salted commitment. Hostile answers do not count. Upgrade asks only the calendars it was told to use. Explorers must agree, and the header must be the block the explorer named.
- **Hostile proof files** are reported without a crash, and fail the run.

The not-before block:

- **It is signed.** The block's height and hash are inside the id. Changing, adding or removing the block breaks the entry.
- **Nothing already signed moves.** An entry without a block has the id it always had, and the two real stamps in this repository still check.
- **Between two blocks.** An entry whose anchor is not a later block than the one it names is invalid. With the block on file and a later anchor, the report says "signed after Bitcoin block N".
- **A real block.** An entry that names the real hash of Bitcoin block 979155 is confirmed against that block's real header. One bit off is not.
- **Nothing less confirms.** No header on file, the header of another block, a cheap made-up block. The entry keeps its date and loses only the "signed after" line.
- **The tools.** The stamper fetches the block, the signer signs it offline, and the checker confirms it before and after the stamp.

The height of a block:

- **A height is shown, not written.** A header is used at a height only when the block's first transaction states that height and hashes up to the header. The real blocks 979155 and 979188 show their real heights and no other.
- **A real stamp cannot be moved to another block.** The first stamp filed under block 979000, or under block 0, has no date. An entry cannot claim it was signed after block 999999, which does not exist.
- **A header that does not show its height cannot hold a height's place.** Not through a host, and not written into the file by hand: it is dropped the next time the tools write the file. A different block that does show the height still keeps the place if it is on file first (`SPEC.md` section 5).
- **Nothing else passes for the first transaction.** A node inside the tree, another transaction, another path, a transaction with its witness data, a height from before blocks stated their height.
- **The tools.** The stamper fetches what shows the height and checks it. One true answer is enough, and a false one is refused. The host tool carries it with the header.

Hosts and member copies:

- **The five steps of the first post.** A file is signed, the file and its signature are stamped together, a checker that stands alone in an empty folder gives the date, the entry is published on a host and fetched back, and the member's copy gives the same verdict with the host, the author's ledger and the key all gone. The calendars, blocks and host are made up and local.
- **A member's copy can be the next host.** It is served as it is and fetched again.
- **A not-before block travels with the entry.** Publish and fetch carry the header of the block an entry names, kept only if it is exactly the block the entry signed and meets the work and height rules. The copy then confirms "signed after" with no connection. The header of another block, or one with no work, is left behind, and a named block never lets one waiting proof replace another.
- **What a host cannot do.** Pass off another entry, a changed field, another signature, a proof of something else, the header of another block, content that is not the file, or an oversized answer. It cannot replace a file in a copy or take a date away.

Still open, and recorded as tests so nobody mistakes them for closed:

- **A thief who holds the key before it is retired** (gap 16). The thief's entry counts. The fork flag is the only trace.
- **Two stamps in one block** (gap 20). Reported as a tie, not ordered.

Still open, and not testable here:

- **A header with real work that is not in Bitcoin's chain.** The checker cannot tell. It prints the hash of every block it used, to compare with a Bitcoin node. This holds for a not-before block as it does for an anchor. Such a header states whatever height its maker chose.
- **Attacks that still work** (`tests/test_break.py`, the tests named BREAK). The author of a cited entry, or a host that withholds a cited entry's proof, can turn an honest entry that builds on it invalid. A simulated test ledger exits 0, and its counts look like a real ledger's.

## What this does not show

Passing tests do not make the construction sound. They show the code does what `SPEC.md` says. Whether `SPEC.md` is right is the cryptographer's question. One real stamp has been made, of a throwaway entry (`first-stamp/`). Its block header was checked against three block explorers, not against a Bitcoin node.

## Sources

- BIP-340 and its test vectors: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki (vectors copied to `tests/vectors/` on December 7, 2026)
- The OpenTimestamps proof format and calendar calls: python-opentimestamps 0.5.0, https://github.com/opentimestamps/python-opentimestamps (read December 7, 2026)
- The real proof and block header in `tests/vectors/`: `anchors/seq-0.ots` in this repository; header of block 979155 from mempool.space and blockstream.info, which agreed (December 7, 2026)
- The construction: "For cryptographers" tab of the Fettwise white paper set
