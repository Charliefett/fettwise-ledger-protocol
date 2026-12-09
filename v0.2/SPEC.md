# Fettwise box: working construction v0.2, as built

**Status: not frozen, not reviewed by a cryptographer.** This file describes exactly what `signer.py`, `stamper.py` and `checker.py` do, byte for byte, so that it can be attacked. Source: the "Working construction (v0.2, open to attack)" section of the white paper set, approved as the working design on December 7, 2026.

The claim, unchanged: **key K signed content with digest H, and H was committed no later than Bitcoin block B.** The signer and the checker's entry rules cover the first half. The stamper and the checker's proof rules (section 5) cover the second half, with one stated limit: the checker reads Bitcoin block headers from a file and does not talk to a Bitcoin node.

An entry may add one more claim: **the signature was made after Bitcoin block A.** It does this by naming block A inside what it signs (the not-before block, sections 1, 2 and 5). With both, the signature sits between two blocks: after A, no later than B.

## 1. Entry

An entry has five signed fields, and may have a sixth.

| Field | Size | Meaning |
| --- | --- | --- |
| `nonce` | 32 bytes | Random. Fresh for every entry. |
| `content_fp` | 32 bytes | SHA-256 of the content. The content stays with the author. |
| `prev` | 32 bytes or absent | Id of this key's previous entry. Absent on a key's first entry. |
| `built_on` | 0 to 256 ids, 32 bytes each | Ids of the entries this one builds on. No repeats. Order is signed. |
| `pubkey` | 32 bytes | The author's public key (BIP-340 x-only, secp256k1). |
| `not_before` | 4 + 32 bytes, or left out | Optional. The height and the hash of one Bitcoin block that existed before the entry was signed. The hash is the 32 bytes in the order a block explorer shows them. |

In the entry file the sixth field is `"not_before": {"height": N, "block": "<64 hex characters>"}`. An entry that names no block leaves the key out. It is never `null`.

## 2. Entry id

```
id = SHA-256( "fettwise/entry/v0.2" 0x00
            | nonce
            | content_fp
            | 0x00                      if prev is absent
              0x01 | prev               if prev is present
            | count(built_on) as 4 bytes, big-endian
            | built_on[0] | built_on[1] | ...
            | pubkey
            | 0x01 | height as 4 bytes, big-endian | block hash     only if a not-before block is named
            )
```

Every field has a fixed size, so there is one way to write an entry and one way to read it.

Nothing is added when no block is named. Every entry signed before this field existed keeps its id, and the two real stamps in this repository still check. An entry with a block and an entry without one can never hash the same bytes: the count says where `built_on` ends, so the two differ in length by exactly 37 bytes. A checker from before this field refuses an entry that carries it; it does not misread it.

## 3. Signature

The author signs the 32-byte id with Schnorr on secp256k1 as defined in BIP-340. The signature is 64 bytes. One id can have many valid signatures, so the **exact** signature is stored with the entry.

## 4. Stamp

```
stamp file   = "fettwise/stamp/v0.2" 0x00 | id | signature        (116 bytes)
stamp digest = SHA-256(stamp file)
```

Making the stamp digest needs the private key, because it needs the signature. The signer writes the stamp file and stops. **The signer never contacts anything.** Stamping is a separate tool that holds no key (section 5).

An entry's date is the anchor of its own stamp digest. A different signature of the same id has a different digest and gets no date from the first one.

## 5. Stamping and the proof

Stamping needs no key. Anyone who has a stamp file, or only its digest, can stamp it. `stamper.py` does three things, each a separate run.

1. **stamp.** It makes `commitment = SHA-256(stamp digest | 16 random bytes)` and sends the commitment to OpenTimestamps calendar servers. At least two must take it, or nothing is written. Each answers with a path from the commitment to a value it promises to put in a Bitcoin transaction. The paths are saved as one standard OpenTimestamps file, `proofs/<stamp digest>.ots`. The commitment is the only value a calendar sees.
2. **upgrade.** Later it asks those calendars for the rest of each path, from their value to the merkle root of a Bitcoin block. It asks only the calendars it was told to use, whatever a proof file names.
3. **headers.** It fetches the 80-byte header of each block a proof names into `bitcoin-headers.json`, from two or more block explorers that must send the same bytes. With each header it fetches what shows the block's height (below), and checks it before anything is written. A header from a Bitcoin node can be added by hand instead, with the same two things that show its height.

The proof is the standard format. The OpenTimestamps client reads it against the stamp file: `ots verify -f <digest>.stamp <digest>.ots`.

**What the checker takes as a date.** An entry's anchor is the lowest block height N for which all of this holds:

- the proof file's digest is the entry's own stamp digest, which the checker recomputes from the id and the exact signature;
- replaying the proof from that digest, through append, prepend and SHA-256 steps only, arrives at a 32-byte value that the proof marks as the merkle root of block N;
- the header on file for N carries exactly that merkle root;
- that header states a target at or below 2^180, and its double SHA-256 meets the target it states;
- that header is shown to be a block of height N (below).

Anything less is no date: a proof still waiting at the calendars, a proof that names a block with no header on file, a header with nothing that shows its height, a path through any other hash. A header on file that contradicts a proof, or that is filed under a height its block does not state, makes that proof file bad and the run fail.

**The height of a block.** An 80-byte header does not state its own height. So a height written next to a header, in a proof or in `bitcoin-headers.json`, is only a label, and a label can be changed. Since block 227931 the first transaction of every Bitcoin block states the block's height (BIP 34), and the header commits to that transaction through its merkle root. The headers file therefore carries, for each header, under `heights`:

```
"heights": { "<N>": { "coinbase": "<the block's first transaction, without witness data, as hex>",
                      "branch":   ["<32-byte hash>", ...] } }
```

`branch` is the list of hashes beside the transaction's path up to the merkle root, lowest first, in the byte order the block uses. The checker uses a header at height N only if all of this holds:

- N is 227931 or higher;
- the transaction has one input, and that input spends nothing (32 zero bytes, then `ffffffff`). Only a block's first transaction has that form, and no hash of two hashes can pass for it, so a node inside the tree cannot stand in for the transaction;
- the input's script begins with N, written the one way BIP 34 allows;
- double SHA-256 of the transaction, hashed with each hash of the branch in turn, always as the left side, is exactly the header's merkle root.

A header that fails this is not used at that height. Nothing is dated by it and no not-before block is confirmed by it. A header with nothing that shows its height is left out the same way, without failing the run. The tools never write such a header, and every header on file that does not show its height is dropped the next time the tools write the file, so it cannot hold the place of the real block.

**What the height rule does not do.** A different block that shows the same height passes it: a real block that lost its place in the chain, or a forged one with real work. If such a block is on file first, it keeps the place. The tools do not replace a header, so a fetch of an entry dated by the other block stops with nothing written, and the copy has to be put right by hand. And the bound of 227931 is on the height a header is filed under, not on the age of the block. For an older block the only thing in the way is the work floor, so the two numbers depend on each other: the floor must not be lowered without checking this again.

**What the checker does not show.** That the header is in Bitcoin's chain. It prints the hash of every block it used; compare each with a Bitcoin node. A forged header would still need real work at or above the floor. Whoever does that work chooses the height the forged block states, as a miner does, so the height rule adds nothing against such a header. A real block that lost its place in the chain states its height truthfully and passes too.

**What the ledger depends on, once a proof is upgraded.** SHA-256 and the Bitcoin block. The calendars are a way in, and any calendar will do (`--calendar`). The explorers are a convenience, and any Bitcoin node will do.

### The not-before block

The author picks a Bitcoin block that already exists and signs its height and hash as part of the entry. The signer reads the block from `bitcoin-headers.json` and contacts nothing; `stamper.py headers --height N` puts the header there first, under the same two-explorer rule. `stamper.py headers` also fetches every block that an entry in the ledger names.

**What the checker takes as "not before".** For an entry that names block A, the checker looks up the header on file at A's height and reports one of four things:

- **confirmed.** The header meets the work and height rules above and its hash is exactly the hash the entry signed. Printed as "signed after Bitcoin block A", and A's hash is listed with the other blocks used.
- **unconfirmed.** The header on file at that height is another block.
- **unchecked.** There is no header on file at that height, or the one there fails the work rules or does not show that height.
- **simulated.** A test ledger (section 8): the height is taken as written and never called Bitcoin.

**What it shows.** The id contains the block's hash, and the hash of a block cannot be known before the block is found. So the id, and the signature over it, were made after block A existed. The limit is the same as for an anchor: the checker does not show that the header is in Bitcoin's chain.

**What it does not show.** When the content was written: content can be older than the signature. That the block was new when it was signed: an author can name any old block, and an older block only makes the claim weaker. Who held the key.

**A block that leaves the chain.** If the named block is later replaced at its height, a copy that holds the new header reports "unconfirmed". Name a block that is several blocks deep.

## 6. Sealed entry

The same entry, kept private. Only its stamp digest (and later its anchor) is public. To reveal, the author publishes the entry and signature; anyone recomputes the stamp digest and finds the original anchor.

## 7. Retiring a key

A key is retired by an anchored entry, signed by that key, whose content is this public statement:

```
"fettwise/retire/v0.2" 0x00 | pubkey
```

The checker recognises it by its fingerprint. Entries of that key anchored after the retirement do not count.

## 8. What the checker decides

For each entry file in `ledger/entries/`:

1. **Shape.** Exactly the keys `v, nonce, content_fp, prev, built_on, pubkey, id, sig`, and optionally `not_before`, an object with exactly the keys `height` and `block`; lowercase hex; right sizes; no key twice.
2. **Id.** Recomputed from the fields; must match.
3. **Signature.** Must verify against `pubkey`.
4. **Anchor.** Looked up by the entry's own stamp digest, under the rules of section 5. No anchor means no date.
5. **Built on.** If the entry is anchored, each built-on entry that is shown must be anchored no later. Later, or not anchored, makes the entry invalid. Same height is flagged (open gap 20).
6. **Chain.** `prev` must be an entry of the same key and not anchored later. A `prev` that is not shown is flagged as a chain gap. Two entries by one key after the same `prev` are flagged as a fork.
7. **Retirement.** As in section 7.
8. **Priority.** Among entries that count, the earliest anchor of a content fingerprint is first. Same height is reported as a tie (open gap 20).
9. **Not before.** If the entry names a block, is anchored, and the block is confirmed (or the ledger is simulated), the anchor must be a later block than the one it names. An anchor at that height or lower makes the entry invalid. An entry whose block is not confirmed keeps its date and loses only the "signed after" line.

Anchors come from `ledger/proofs/` (section 5). A test ledger may instead carry `ledger/anchors.test.json`, which holds **simulated heights**, not Bitcoin. A ledger never has both: the checker refuses it. The checker prints where the anchors came from on every run.

## 9. Choices made in this build that the paper leaves open

These were needed to make it run. Each is for review, none is decided.

| Choice | Why | Alternative |
| --- | --- | --- |
| Fixed-size binary encoding for the id | One way to write an entry; no JSON escaping rules inside the core; no dependence on Nostr's format | Make the entry a Nostr event (NIP-01) and use its id |
| A version label inside the id and the stamp | An entry can never be read as a stamp or as another version | Hash the bare fields, as the paper's wording says |
| Retirement as a fixed public statement in the content | Adds no sixth field | A type field |
| `built_on` may be empty | A first spark builds on nothing | Require a named root entry |
| Same-block order is flagged, not rejected | Two honest stamps made minutes apart often land in one block | Reject, or define a tie window (gap 20) |
| A calendar sees a salted commitment, not the stamp digest | It cannot match what it holds to a stamp digest that is public; this is what the OpenTimestamps client does | Send the stamp digest itself |
| Only append, prepend and SHA-256 steps are followed in a proof | The date then rests on SHA-256 alone | Follow every step OpenTimestamps defines (SHA-1, RIPEMD-160, Keccak) |
| A work floor for block headers: target at or below 2^180 | A header mined cheaply at a made-up low difficulty cannot pass. The floor is about 8 times less work than block 979155 needed | Carry a chain of headers, or ask a Bitcoin node |
| Block headers are read from a file | The checker stays offline and needs nothing installed | The checker talks to a Bitcoin node |
| A header is used at a height only when the block's first transaction states that height | A header does not state its height, so the height was a label: a real stamp could be filed under an earlier block, an entry could claim it was signed after a block that does not exist, and one wrong header could hold a height's place (found by the break attempt of December 7, 2026). The first transaction is Bitcoin's own statement of the height, and it checks offline | Carry every header from a known block up to the one used; or ask a Bitcoin node |
| A header that does not show its height is left out, not an error. A `heights` item that is not well formed fails the whole file, as a header that is not well formed does | One such header in a file must not cost the other entries their dates | Refuse the whole file |
| One good answer shows a height; two explorers must still agree on the header | What shows the height is checked against the header, so a wrong answer cannot pass. Which header is at a height in Bitcoin's chain cannot be checked offline | Two explorers must agree on both |
| Two block explorers must send the same header | One explorer cannot make up a block. The checker still checks the merkle root and the work | Take headers from a Bitcoin node only |
| At least two calendars must take a stamp | One calendar going away does not lose the stamp | One, or all four |
| The earliest verified block is the date | A proof can reach several blocks through several calendars | The latest, or require all to agree |
| A host is a folder of files at fixed names, served by any web server | No host software to trust or keep running. A member's copy is laid out the same way, so it can be the next host | A host API |
| Content is named by its fingerprint | The name needs no trust and no index | The author's file name |
| Fetch takes block headers from the host and checks them | One place to ask. A header is checked against the proof, or against the block hash the entry signed, and the work floor wherever it came from | The member asks block explorers or a Bitcoin node |
| A file in a copy is never replaced, except a waiting proof by a dated one | A host cannot swap in another signature or take a date away | Merge proofs; keep every signature of an id |
| The not-before block is an optional sixth field, added to the id only when it is there | Every entry already signed keeps its id. An older checker refuses the new field instead of misreading it | A new version label; a field every entry must have |
| The entry signs the block's height and its hash | The hash is the part that cannot be known early. The height tells the checker which header to compare it with | Sign the hash alone and search the headers on file |
| The not-before time rule runs only on a confirmed block | A claim that cannot be checked proves nothing, and costs the entry nothing | Apply the rule to the heights as written; or make an unconfirmed block invalid |
| The signer reads the block from the headers file | The signer still never contacts anything | The signer asks a block explorer |
| One not-before block per entry | One block already bounds the signature | Several blocks, or a block and a second source |

## 10. Not in this build

Checking that a block header is in Bitcoin's chain (it needs a node or a chain of headers). Stamping many entries under one commitment. Running a calendar. Linking two keys with one entry signed by both, and retiring a key through a linked key: the paper does not yet say what is stamped when an entry has two signatures. Credit, half-life and step-back discount. Marking late reveals. Limited device keys. Encryption. Running a host as a service, finding entries on a host and listing what it has (section 11 covers publishing one entry and fetching it back). Nostr export.

## 11. Hosts and member copies

A host is a web address that serves files. It holds no key and decides nothing. `host.py` does the two things a host and a member need, and both go through the same checks.

**The layout**, under a folder or a web address:

```
entries/<entry id>.json
proofs/<stamp digest>.ots
bitcoin-headers.json
content/<content fingerprint>
```

This is a ledger folder (section 8) plus `content/`. The checker reads it unchanged. Every name is computed from the entry, so a member who knows an entry id can find the rest. There is no index and no listing.

1. **publish.** Copies one entry, its proof, the block headers the proof arrives at, the header of the block the entry names as its not-before (if it names one) and, if given, its content from the author's ledger into a folder with this layout. Any static web server can serve that folder.
2. **fetch.** Gets one entry from a host into the member's own folder, with the same layout.

**What is checked before a file is written**, in both directions:

- the entry is the one asked for, its id matches its fields, and its signature holds;
- the proof's digest is the entry's own stamp digest;
- each block header carries the merkle root the proof arrives at and meets the work and height rules of section 5. A header that does not is left behind, and the entry has no date from that block;
- the header of a not-before block is exactly the block the entry signed (its hash is the hash inside the entry) and meets the same work and height rules. A header that does not is left behind, and the copy reports that block as unchecked;
- what shows a header's height travels with the header, inside `bitcoin-headers.json`;
- the content's SHA-256 is the entry's `content_fp`.

If the entry, a proof that was sent, or content that was asked for fails, nothing is written.

**What is never replaced.** A file already in the folder stays. The one exception: a proof still waiting at the calendars is replaced by one that arrives at a checked block. The headers file is not such a file: headers are added to it, and one that does not show its height is dropped from it (section 5). So a second signature of the same id cannot take the place of the first in a copy, and a host cannot take a date away.

**What a member's copy depends on.** The files in it and `checker.py`. It checks with the host gone, and it can be served as a host as it is.

**What a host can still do.** Refuse to serve. Serve an entry without its proof, its headers or its content. Serve an old waiting proof to a member who has none. It cannot make a wrong file check.

**What this does not cover.** Finding entries: a member must know the id. Listing what a host has. Many hosts, and which to ask. Sealed entries, which are not published. Who may publish to a host. The date is still the checker's to give, with the limit in section 5: the header is not shown to be in Bitcoin's chain.
