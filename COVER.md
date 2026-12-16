# The file cover

A cover is the first lines of the file an entry fingerprints. It says what the record is about, who was asked to sign it, what it builds on and which files are its evidence.

**It is built on FLP. It is not part of FLP.** It adds no field to the entry and changes no rule in `v0.2/`. A file with no cover is still a valid entry.

**Status.** Draft 0.1, December 16, 2026. It is not frozen, no person has filled one in by hand, and no cryptographer has reviewed it. The reader described here and its tests are not in this repository yet (see "How it was tested").

## Why it is in the file

An entry carries no words. It says one thing: this key signed this fingerprint, after these entries, no later than this block (`v0.2/SPEC.md`). Everything else a record needs goes inside the signed file, never in the entry.

- **The fingerprint covers the cover.** Every key that signs the file signs each cover line. Change one character and it is another file.
- **The entry stays small.** The entry check never learns what a subject, a role or a template is. The cover can move to a new version without touching FLP.
- **Each layer answers one question.**

| Layer | The question it answers | Who decides |
| --- | --- | --- |
| Entry (FLP) | Did this key sign this fingerprint, after these entries, no later than this block? | `SPEC.md` and the checker |
| File cover (this page) | What is the record about, who was asked to sign, what does it build on, which files are its evidence? | The author, inside the signed file |
| Readings | Who was first inside one block, what a signature is worth, how credit splits | Each host or reader, labelled as theirs |

For work that is not text (a photo, a PDF, a dataset), sign a small text file with a cover that lists the work by its SHA-256 in an `Evidence` line. Then every entry leads to words a person can read.

## The cover

Plain UTF-8 text at the very start of the file. One `Name: value` per line. The cover ends at the first empty line, or at the end of the file. The body follows in any shape.

```
FLP-Cover: 0.1
Title: Job promise: fence repair
Type: job-promise 11d95543b2a86d39d2db8436e01414873920d3934d8162a4a3e66e0ead94bd29
Subject: address: 12 Test Street Unit 4
By: ef87b965e9c7f4a65f78ee49e7dc67ec2207a772c8b906a709ced14edd208c0e
Signer: 548d7e8eae62ab1d83dfec76ad61cfdf361ef9bcb938aec8aac96eac407d2416 customer
Builds-on: 16fbf0b7d6e567413c84d6e1e3461c42586b15e7480622be4241dbf046e6b7f9 the price and the scope
Salt: ef7bf297a1feecab848d2f61ed9c47d4

Price: 400
Scope: replace six pickets
Start: Monday
```

This is the job promise from the worked example below. Its keys are throwaway test keys.

| Line | How many | Value | What a reader checks |
| --- | --- | --- | --- |
| `FLP-Cover: 0.1` | First line, exactly | The cover's version | A file without it has no cover and is not read |
| `Title` | One | Any one line | It is there |
| `By` | One | Public key of the first signer | An entry by that key fingerprints this file |
| `Type` | None or one | A name, or a name and the id of the template's own entry | The template id is among the links the first entry signed |
| `Subject` | Any | `kind:value`, such as `serial:`, `address:`, `vin:`, `key:`. Or `sha256:` and a fingerprint, to keep it from a casual reader | Rewritten to one spelling, so one search finds it |
| `Signer` | Any | Public key of another key asked to sign, then a role | Together; asked, not signed; or not linked |
| `Builds-on` | Any | An entry id, then a few words on what was taken from it | The ids are exactly the links the first entry signed |
| `Replaces` | None or one | The entry id of the earlier edition | It is a link the first entry signed |
| `Evidence` | Any | A SHA-256, then a file name | A file that is shown hashes to it |
| `Deadline` | None or one | `block` and a Bitcoin block height | Met when the first entry's anchor is at or before it |
| `Expires` | None or one | `block` and a Bitcoin block height | In force or expired at a block the reader is given |
| `Salt` | None or one | At least 16 random bytes as hex | Its shape. It belongs on every file kept private or sealed (rule 4) |
| `Written`, `Status` | None or one each | Any one line | Not checked |
| Any other name | Any | Any one line | Kept, and reported as "not read" |

The exact shapes:

- **A line.** A name in letters, digits and hyphens, then a colon and one space, then a value. The value cannot be empty.
- **Keys, ids and fingerprints.** 32 bytes as 64 lowercase hex characters.
- **A height.** The word `block`, a space, and a whole number in plain digits with no leading zero, at most 4294967295.
- **A `Type` name.** Letters, digits and hyphens, with no space.
- **Sizes.** A cover is at most 65,536 bytes and a line at most 2,048 bytes. A cover names at most 256 entry ids, which is all one entry can sign.

## The rules

1. **The first signer builds on exactly the ids the cover names.** Those are every `Builds-on` id, the template id in `Type`, and the `Replaces` id. A link in the file that was not signed, or signed and not in the file, reads "links differ".
2. **A co-signer builds on the first entry alone.** A co-sign is a second entry for the same file, by a key the cover names in a `Signer` line, whose only link is the first signer's entry.
3. **The first entry is stamped no later than its co-signs.** This is the checker's own rule for links (`SPEC.md`, section 8, rule 5): a co-sign with a date, built on a first entry with none or a later one, is invalid. The same block passes and is flagged "order undefined".
4. **A file kept private or sealed has a `Salt` line.** Without it, a file written on a known template can be read back from its public fingerprint by trying each likely value (`BREAKS.md`, A4).
5. **Time in a cover is a Bitcoin block height.** That is the only clock FLP has. A tool may show a calendar time beside it.
6. **A reader reports only what it can check.** It never says a claim in the body is true.

Edge cases, each decided:

7. An entry the checker calls invalid never reads as a signature or as a copy.
8. A signature stamped after its key was retired reads "does not count" (`SPEC.md`, section 7).
9. If the first signer signs the same file twice, a co-sign built on either entry reads "together", and the file is flagged "this key signed this file more than once".
10. An entry id is named once across `Type`, `Builds-on` and `Replaces`. A key is named once across `By` and `Signer`, so the first signer cannot also be a `Signer`.
11. A cover line with a control character (a tab is one), a line or paragraph separator, or a direction-control character is refused. A viewer could show such a line differently from what the reader read.
12. CRLF line ends and a byte-order mark are refused by name. A first line that starts `FLP-Cover:` with any other version reads "other version", never "no cover".
13. `Expires` is in force through its own block. `Evidence` takes a file name, never a path, a name that starts with a dot or a link out of the folder.
14. In a `Subject`, spaces, hyphens and underscores are one separator, and case is ignored.

## What a reader reports

A reader takes one file and a ledger folder. It finds the entries whose fingerprint is the SHA-256 of that exact file and compares them with the cover.

For the key in `By`:

| Reading | Meaning |
| --- | --- |
| signed | That key has an entry for this file, built on exactly the ids the cover names |
| not signed | No entry by that key for this exact file is shown. A sealed entry reads this way until it is revealed |
| links differ | That key signed this file with other links. The reader lists the ids not signed and the ids not in the file |
| does not count | The entry was stamped after the key was retired |
| invalid entry | The checker calls the entry invalid |

For each key in a `Signer` line:

| Reading | Meaning |
| --- | --- |
| together | That key has an entry for this file, built on the first entry alone |
| asked, not signed | That key has no entry for this file |
| not linked | That key signed this file, and its entry is not built on the first entry alone: no link, extra links, or a link to someone else's entry |
| does not count | The co-sign was stamped after the key was retired |
| invalid entry | The checker calls the co-sign invalid |

"asked, not signed" is not a fault. It says how far the record has been signed.

- **copy.** Any other key that signed this exact file and is not named in it. A copy is not a fault either.
- **Evidence.** "checks" when a file of that name is shown and hashes to the line, "swapped" when it hashes to something else, "not shown" when it is not there.
- **Deadline.** "met" when the first entry reads "signed" and its anchor is at or before the block, "missed" when it is later, "no date" otherwise.
- **Expires.** "in force" or "expired" at the block the reader is given, "not asked" when it is given none.
- **The cover itself.** "no cover" when the first line is not there, "other version" (rule 12), or "bad cover" with the line that broke a rule.

Dates and validity come from the checker's report on the ledger folder. Without that report a reader shows no date and says the ledger rules were not checked.

## Subjects

A `Subject` line lets two keys that never met write about the same thing and be found by one search. A reader rewrites each subject to one spelling: lowercase, with every run of spaces, hyphens and underscores as one hyphen. The file keeps what its author typed.

```
Subject: Meter:  MX 77-01
Subject: meter:mx-77-01
Subject: METER: mx_77_01
```

All three are the subject `meter:mx-77-01`. A cover that lists the same subject twice after rewriting is refused.

The kinds are not a fixed list yet. `serial:` and `sn:` are two different kinds, so they split one search (see "What it does not show").

## Record shapes

Seven shapes of record come out of the same few lines. None needs its own kind of entry.

| Shape | Cover lines that make it | Entries |
| --- | --- | --- |
| Single-signer report (a quote, a meter reading) | `Type`, `Subject`, `Evidence` | One |
| Open rule, terms or format | The rule is itself an entry. Each adopter names its id in `Type` or `Builds-on` | One per adopter |
| Multi-party attestation (a job promise) | `Signer` lines | The first entry, then one co-sign per named key |
| Authorship lineage | `Builds-on` with what was taken. `Replaces` for a new edition | One per version |
| Follow-up chain (a report, then each response) | `Builds-on` the record before, from any key | One per response |
| Custody or history chain | `Subject`, `Builds-on` the last handover, `Signer` for the receiver | A handover and its co-sign |
| Sealed priority proof (a sealed bid) | `Salt`, on a sealed entry revealed later | One |

A verifier's statement about a key is a single-signer report: `Type: attestation`, `Subject: key:` and the key, `Builds-on` the entry it checked, and `Expires`. When it expires, nothing in any entry changes.

## A worked example

A contractor and a customer record one job in three files: a quote, a job promise and a job-done receipt with one photo. Each names a template by its entry id.

**The keys are throwaway test keys and the block heights are simulated** (`anchors.test.json`, `SPEC.md` section 8). Nothing here was stamped, and no real job was done.

The job promise is the cover shown above. The contractor signs it first, built on the quote and the template. Read then:

```
signed             by ef87b965…, block 900012
asked, not signed  548d7e8e… (customer)
This reads the cover and the entries. It says nothing about whether the body is true.
```

The customer signs the same file, built on the contractor's entry alone. Read again:

```
signed             by ef87b965…, block 900012
together           548d7e8e… (customer), block 900013
This reads the cover and the entries. It says nothing about whether the body is true.
```

The receipt, with its photo in the folder:

```
signed             by ef87b965…, block 900020
together           548d7e8e… (customer), block 900021
evidence           fence-after.jpg: checks
This reads the cover and the entries. It says nothing about whether the body is true.
```

The quote carries `Expires: block 900900`. Read at block 900900 and at block 900901:

```
signed             by ef87b965…, block 900010
expires            block 900900: in force
This reads the cover and the entries. It says nothing about whether the body is true.
```

```
signed             by ef87b965…, block 900010
expires            block 900900: expired
This reads the cover and the entries. It says nothing about whether the body is true.
```

The quote's entry is the same in both. Expiry is a reading of the cover.

From the receipt, `Builds-on` leads back to the promise and then to the quote, using only the files and the ledger folder.

## What it does not show

The cover makes a record readable and comparable. It does not make a claim true.

1. **That the body is true.** Anyone can sign a tidy cover about a subject they never saw. The cover checks form.
2. **Who a key is.** A public key is not a person. That link is a verifier's statement, and how far to trust a verifier is a reading.
3. **That a signature will stand.** A signer can stamp a retirement early, keep it sealed and show it later. Their co-sign then reads "does not count" (`BREAKS.md`, A6).
4. **That a hidden subject stays hidden.** `sha256:` keeps a subject from a casual reader. Anyone with a list of addresses or serial numbers can try each one.
5. **A co-sign apart from a follow-up, from the entries alone.** Both are an entry with one link. Only the file tells them apart.
6. **That an item was handed over once.** One holder can hand the same item to two receivers, and both records are valid. A reader can see two records built on one handover. Nothing stops it.
7. **Order inside one block.** Two entries in one block are a tie (gap 20). A finer order is a host's rule, labelled as the host's.
8. **One list of subject kinds.** Until a short list is stated, two strangers cannot rely on writing the same kind.
9. **Anything in the body.** Only cover lines are read. Comparing a `Price` across two records needs a field rule for the body.
10. **That a lost file can be recovered.** With a `Salt` line, nobody can rebuild a lost file from its fingerprint, the author included.

Not designed yet: how a private file reaches one key, a signer that runs on a phone, and a signer that refuses to reveal a sealed entry before its anchor.

## How it was tested

A draft reader, `cover.py` (about 500 lines, standard library and `core/core.py`), was run against this repository at commit `11bc694`, with this repository's own `signer.py` and `checker.py`.

- **360 tests pass.** 228 of them sign one record every way (6 states of the first signer, 9 behaviours of a co-signer, with and without links and a template) and compare each reading with an oracle written apart from the reader, and with the checker.
- **The seven shapes** run as real chains, with up to 25 adopters, 20 co-signers and 30 editions.
- **70 covers that must be refused are refused**, and every one-byte change of a signed file reads as not signed.
- **About 4,700 generated cases**: random bytes, damaged covers, write then read, random mixes of up to 5 co-signers, signing order.
- **56 of 56 deliberate breaks of the reader were caught.** Each changed one rule. 52 failed the tests at once. 4 passed, and a test was added for each.

What this does not show: it ran in one sandbox with throwaway keys and simulated heights, and nothing was stamped. It was not run on two machines or against Bitcoin. Passing tests show the reader does what this page says, not that the design is sound.

**The reader and its tests are not in this repository yet.** Until they are, nothing on this page can be checked from a clone.

## Report a problem

As `BREAKS.md` says: open an issue. A cover that reads as signed and should not, or a line a viewer shows differently from what a reader read, is the best report.
