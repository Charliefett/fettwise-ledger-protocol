# The core in two files

`core.py` checks one entry: the id matches the fields, and the key signed the id. It is 218 lines of Python.

`date.py` checks one date: the proof leads from the entry's stamp digest to a Bitcoin block, and the block header on file carries the work and the height. It is 483 lines of Python.

Neither needs anything installed, and neither reads the other. They meet at one value, the stamp digest: `core.py` prints it for an entry, and `date.py` prints it for a proof. If the two lines match, the date is the date of that exact signature.

Both are drafts. They are not part of the signed release in `v0.2/`, and nothing in `v0.2/` is changed by them.

## Why they are here

`v0.2/checker.py` is 1,107 lines and does four jobs: it checks an entry, checks a date against Bitcoin, applies the ledger rules and prints a report. `core.py` is the first job alone and `date.py` is the second, so each can be read in one sitting.

Every check in them is cut out of `checker.py`. In `date.py`, sixteen functions are the checker's own text, character for character, and the test fails if one of them drifts.

## What they do not do

- `core.py` gives no date.
- `date.py` checks no signature. It dates a digest and does not know whose it is.
- `date.py` does not show that a block header is in Bitcoin's chain. It prints the block hash: compare it with a Bitcoin node. A header with real work outside the chain can state any height its miner chose.
- Neither applies a ledger rule: no retirement, no priority, no built-on time rule.
- Neither opens a connection or reads a folder.

## Run them

From the top folder of a clone:

```
python3 core/core.py ledger/entries/4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe.json
python3 core/core.py ledger/entries/4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe.json ledger/content/f94320b024809b24212b9cec5d3841fb787eee6fb54f0966706c95d6459786bf
python3 core/date.py ledger/proofs/df2068545f3d75364526e2c24a736a4d071a7356ce4bd5ed7f5a09eab1bf131d.ots ledger/bitcoin-headers.json
```

The first line checks the first entry and prints its stamp digest. The second also checks that the release file is the file the entry names. The third dates that stamp digest: no later than Bitcoin block 979414.

## How they are tested

```
python3 -m unittest core.test_core core.test_date -v
```

Standard library only. Each test runs its file and `checker.py` on the same input and fails on any difference in the verdict.

`test_core.py`:

- the official BIP-340 signature vectors in `v0.2/tests/vectors/`;
- the four entry files in this repository;
- every one-character change to every hex field of those entries;
- broken shapes: a missing or extra key, a wrong type, a wrong version, a repeated link, a wrong not-before block, a field taken from another entry, random objects;
- broken files: a duplicate key, a byte-order mark, a file over the size limit, a link, a folder.

`test_date.py`:

- the five real proof files in this repository, against the real Bitcoin block headers on file;
- every one-byte change and every cut of those proofs;
- one-character changes to the headers file: every character of the first entry's block, and a spread of the others;
- broken headers files: a missing or extra key, a wrong type, a height written another way, one block's header filed under another height, a duplicate key, a file over the size limit;
- 1,500 made-up proof trees into made-up blocks, and each with a byte changed. For these the work floor is moved in both files alike, only for the length of the test;
- the header and height checks on their own, on every byte of a real header and a real first transaction.

It also checks three things that must hold whatever the two files agree on: a changed proof or headers file never gives an earlier date, a changed block gives no date, and a proof with a changed digest gives no date.

A different verdict on any input is a break in one of the two. Report it as `BREAKS.md` says.
