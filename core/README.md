# The core in one file

`core.py` checks one entry: the id matches the fields, and the key signed the id. It is 218 lines of Python and needs nothing installed.

It is a draft. It is not part of the signed release in `v0.2/`, and nothing in `v0.2/` is changed by it.

## Why it is here

`v0.2/checker.py` is 1,107 lines and does four jobs: it checks an entry, checks a date against Bitcoin, applies the ledger rules and prints a report. The part that says "this key signed this fingerprint" is about 230 of those lines. `core.py` is that part alone, so it can be read in one sitting.

Every check in it is cut out of `checker.py` (`parse_entry`, `verify_entry`). The signature code is the same code, not a second version.

## What it does not do

- It gives no date. A date needs the proof and the Bitcoin block headers, which `checker.py` checks.
- It applies no ledger rule: no retirement, no priority, no built-on time rule.
- It opens no connection and reads no folder. One entry file in, one verdict out.

## Run it

From the top folder of a clone:

```
python3 core/core.py ledger/entries/4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe.json
python3 core/core.py ledger/entries/4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe.json ledger/content/f94320b024809b24212b9cec5d3841fb787eee6fb54f0966706c95d6459786bf
```

The first line checks the first entry. The second also checks that the release file is the file the entry names.

## How it is tested

```
python3 -m unittest core.test_core -v
```

Standard library only. The test runs `core.py` and `checker.py` on the same input and fails on any difference in the verdict:

- the official BIP-340 signature vectors in `v0.2/tests/vectors/`;
- the four entry files in this repository;
- every one-character change to every hex field of those entries;
- broken shapes: a missing or extra key, a wrong type, a wrong version, a repeated link, a wrong not-before block, a field taken from another entry, random objects;
- broken files: a duplicate key, a byte-order mark, a file over the size limit, a link, a folder.

A different verdict on any input is a break in one of the two. Report it as `BREAKS.md` says.
