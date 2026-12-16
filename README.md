# Fettwise Ledger Protocol

The Fettwise Ledger Protocol records four facts about a contribution: who said it, exactly what was said, when, and what it was built on. The author signs it with a key they hold, and Bitcoin's clock dates it.

**Status.** Review release 0.2-review-1, December 9, 2026. It is not frozen and it has not been reviewed by a cryptographer. It is open for anyone to break.

## What is here

| Path | What it is |
| --- | --- |
| `v0.2/` | The release: the rules (`SPEC.md`), the tools (`signer.py`, `stamper.py`, `checker.py`, `host.py`), the tests and the papers (`papers/`). Byte for byte the contents of the signed release file. |
| `ledger/` | The first entry on the Peer-to-Peer Idea Ledger, laid out the way a host serves it: the entry, its proof, the Bitcoin block headers the proof uses, and the release file under its fingerprint. |
| `BREAKS.md` | The attacks that still work, the gaps that are open, the attacks that were tried and held, and how to report a new one. |
| `ENTRIES.md` | How to add your own entry to this host, by pull request. |
| `HOSTS.md` | The hosts that serve a ledger folder, and how to list yours. |
| `COVER.md` | A draft, built on FLP and not part of it: a cover at the top of the signed file that says what a record is about, who was asked to sign it, what it builds on and which files are its evidence. It adds no field to the entry. The reader it describes is not in this repository yet. |
| `tools/` | The check that runs on a pull request that adds an entry. It is not part of the signed release. |
| `core/` | A draft: two parts of the checker, each cut out into one file. `core.py` (218 lines) says "this key signed this fingerprint". `date.py` (483 lines) says "this was in the world no later than this Bitcoin block". Each has a test that it gives the same verdict as the checker. It is not part of the signed release. |
| `LICENSE` | MIT, for the code and `SPEC.md`. The papers are under CC BY 4.0 (`v0.2/papers/LICENSE.md`). |

Where to start reading:

- `v0.2/papers/cryptographers.md`: the construction, for review.
- `v0.2/SPEC.md`: the construction as built, byte for byte.
- `v0.2/papers/core-paper.md`: the whole design and the reasons for it.
- `v0.2/papers/known-gaps.md`: what is still open.
- `v0.2/papers/prior-work.md`: what this builds on and what is new.

## The first entry

| | |
| --- | --- |
| Entry id | `4d4328d9711ec4e8f3ef6316933a4594b9839f630b7b976592a016601b2d0fbe` |
| Author's public key | `b8a7bc9481f73e695d47f53bac99286341b10288bce4faa8f70f60500e125368` |
| Content fingerprint (SHA-256 of the release file) | `f94320b024809b24212b9cec5d3841fb787eee6fb54f0966706c95d6459786bf` |
| Signed after | Bitcoin block 979410, 2026-12-09 10:58:51 UTC |
| No later than | Bitcoin block 979414, 2026-12-09 11:31:31 UTC |

The content of the first entry is the release itself. The file carries the checker that checks it.

## Check it yourself

Checking needs Python 3 and nothing else. From a clone, with no network:

```
git clone https://github.com/Charliefett/fettwise-ledger-protocol
cd fettwise-ledger-protocol
shasum -a 256 ledger/content/f94320b024809b24212b9cec5d3841fb787eee6fb54f0966706c95d6459786bf
python3 v0.2/checker.py ledger ledger
```

The first command should print the content fingerprint above. The checker should report the entry as `ok`, `anchor 979414`, `signed after Bitcoin block 979410`, and print the hash of every block it used, to compare with a Bitcoin node.

To confirm that `v0.2/` in this repository is the signed file and nothing else:

```
mkdir /tmp/flp && tar -xf ledger/content/f94320b024809b24212b9cec5d3841fb787eee6fb54f0966706c95d6459786bf -C /tmp/flp
diff -r /tmp/flp/fettwise-box-0.2-review-1/v0.2 v0.2
```

On a fresh clone, no output means they match. Once `host.py` or `signer.py` has run, most Pythons leave a cache folder behind and the command prints `Only in v0.2: __pycache__`. Apple's own Python on a Mac does not. After the steps in `ENTRIES.md` it also lists `.venv`, `me`, `myledger` and your own files. Lines that start `Only in v0.2` and name those are yours. Any other line is a real difference (`BREAKS.md`, T6).

The same entry is served by a host at https://www.fettventures.com/ledger. That page has five commands that fetch the entry from the host into your own copy and check it there. A changed copy fails the check, and any copy that passes is as good as any other.

## Break it

This release exists to be attacked. `BREAKS.md` lists what is already known to work against it, so nobody spends time finding the same thing twice.

```
cd v0.2
python3 -m unittest tests.test_break -v       # the break attempt, kept as tests; needs nothing installed
python3 -m pip install coincurve opentimestamps   # for the rest of the tests, in a virtual environment (ENTRIES.md)
python3 -m unittest discover -s tests -v
```

If you find a break, a wrong claim in a paper, or prior work that already does this, open an issue. A failing test is the best report.

## Add an entry

This repository takes entries from anyone, by pull request: the entry and its proof, not the content. `ENTRIES.md` has the steps. To serve your own folder instead, see `HOSTS.md`.

## What this does not show

- That the construction is sound. The tests show the code does what `SPEC.md` says.
- That a block header is in Bitcoin's chain. The checker prints each block hash to compare with a Bitcoin node.
- That the rules will not change. Nothing is frozen by this release.
- That the author's key is safe. It is a review key, and it will be retired when the core is frozen.

## About this repository

- `v0.2/` is the signed release file, so it is not edited here. Some lines in it describe the day it was signed. `v0.2/RELEASE.md` says the repository is private: that is the working repository the file was built from, and its `git archive` rebuild command applies there, not here. From this repository, the `diff` above is the check.
- This repository starts from the release, with no earlier history.
- Most of the code was written with an AI coding tool under the author's direction.

## License

Copyright (c) 2026 Charles McLean Fett. The code and `SPEC.md` are under the MIT License (`LICENSE`). The papers are under CC BY 4.0 (`v0.2/papers/LICENSE.md`).
