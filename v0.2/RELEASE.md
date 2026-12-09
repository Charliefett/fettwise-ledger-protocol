# Fettwise box, release 0.2-review-1

A review release. It is not frozen and it has not been reviewed by a cryptographer. It is open for anyone to break.

## What this file is

One tar archive of the `v0.2/` folder of the p2p-idea-ledger repository at tag `v0.2-review-1`. It holds the rules (`SPEC.md`), the tools (`signer.py`, `stamper.py`, `checker.py`, `host.py`), the tests, and the papers (`papers/`).

The file carries the checker that checks it. Checking it needs no host, no company and no account.

## Not before

Bitcoin block 979410, hash `000000000000000000017ae9e4c9ce4f69d4a7ede1c884b00624ab835973cda7`, was the latest block when this note was written. That hash could not be known before the block was mined, so this file was made after it.

## Not after

The entry for this file is signed by its author's key. The file and the signature are then stamped together into Bitcoin. The block that stamp reaches is the latest date the file can have.

## Rebuild it

With the repository at the tag:

```
git archive --format=tar --prefix=fettwise-box-0.2-review-1/ v0.2-review-1 v0.2/ | shasum -a 256
```

The result should match the content fingerprint in the entry. This was tested on one version of git only. The repository is private today, so for most readers the file a host serves is the file, and the rebuild is a second check.

## What this does not show

- That the construction is sound. The tests show the code does what `SPEC.md` says.
- That a block header is in Bitcoin's chain. The checker prints each block hash to compare with a Bitcoin node.
- That the rules will not change. Nothing is frozen by this release.
- That the author's key is safe. It was made with `signer.py`, which stores a key unencrypted and calls it a test key. It is a review key, and it will be retired when the core is frozen.
