# The first real v0.2 stamp

One throwaway entry, stamped for real and committed in Bitcoin block 979188. It tests the pipe from signature to Bitcoin. It is not a ledger entry and it claims nothing.

| | |
| --- | --- |
| Entry id | `f1cddf00e2c87e1923d1bfd7fc8428c83bedd31adb604d049f05f218c9c61ef0` |
| Key | `340a4df4e4469d6382ef9b3c8de06c52f1f1b191935b41501901330a7d27d404`, a throwaway. The private key was deleted right after signing. |
| Content | `content.txt` |
| Stamp digest | `7bacbad1f1d44a6592d0230f9842f3adb0ec6cc81128d13697750616104f01a3` |
| Stamped | December 7, 2026, 18:58 UTC, with `stamper.py`, from a Mac |
| Calendars that took it | bob.btc.calendar.opentimestamps.org, finney.calendar.eternitywall.com, btc.calendar.catallaxy.com |
| Calendar that did not | alice.btc.calendar.opentimestamps.org: the Mac's built-in Python 3.9 could not complete the TLS handshake with it |
| Bitcoin block | 979188, mined December 7, 2026, 19:33:39 UTC. Hash `000000000000000000000625d90ed8b65b4d8ba7563c605ee029ac67ef4f7f97`. |
| Reached through | bob.btc.calendar.opentimestamps.org. The other two calendars had not put it in Bitcoin when the proof was upgraded (20:40 UTC); their paths stay in the proof as waiting. |
| Block header | From mempool.space and blockstream.info, which sent the same bytes. blockchain.info gives the same block hash and merkle root. Not read from a Bitcoin node. |
| The block's height | The block's first transaction and the hashes beside its path, from mempool.space on December 8, 2026. The checker confirms that the transaction states height 979188 and hashes up to the header's merkle root, so this needs no trust in where it came from. |

## Check it

```
python3 checker.py ledger first-stamp/ledger
python3 checker.py content first-stamp/ledger/entries/f1cddf00e2c87e1923d1bfd7fc8428c83bedd31adb604d049f05f218c9c61ef0.json first-stamp/content.txt
```

The proof is a standard OpenTimestamps file. With the OpenTimestamps client installed:

```
ots verify -f first-stamp/7bacbad1f1d44a6592d0230f9842f3adb0ec6cc81128d13697750616104f01a3.stamp first-stamp/ledger/proofs/7bacbad1f1d44a6592d0230f9842f3adb0ec6cc81128d13697750616104f01a3.ots
```
