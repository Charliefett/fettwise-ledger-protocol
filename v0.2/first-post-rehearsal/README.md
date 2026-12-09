# The first post, rehearsed

The five steps of the first post, run for real on a stand-in file. It is not the first post, it is not a ledger entry, and it claims nothing.

| | |
| --- | --- |
| Entry id | `4753c71f54a01bc39b5bbe0177b6be14ec2a8c5b22c0ef3b776def7c3729705e` |
| Key | `dc0a8280a5908d87ed24801b0437b875ee25b1aaa1a47e9262e38eccd8edf844`, a throwaway. It was made in a temporary folder that was removed when the signing command ended. |
| Content | `release-stand-in.txt`, which stands in for the release file |
| Stamp digest | `9eb4cfd1f17307ab24eaa64ed9fe148c3e17eb1457f837adf56d4a3e9c617861` |
| Stamped | December 7, 2026, 23:02 UTC, with `stamper.py`, from a Mac |
| Calendars that took it | bob.btc.calendar.opentimestamps.org, finney.calendar.eternitywall.com, btc.calendar.catallaxy.com |
| Calendar that did not | alice.btc.calendar.opentimestamps.org: the Mac's built-in Python 3.9 could not complete the TLS handshake with it |
| Bitcoin block | **None yet.** The proof is waiting at the calendars. |

## The five steps

Run on December 7, 2026, at 23:03 UTC, while the proof was still waiting.

| Step | How | Result |
| --- | --- | --- |
| 1. Sign the release file | `signer.py keygen`, then `signer.py sign` | Done, on the stand-in file, with the throwaway key |
| 2. Stamp the file and its signature together | `stamper.py stamp` on the stamp file. The stamp file is the label, the entry id and the exact signature, and the id holds the file's fingerprint | Three calendars took it. No Bitcoin block yet |
| 3. Check it with the checker from a clean checkout | `git clone` of commit `6316d58`, and its `checker.py` run alone (`python3 -I -S -B`) | The signature holds and the file matches. No date yet |
| 4. Publish the entry on a host, fetch it back, check it offline | `host.py publish`, a web server on 127.0.0.1, `host.py fetch`, then the same clean checker on the fetched copy | The same verdict from the fetched copy |
| 5. Check the same entry from the member's copy with the host unreachable | The web server was stopped. A new fetch failed with "cannot reach the host". The clean checker was run on the copy again | The same verdict |

## What this did not test

- **The first host.** Step 4 used a web server on 127.0.0.1 as a stand-in. Nothing was published on the Fettwise Library or on any other real host.
- **The release file and the author's key.** The file is a stand-in and the key was a throwaway.
- **A date.** The checker gives no date until the proof is upgraded and the block header is on file. The steps have to be run once more then.
- **Bitcoin's chain.** Block headers come from block explorers, not from a Bitcoin node.
- **The checker in step 3 is the one in commit `6316d58`.** `host.py` was run from the working folder, before it was committed.

## Run it again

From the box folder (`v0.2/`):

```
sh first-post-rehearsal/steps-3-to-5.sh                   # with the stand-in host
sh first-post-rehearsal/steps-3-to-5.sh <host-url>        # with a real host that serves the published folder
```

When Bitcoin has the stamp (an hour or two after stamping, sometimes longer):

```
python3 stamper.py upgrade --ledger first-post-rehearsal/ledger
python3 stamper.py headers --ledger first-post-rehearsal/ledger
sh first-post-rehearsal/steps-3-to-5.sh
```

To put the entry on a real host, make the folder and serve it as plain files:

```
python3 host.py publish --ledger first-post-rehearsal/ledger --to <folder> 4753c71f54a01bc39b5bbe0177b6be14ec2a8c5b22c0ef3b776def7c3729705e --content first-post-rehearsal/release-stand-in.txt
```
