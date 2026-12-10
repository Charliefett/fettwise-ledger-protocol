# Add an entry

This repository is one host of the Peer-to-Peer Idea Ledger. It takes entries from anyone, by pull request. You can also serve your own folder and list it in `HOSTS.md`.

## Before you start

- **This is a review release.** Nothing is frozen and no cryptographer has reviewed it. `BREAKS.md` lists the attacks that still work.
- **Your key is a review key.** The signer in this release stores a key unencrypted and calls it a throwaway test key (gap 39). Treat an entry made now as a review entry, and do not reuse a key that matters anywhere else.
- **This host takes the entry and its proof, not your content.** The file stays with you. The entry holds its SHA-256, so anyone you give the file to can check it against the entry.
- **An entry is public.** Taking it off this host later does not remove the copies other people hold.
- **If you use `--built-on`, cite only entries that are already in `ledger/` here.** An entry that cites an entry with no proof on the same host is reported invalid (`BREAKS.md`, F2).

## Steps

Python 3, from the `v0.2/` folder of a clone of your fork.

```
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install coincurve
python3 signer.py --home me --ledger myledger keygen myname
python3 signer.py --home me --ledger myledger sign myname note.txt     # prints the entry id and where the stamp file is
python3 stamper.py stamp --ledger myledger me/myname/stamps/<digest>.stamp
```

The first three lines make a folder, `.venv`, that holds its own Python, and put the one library the signer needs into it. A plain `pip install coincurve` stops on many machines (`BREAKS.md`, T8). Tried: Python 3.9.6 on a Mac and Python 3.13 on Linux work. Python 3.15 does not, because `coincurve` has no build for it yet. In a new terminal window, run the `source` line again before the signer.

The stamp is now waiting at the OpenTimestamps calendars. Reaching a Bitcoin block can take a few hours. Then:

```
python3 stamper.py upgrade --ledger myledger
python3 stamper.py headers --ledger myledger
python3 checker.py ledger myledger                                     # your entry should read "ok" with an anchor
python3 host.py publish --ledger myledger --to ../ledger <entry-id>
python3 checker.py ledger ../ledger
```

Leave out `--content` on the publish line. Then commit only the new files under `ledger/`, from the top folder of the clone:

```
cd ..
git add ledger/
git status                                                             # staged: files under ledger/ only
git commit -m "Add entry <entry-id>"
```

Open a pull request from that commit.

Do not use `git add -A` or `git add .` here. `v0.2/me/` holds your private key. The top `.gitignore` keeps `me/`, `myledger/` and `.venv/` out of git, but your content file (`note.txt` above) is not ignored, so leave it out of the commit.

## What the check does

Every pull request that touches `ledger/` is checked by `tools/check_entries.py`, using the checker from the main branch and not the one in the pull request. It passes when:

1. Nothing outside `ledger/` is changed. A change to `HOSTS.md` goes in a pull request of its own.
2. Nothing already in `ledger/` is changed or removed. `bitcoin-headers.json` may gain block headers, and nothing else in it changes. If your tools rewrote its `source` line, put the line back as it is on the main branch.
3. The only new files are `ledger/entries/<id>.json` and `ledger/proofs/<digest>.ots`. No new folder and no link.
4. Every entry file is named by its id, and every proof file by its stamp digest. This host does not take a proof without its entry.
5. Every block header you add shows its height, and your proof or your entry's not-before block arrives at it.
6. The checker reads the folder with exit code 0, and no entry is invalid, stored twice or without a Bitcoin date.

The steps above give you exactly that. `BREAKS.md`, section L, says what each rule is there to stop.

You can run the same check yourself. Both folders have to be clean checkouts. The check reads every file, ignored by git or not, so the clone you made the entry in fails on `v0.2/me/`, `v0.2/myledger/` and `v0.2/.venv/`, and on Python's cache folder if it left one (`BREAKS.md`, T7). After your commit, from the top folder of the clone:

```
git worktree add --detach /tmp/flp-main origin/main
git worktree add --detach /tmp/flp-mine HEAD
python3 /tmp/flp-main/tools/check_entries.py /tmp/flp-main /tmp/flp-mine
```

The first folder is the main branch and the second is your commit. It should end in `PASS`.

## What the host does

Before merging, the host compares each block hash the check prints with a Bitcoin node or with two block explorers. The checker cannot show that a block header is in Bitcoin's chain.

The host can decline a pull request. That is ordinary host moderation: it decides what this host serves, not what is on the record. A declined pull request stays visible, and the entry still checks out from your own copy and on any other host.

Two pull requests open at the same time will both change `bitcoin-headers.json`. The second one to merge has to add its headers again on top of the first.
