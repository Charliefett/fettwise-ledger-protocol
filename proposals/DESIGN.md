# Design notes: the breaks that code alone cannot close

Nothing here is built or tested. Each note says what the hole needs, what was looked at, and what has to be decided. Written on December 15, 2026.

## 1. A4: should the nonce go into the content fingerprint?

`BREAKS.md` lists this as proposed, not decided. It has a cost that is not written there. Rule 8 of `SPEC.md` finds priority by comparing fingerprints: two entries with one fingerprint are the same content, and the earlier anchor is first. If each author mixes their own nonce in, two entries for the same file no longer share a fingerprint, and the checker can find no priority without the content itself. A1 and the "priority theft" tests rest on that rule.

So the choice is between two things the ledger does today: a fingerprint anyone can compare, and a fingerprint that hides a short file. A sealed entry already gives the second. The signer guard in `signer_guards/` sends a short file that way. **Suggested: keep the fingerprint as it is.**

## 2. A5, gap 16, gap 19: one key cannot tell its owner from a thief

Every rule about a key is "what this key signed". A thief with the key signs the same things. A5 (a planted retirement), gap 16 (entries before the retirement count) and gap 19 (a lost key cannot be retired) all need something the thief does not have: a second key, kept apart.

What a design has to answer:

- **Where the second key is named.** If a key can name its guard at any time, a thief names their own guard first and the owner can no longer retire the key. That is worse than today. The guard has to be fixed when the key is first used, in a way a later entry cannot change.
- **What it may do.** Retire the first key, and nothing else, is the smallest power that closes A5 and gap 19.
- **What is stamped.** `SPEC.md`, section 10: the paper does not yet say what is stamped when an entry has two signatures.
- **What a host can hide.** A rule that reads "the earliest guard statement shown" depends on the view, and R1 already shows a host choosing the view.

**Suggested: decide section 10's open question first.** This is the largest open design item in the core.

## 3. A6: an author disowns their own entries

The same move as A5, by the owner. No rule can stop a key from retiring itself early and saying so late. With the built-on rule, entries that others built on them stay valid, which was the part that hurt other people. **Suggested: list A6 as a stated limit:** an entry is a claim by a key, not a promise that the key will stand.

## 4. Gap 39: the key file is not encrypted

Python's standard library has no cipher fit for this, and a cipher written here would be worse than none. Two ways that add no new cryptography: keep the key in the system's own key store, or encrypt `key.json` with a reviewed library. Both add a dependency to the signer, which already needs `coincurve`. **To decide: which one.**

## 5. Gap 20: two stamps in one block

A Bitcoin block is the clock's smallest step. Nothing inside a proof orders two stamps in one block in a way an author could not arrange. **Suggested: make it a rule, not a gap:** one block is a tie, and a tie is shared.

## 6. R1, R2, R3: a reader cannot see what a host left out

`SPEC.md`, section 11: no index, no listing, no rule for many hosts. A host holds no key, so it cannot sign a promise about what it serves. What can be done without giving a host a key:

- A listing per key: one file a host serves with the ids of every entry of that key it holds. A reader fetches it from two hosts and takes the union. A host that leaves one out is shown up by the other.
- It does not prevent hiding. It turns "check a key on more than one host" from advice into one command.

**To decide: whether a listing belongs to the host layout.** Not built, because the layout is `SPEC.md`'s to change.

## 7. R7: a real stamp into an older block gets no date

The work floor refuses real blocks mined before late August 2020, because without it a forger's block would be cheap. With the header chain check of `header_chain/`, what stands in a forger's way is the chain to the tip, not the floor. A folder that passes that check could take older blocks. **Not written:** it changes what the floor is for, and `SPEC.md` says the floor must not be moved without checking the height rule again.

## 8. The rest

| Item | Note |
| --- | --- |
| Gap 17 many keys, rings of keys | An attack on a score. A score is a host's reading, so this is a host's to answer. Nothing in the core |
| Gap 18 flooding | The same: who a host takes entries from |
| Gap 21 calendars can refuse a stamp | The way around a calendar is a Bitcoin transaction of the author's own. Not built |
| Gap 22 nobody is paid to host | Not a code question |
| Gap 29 no cryptographer has reviewed v0.2 | Not a code question. Everything in this folder adds to what needs review |
| Gap 38 the first transaction is read only as far as its input script | Not looked at |
| The headers file does not split | One file per block under `headers/` would do it. It changes the host layout, so it is `SPEC.md`'s to change. Not built |
