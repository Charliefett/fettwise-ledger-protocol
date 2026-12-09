# Breaks

What is known to work against review release 0.2-review-1, what is open, and what was tried and held. This list is drawn from `v0.2/tests/test_break.py`, `v0.2/README.md` and `v0.2/papers/known-gaps.md`. Where this list and those files differ, those files are right, because they are inside the signed release.

In `test_break.py`, a test named BREAK passes when the attack works, so a passing BREAK test is an open hole. A test named HELD is an attack that fails.

```
cd v0.2
python3 -m unittest tests.test_break -v
```

## Attacks that still work

| # | Attack | Test | Gap |
| --- | --- | --- | --- |
| F2 | The author of a cited entry makes the entry that cites it invalid. T's author shows T's id. V builds on T and is stamped. T is stamped only afterwards, or never. V is reported invalid, although V's own anchor already shows T's id existed. | `test_BREAK_F2_author_of_a_cited_entry_invalidates_the_citer` | 35 |
| F2 | A host that withholds the proof of a cited entry turns an honest entry that builds on it invalid. Showing the cited entry without its proof is worse for the citing entry than not showing it at all. | `test_BREAK_F2_host_withholding_a_cited_proof_turns_an_honest_entry_invalid` | 35 |
| F6 | A test ledger whose block heights are simulated exits 0, and its entries are reported as valid and counted. The only sign a program can read is a free-text note. | `test_BREAK_F6_simulated_heights_pass_with_exit_code_0` | 36 |

The rule for a cited entry with no date, or a later one, is not decided.

## Open, and recorded as tests

| Gap | What is open | Test (`v0.2/tests/test_box.py`) |
| --- | --- | --- |
| 16 | A thief who holds a key before it is retired. The thief's entry counts. The fork flag is the only trace. | `test_KNOWN_OPEN_thief_before_retirement_still_counts` |
| 20 | Two stamps in one block. Reported as a tie, not ordered. | `test_copy_loses_priority_and_same_block_is_a_tie` |

## Open, and not testable here

- **A header with real work that is not in Bitcoin's chain.** The checker cannot tell. It prints the hash of every block it used, to compare with a Bitcoin node. Such a header states whatever height its maker chose.
- **No cryptographer has reviewed v0.2** (gap 29).

## Open in the build

| Gap | What is open |
| --- | --- |
| 37 | A header on file whose height proof fails is reported only when a proof or a not-before block names that height. Nothing is dated by such a header, because it is never used. |
| 38 | The checker reads a block's first transaction only as far as the end of its input script, and takes the rest as bytes to hash. The review found no way past the height rule. |
| 39 | The signer stores a key unencrypted. The first entry is signed with such a key, named a review key. Whoever copies the key file can sign as its author. |

The design gaps (17 to 27: many keys for one person, lost keys, the tie window, who pays for hosting, encryption for sends, and others) are in `v0.2/papers/known-gaps.md`.

## Tried and held

Each of these is a test named HELD in `v0.2/tests/test_break.py`.

- **Moving a real stamp to another block.** The first real stamp filed under block 979000, or under block 0, gets no date. An entry cannot claim it was signed after a block that does not exist. A host fetch does not carry a relabeled header into a member's copy, and a host cannot hold a header's place in a copy.
- **Passing off a block as a block of another height.** A node inside the merkle tree offered as the first transaction, the transaction with its witness data, another transaction or another path, a transaction that states the height but is not in the block, a block from before blocks stated their height, a header without the work, a cheap made-up block.
- **Taking priority without the content, and backdating a retirement with a stolen key.**
- **Forged and reused signatures.** A forged signature, a malleated signature, a swapped signed field, a signature replayed from another entry, another entry's proof, a duplicate JSON key, uppercase hex.

The tests in `test_box.py`, `test_stamper.py`, `test_first_post.py` and `test_not_before.py` cover more. `v0.2/README.md` lists what they show.

## Report a break

Open an issue in this repository with:

1. What you did, as commands or as a test.
2. What the checker said.
3. What it should have said, and why.

A failing test is the best report. Wrong claims in the papers and prior work that already does this are wanted as much as broken code.
