# Known gaps

Gaps found on December 6 and 7, 2026, that are still open in the design, the evidence and the build. They block the freeze, not this review release. The numbers follow the working list, which is why they start at 16.

## Design holes: block the freeze, not the draft

| # | Gap | Where it stands |
| --- | --- | --- |
| 16 | A thief who holds a key before it is retired | Open in v0.2 |
| 17 | One person counts once; many keys; citation rings | Open. Rings are counterfeit earned signal. |
| 18 | Flooding the ledger to force half-life doublings | Open; the proposed fix depends on gap 17 |
| 19 | Lost keys and recovery | Open; AT Protocol's rotatable key is the lead |
| 20 | The tie window for near-simultaneous stamps | Open |
| 21 | One clock (Bitcoin), and whether timestamp servers are replaceable | Bitcoin accepted; servers must pass the removal test |
| 22 | Who pays for hosting; maintainers are unfunded | Open; a trade between coverage and coupling |
| 23 | The late-reveal rule against sealing misuse | Proposed, untested |
| 24 | Limited device keys: able to seal, unable to publish or cite | Not designed |
| 25 | Encryption for direct and group sends | Not designed |
| 26 | Member-set signals: the return path, the AI asking for sparks and matching must not become bells | Not written into the paper |
| 27 | Smaller open decisions: how a host's scoring rules change, half-life and step-back discount values (host choices), extra weight for scarce work, the risk ranking, the branching signal, who the first test group is, the plan to remove the single host | Undecided |
| 35 | An entry can be made invalid through an entry it builds on. If the cited entry is shown without its proof, or is stamped later than the entry that cites it, the citing entry is reported invalid, although its own anchor already shows the cited id existed. The cited entry's author can do this, and so can a host that withholds one proof | Open. Found by the break attempt of December 7, 2026, and kept as tests named BREAK in `tests/test_break.py`. The rule for a cited entry with no date, or a later one, is not decided |

## Evidence gaps

| # | Gap | What would close it |
| --- | --- | --- |
| 28 | Day-one payoff is unproven | Run the island test with the first members |
| 29 | v0.2 has had no cryptographer's review, and no reviewer is identified | Find and ask one reviewer |
| 30 | Prior work not opened: Haber and Stornetta, ORCID, Hypercore, git signing, AI memory tools | Open and add to `prior-work.md` |
| 31 | The stability test, a working table that is not in this release, has Yes and No scores that are a hypothesis. The one-flaw table in `prior-work.md` draws on it | Score from sources, or keep the label |
| 32 | Layer 2 build statuses were never checked against the live system | Check the live system |
| 33 | Claims with no measurement or source: which stage loses the most ideas; that Bitcoin ignited on belief; the signal-ownership framing | Keep labeled, or test |

## Build

| # | Gap | Next step |
| --- | --- | --- |
| 34 | No part of the pipe exists: signer, stamper, checker, test ledger | Built December 7, 2026: signer, checker and stamper merged, first real stamp in Bitcoin block 979188 |
| 36 | The checker exits 0 on a test ledger whose heights are simulated and reports its entries as valid and counted. The only sign a program can read is a free-text note | Open. Found by the same break attempt and kept as a test named BREAK. Proposed: a field a program can read, and a non-zero exit unless simulated heights are asked for |
| 37 | A header on file whose height proof fails is reported only when a proof or a not-before block names that height. If nothing names it, the checker says nothing, so a headers file can carry a false height proof unseen | Open. Noted by the review of December 8, 2026. Nothing is dated by such a header, because it is never used. Proposed: the report lists every header on file that was refused |
| 38 | The checker reads a block's first transaction only as far as the end of its input script. It does not read the outputs or anything after them, and takes the rest as bytes to hash | Open. Noted by the same review. The hash covers every byte, and the review found no way past the height rule. Proposed: read the whole transaction, or say in `SPEC.md` why the start and the script are enough |
| 39 | The signer stores a key unencrypted. The entry for release 0.2-review-1 is signed with such a key, named a review key. Whoever copies the key file can sign as its author | Open. Before the core is frozen: a key the signer does not keep in the clear, and the review key retired |

**Added December 7, 3:45 p.m., from the core and hosts sort.** Scoring moved to hosts, on the founder's statement that scoring is interpretation and not the incentive. Floods (gap 18), the late-reveal rule (gap 23), citation rings in gap 17 and two timing plays from a working test that is not in this release are scoring questions, so they are now host questions. Key linking in gap 17 stays core. The step-back discount in gap 27 is a host choice. A working test of the incentive rules, also not in this release, added three items: a second independent runner as a freeze condition, a way to stamp that no volunteer controls, and a published ranking formula for the Fettwise host.
