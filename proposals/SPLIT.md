# The split: FLP core, readings, host protocol, tools

**Status: a map for a decision. Nothing here is decided, and nothing in `v0.2/` is changed.** Written on December 15, 2026 against this repository at `11bc694`. The numbers in it were measured from the files, not estimated.

The release is one spec, one folder and a checker that does four jobs. The core paper already draws a line: the core is only what makes an entry valid, and everything done with the record after that belongs to a host. This page puts every section of `SPEC.md`, every tool, every proposal and every break on one side of that line or the other.

## The test for the line

Ask one question of any rule: **what does it need in front of it to give its answer?**

| Part | It needs | It says | It changes when |
| --- | --- | --- | --- |
| **FLP core** | One entry, its own proof, the block headers | This key signed this fingerprint. No later than block B. After block A, if it names one | Never, once frozen |
| **Readings** | A set of entries that already passed the core | This link points to that entry. This key forked. This key is retired. This entry is first | The rules across entries change, or more entries are shown |
| **Host protocol** | Files, and somewhere to put them | Where a file lives, how it is fetched, when one file may take another's place | The layout or the copy rules change |
| **Tools** | A person | Stops, messages, switches, the report on the screen | Whenever it helps |

The core gives the same answer for an entry whoever holds it and whatever else is in the folder. A reading can only be as complete as the set of entries it is given: that is R1 to R3, and it is why a reading can never be called "valid" or "invalid".

```
                 tools  (signer, stamper, the report, the pull request check)
                /      \
        readings        host protocol
                \      /
                FLP core
```

Readings and the host protocol both stand on the core. Neither stands on the other. The core stands on SHA-256, BIP-340 signatures and a Bitcoin block header, and on nothing in this repository.

## What the code already does

Measured in `v0.2/` as shipped. For the checker the count is of the lines inside its functions: the file is 1,106 lines with its comments and constants.

| File | Lines | What it is |
| --- | --- | --- |
| `checker.py`, entry part | 181 | BIP-340 (46), the id and the stamp digest (53), reading an entry file (82). Already cut out as `core/core.py` |
| `checker.py`, date part | 340 | Replaying a proof, the header's work and height. Already cut out as `core/date.py` |
| `checker.py`, ledger part | 244 | The not-before check, loading anchors, and every rule across entries |
| `checker.py`, report | 138 | The screen and the exit code |
| `host.py` | 310 | The host protocol, as built |
| `stamper.py` | 581 | Makes and upgrades proofs, fetches headers |
| `signer.py` | 235 | Holds the key |

Two facts from the files:

- **The host tool already stands on the core alone.** `host.py` calls eleven functions of the checker: `parse_entry`, `verify_entry`, `stamp_digest`, `parse_proof`, `proof_attestations`, `check_header`, `header_work`, `header_time`, `load_header_file`, `load_json`, `sha256`. Every one is in the entry part or the date part. It never calls a rule across entries. `stamper.py` is the same.
- **The checker does not keep to the line.** There are five ways an entry becomes invalid, and three of them need another entry:

| Line | The entry is invalid when | Needs another entry |
| --- | --- | --- |
| 796 | Its shape, id or signature does not hold | No |
| 842 | Its anchor is not after its own not-before block | No |
| 849 | An entry it builds on has no date, or a later one | Yes: that entry's date |
| 857 | Its previous entry belongs to another key | Yes: that entry's bytes |
| 859 | Its previous entry has a later date | Yes: that entry's date |

Lines 849 and 859 are F2, H3 and H4. `built_on_rule/` turns both into flags. Line 857 is then the last place where one entry decides another's verdict.

**The line can be tested.** Check an entry among the others, then alone in a folder of its own with its own date, and compare the verdict and the date (`test_rule.py`, class `Split`, 60 made-up ledgers):

- As shipped: the two differ.
- With parts A and B of the built-on rule: they still differ, through line 857 only.
- With line 857 as a flag too (part C, written for this page and not part of the fix): they never differ. A verdict on an entry is a fact about that entry alone.

That test is the definition of the core, as something that runs.

## `SPEC.md`, section by section

| Section | Part |
| --- | --- |
| 1 Entry, 2 Entry id, 3 Signature, 4 Stamp | Core |
| 5 "What the checker takes as a date", "The height of a block", "The not-before block" | Core |
| 5 The three runs of the stamper: stamp, upgrade, headers | Tools. Any tool that writes a standard proof and a header with what shows its height will do |
| 6 Sealed entry | Core. It adds no rule: the same entry, shown later |
| 7 Retiring a key | Readings |
| 8 Rules 1 shape, 2 id, 3 signature, 4 anchor, 9 not before | Core |
| 8 Rules 5 built on, 6 chain, 7 retirement, 8 priority | Readings |
| 8 Simulated heights | Tools. A test aid |
| 10 Not in this build | Each item, by the same test |
| 11 Hosts and member copies | Host protocol |

Section 9 lists 24 choices made in the build. By the same test: 13 are core (1, 2, 4, 7, 8, 9, 10, 11, 15, 20, 21, 22, 24), 2 are readings (3 retirement as a statement, 5 same-block order), 4 are host protocol (16, 17, 18, 19) and 5 are tools (6, 12, 13, 14, 23).

## What crosses the line

Four files, and one value.

| File | The core says | The host protocol says |
| --- | --- | --- |
| Entry | What it must hold, and whether it holds | Its name is its id. It is never replaced |
| Proof | Which steps are followed, and which block it reaches | Its name is the stamp digest. When one proof may replace another (H1, H2) |
| Block headers | The work, and what shows a height | One file or many. Headers are added, never swapped |
| Content | Its SHA-256 is the fingerprint | Its name is the fingerprint. Whether it is served at all |

The value is the stamp digest. `core.py` prints it for an entry and `date.py` prints it for a proof. Where the two match, the date is the date of that exact signature. Every break in section H of `BREAKS.md` was at this crossing: a host choosing a file changed a verdict. With parts A and B of the built-on rule, a host's choice can change a date in a copy and what is shown. It can no longer change the verdict on an entry whose author chained it to their own key. With part C it cannot change a verdict at all.

## The proposals, sorted

| Proposal | Part | Why |
| --- | --- | --- |
| `built_on_rule/` parts A and B | Readings | They take two rules across entries out of the verdict |
| `built_on_rule/` part C | Readings | The same, for the last line. Only wanted if the split is |
| `header_chain/` | Core | It is about what a date rests on. Optional beside the checker |
| `host_tool/` H1, H2 | Host protocol | A copy rule: choice 19 of section 9 changes |
| `host_tool/` T2 | Tools | A stop in the publish command |
| `report/` R5, T1, F6, gap 37 | Tools | The screen and the exit code |
| `signer_guards/` all | Tools | Stops and messages before a key is used |

Sorted this way, the answer to "the fixes make the core bigger" is in the table: one proposal touches the core, and it is a separate file. The guards are all tools.

## The breaks, by the part that owns them

| Part | Open after the proposals | Closed by a proposal | Limits |
| --- | --- | --- | --- |
| Core | Gap 29 no review. Gap 38 not looked at. R7 old blocks. A4, if the fingerprint is to change | R6 | A2, A3, A8, R4 |
| Readings | A5, gap 16, gap 19: one key. Gap 20: the tie. A6 | F2, H3, H4 | A6, if it is restated |
| Host protocol | R1, R2, R3: what a host leaves out. The headers file does not split. Gap 18 flooding. Gap 22 | H1, H2 | |
| Tools | Gap 39: the key file. Gap 21: calendars. A1 and A4 are guarded, not closed | A7, T1, T2, T4, T5, R5, F6, gap 37, T3 | |
| A host's own score | Gap 17: rings of keys | | |

Read down the first column. Of the breaks, what is left in the core is short: a review, one function nobody has looked at, and two decisions (the chain of headers, and leaving the fingerprint as it is). The second key, the tie and what a host hides are all real and all open, and none of them is in the core. The core paper's own conditions for a freeze still apply: this table is about the breaks only.

## The open question: where do "who is first" and "does not count" go?

Both are readings. Neither is a fact about one entry, and both change with what is shown. Three places they could live:

| | In the core | A host's own choice | Readings: a named part of FLP, outside the frozen core |
| --- | --- | --- | --- |
| Do two checkers agree? | Yes | Only by luck | Yes |
| Can the rule change after the freeze? | No | Yes | Yes, with a version |
| Does the freeze wait on the second key? | Yes | No | No |
| Does a retirement protect the key's owner? | Yes | Only on hosts that honor it | Yes |

**Suggested: the third.**

- **Not the core**, because they depend on the view. A core that answers differently on two hosts is not a core.
- **Not a host's choice**, because of retirement. If each host decides what a retirement means, a stolen key counts on one host and not on the next, and retiring a key protects nobody. One definition has to be shared.
- **A part of their own**, because they are the rules most likely to change. The second key (A5) and the tie (gap 20) are both rules across entries. A retirement is an ordinary entry whose content is a fixed statement (section 7). It adds no field. So the rules about keys can grow in the readings without touching what an entry is, and the entry can freeze first.

Priority goes the same way as retirement, with one difference. A host will often lay its own label over it, such as a late reveal. The reading says which anchor is earliest. What a host makes of that is the host's.

What stays a host's own, as the core paper already says: credit, the discount per step, marking a late reveal, any score.

## What the next release would look like

| Folder | Holds |
| --- | --- |
| `core/` | The entry and the date: their spec, `core.py`, `date.py`, their tests. The freeze is of this folder |
| `readings/` | Links, chain, fork, retirement, priority: their spec, one file, their tests. Versioned on its own |
| `host/` | The layout and the copy rules: their spec, `host.py`, their tests. Versioned on its own |
| `tools/` | The signer, the stamper, the report, the pull request check |

`core/` already has its two files. One piece of the core has no file yet: the not-before check sits in the ledger part of the checker today. The third cut of the checker is `readings/`. The fourth is the report.

## What the split costs

- **It closes nothing.** A break moves to the part that owns it. It is as open as before.
- **Three specs to keep in step**, where there is one today.
- **The crossing has to be written down exactly**: four file formats and the stamp digest. Every break in section H was there.
- **Part C is one more rule changed**, and reviewers have not seen the first two.

## To decide

1. The line itself: is the core "a verdict on one entry, from that entry, its proof and the headers"?
2. Readings as a named part of FLP, outside the frozen core: yes or no. This settles "who is first" and "does not count".
3. Part C: the last cross-entry line becomes a flag. Only if 1 is yes.
4. Whether the chain of headers is part of the core's date, or a check beside it.
5. The names. This page says "readings" and "host protocol" because it needed two words.
