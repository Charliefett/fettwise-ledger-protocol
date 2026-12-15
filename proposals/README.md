# Proposals: a fix, a design note or a stated limit for every break

**Status: proposed, not decided, not reviewed by a cryptographer.** Written and tested on December 15, 2026 against this repository at `11bc694`. Nothing in `v0.2/` is changed: that folder is the signed release file. A fix here is a list of replacements of a tool's own text, applied in memory (`patching.py`). If a fix is decided, it goes into the next release.

`BREAKS.md` lists what works against the release. This folder goes through the same list and says, for each item, one of three things:

- **Fix.** Written, with tests that run the shipped tool and the proposed one on the same folder.
- **Design.** Code alone cannot close it. `DESIGN.md` says what has to be decided first.
- **Limit.** The papers already say the ledger does not show this. Nothing to fix.

`SPLIT.md` sorts all of it, and every section of `SPEC.md`, into four parts: FLP core, readings, host protocol and tools.

## Every item, in the order of `BREAKS.md`

| Item | What is proposed | Kind | Where |
| --- | --- | --- | --- |
| A1 copier gets the earlier date | The signer says a public entry has no date yet. `publish` refuses an undated entry. Showing before the anchor still loses: no tool can change that | Fix, and a limit | `signer_guards/`, `host_tool/` |
| A2 first to anchor someone else's file | None | Limit | |
| A3 one changed byte | None | Limit | |
| A4 short content is guessed | The signer stops on a public sign of a file under 32 bytes. The fingerprint itself is not changed | Fix, and a decision | `signer_guards/`, `DESIGN.md` 1 |
| A5 thief plants a retirement | Needs a second key | Design | `DESIGN.md` 2 |
| A6 author disowns entries | Restate as a limit. With the built-on rule, entries built on them stay valid | Design | `DESIGN.md` 3 |
| A7 key without its state file | The signer says what is missing and how to write it | Fix | `signer_guards/` |
| A8 file lost or saved again | None | Limit | |
| Gap 16, 39 key copied | A second key, and the key file encrypted at rest | Design | `DESIGN.md` 2, 4 |
| Gap 19 key lost | A second key | Design | `DESIGN.md` 2 |
| Gap 20 two stamps in one block | Call a tie a tie | Design | `DESIGN.md` 5 |
| F2 cited entry dated late | Another entry's date cannot make an entry invalid | Fix | `built_on_rule/` |
| R1, R2, R3 host hides an entry | A listing per key, compared across hosts | Design | `DESIGN.md` 6 |
| R4 one of many sealed guesses | None | Limit | |
| R5 text rewrites the report | Only printable characters reach the screen | Fix | `report/` |
| R6 forged block with the work | A chain of headers to one tip. The reader compares one hash | Fix | `header_chain/` |
| R7 real stamp into an older block | Could be lifted once R6 is decided | Design | `DESIGN.md` 7 |
| F6 a test ledger passes | Exit code 4 unless `--simulated`. `"simulated": true` in the report | Fix | `report/` |
| H1 host pins a later date | A fetch takes a proof that gives an earlier checked block | Fix | `host_tool/` |
| H2 host pins no date | A fetch replaces a proof that gives no checked block | Fix | `host_tool/` |
| H3 cut proof invalidates a citer | The built-on rule, and H1 heals the date | Fix | `built_on_rule/`, `host_tool/` |
| H4 late proof voids a retirement | The built-on rule, part B, and H1 heals the date | Fix | `built_on_rule/`, `host_tool/` |
| L1 to L4, L7 to L9 | Already held | | |
| L6 pull request brings a workflow | Held on GitHub with the setting. From a fork: not tried, and it cannot be run from here | | |
| T1 exit code 0 with no date | `--require-dates`: exit code 3 | Fix | `report/` |
| T2 host tool publishes an undated entry | `publish` refuses unless `--undated` | Fix | `host_tool/` |
| T3 ignore rule names two folders | Fixed in `.gitignore`, which is outside the release | Fixed | `.gitignore` |
| T4 no help without coincurve | The signer loads coincurve when a key is used | Fix | `signer_guards/` |
| T5 every sign is a new entry | Stops on the same file, unless `--again`. A retired key no longer signs | Fix | `signer_guards/` |
| T6, T7 | Already corrected | | |
| T8 install line in the release readme | One line of text, with the next release | Text | |
| Gap 37 unused header is silent | Listed in every report | Fix | `report/` |
| Gap 17, 18, 21, 22, 29, 38, headers file | See the note | Design | `DESIGN.md` 8 |

## What a fix is, here

A folder with `fix.py` (or `rule.py`), which holds the old text and the new text, and a test file. `patching.py` reads the tool from `v0.2/`, makes the replacements in memory and hands back the tool as a module. If the tool's text is not exactly what the fix was written for, the load fails.

```
python3 proposals/patching.py                     # every fix as one diff against v0.2/
python3 -m unittest proposals.built_on_rule.test_rule proposals.report.test_fix \
    proposals.host_tool.test_fix proposals.signer_guards.test_fix proposals.header_chain.test_chain
python3 proposals/compare.py                      # every suite of the repository, twice
```

`header_chain/chain.py` is the one new tool. It reads a ledger folder and changes nothing.

## What the fixes change for someone who follows the steps

Five new stops. Each says what to do, and each has a switch to go on:

- `signer.py sign` on a file under 32 bytes, unless `--sealed` or `--short`.
- `signer.py sign` on a file this key already signed, unless `--again`.
- `signer.py sign` and `retire` after the key signed its retirement. No switch.
- `host.py publish` on an entry with no date, unless `--undated`.
- `checker.py ledger` on a test ledger ends with exit code 4, unless `--simulated`.

Exit codes of `checker.py ledger`: 0 nothing invalid, 1 invalid entry or bad proof, 2 cannot read, 3 a valid entry has no date (only with `--require-dates`), 4 simulated heights.

## What the tests show, and what they do not

The tests show that each tool does what its fix says, that the attack it names fails, and that nothing else in the repository's own suites changes that was not meant to. `RESULTS.md` has the list. They do not show that a rule is sound. No cryptographer has reviewed any of it (gap 29).

Three things were not run, because this session could reach no Bitcoin node, block explorer or calendar: the header chain on real Bitcoin headers, the second stamp of H4 at a real calendar, and L6 from a fork.
