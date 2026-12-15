# Proposal: another entry's date cannot make an entry invalid

**Status: proposed, not decided, not reviewed by a cryptographer.** Written and tested on December 15, 2026 against this repository at `11bc694`. Nothing in `v0.2/` is changed. If it is decided, it goes into the next release.

It closes F2 (gap 35) and the damage of H3 in `BREAKS.md`. It also closes H4, which was found while this was written.

## The hole

`SPEC.md`, section 8, rule 5: if an entry is anchored, each built-on entry that is shown must be anchored no later. Later, or not anchored, makes the entry invalid.

So an entry's verdict depends on a date that someone else controls. Three people can use that against an honest entry V that builds on T:

- T's author, by stamping T after V.
- A host, by serving T without its proof, or with a proof that reads later (H1, H3).
- Anyone who holds T's entry file, by adding it to a folder without its proof.

Rule 6 has the same line for the previous entry of the same key. The signer chains a retirement to the key's last entry, so a late proof of that entry makes the retirement invalid. The thief's later entries then count, and a fetch from an honest host does not repair it (H4).

## Why the rule is not needed

The rule was there so that a link can only point backward in time. The id already does that.

V's id is a SHA-256 over V's fields, and one of those fields is T's id. T's id is a SHA-256 over T's fields, with 32 random bytes among them. Nobody can write T's id before T's fields exist. So T's fields existed before V was signed, and V's anchor at block h shows T's id existed by block h. This holds whatever date T's own stamp gets, and whatever a host leaves out.

What the old rule compared was something else: when T's signature was stamped. That is a fact about T. It is on T's own line of the report. It says nothing about V.

## The rule

In `SPEC.md`, section 8, these two rules would read:

> 5. **Built on.** Another entry's date never makes an entry invalid. If the entry is anchored at block h and a built-on entry is shown with no date, or with a later one, the entry stays valid and the report says so: the entry's own anchor shows that id existed by block h. Same height is flagged (open gap 20). The built-on entry gets no date from the link.
> 6. **Chain.** `prev` must be an entry of the same key. A `prev` that is anchored later is flagged the same way and does not make the entry invalid. A `prev` that is not shown is flagged as a chain gap. Two entries by one key after the same `prev` are flagged as a fork.

In `checker.py` that is 8 added lines and 3 removed, in two places. To see it:

```
python3 proposals/built_on_rule/rule.py
```

Part A is the built-on line. Part B is the previous-entry line. They can be decided apart. Part A alone leaves H4 open (`test_FOUND_part_A_alone_leaves_it_open`).

## What it does not do

- **It gives the cited entry no date.** T's date is the anchor of T's own stamp and nothing else. A date taken from a link would cover T's id, and the id leaves out the signature. That is the pre-stamp forgery v0.2 closed: write an entry in someone's name today, cite it, sign it after their key leaks. Tried here, and it does not count (`test_HELD_a_link_is_not_a_stamp_made_ahead_for_a_key_that_leaks_later`).
- **It moves no date and no priority.** In 120 made-up ledgers the two checkers give every entry the same anchor (`test_SAME_...`). An entry that is cited early and stamped late is not first (`test_HELD_a_link_gives_the_cited_entry_no_date_and_no_priority`).
- **It forgives nothing else.** The two checkers give the same reasons for every invalid entry, apart from the two lines that are changed. An entry whose `prev` belongs to another key is still invalid: the bytes of the two entries say that, for good.
- **It does not fix H1 or H2.** A host can still pin a later date, or no date, on an entry in a member's copy. With this rule that no longer reaches the entries that cite it or follow it. The pinned entry itself still reads late. In the H4 test the owner's own last entry is pinned after the retirement and does not count in that copy. Keeping the earlier proof is the fix for that, and it is the next one to write.
- **It does not tell a reader what a host left out** (R1 to R3).

## What a reader sees that is new

A report can now show an entry in block 100 that builds on an entry in block 200. The line under it says why: the entry's own anchor shows that id existed by block 100. Three sentences in the papers say a link can only reference an entry anchored earlier (`cryptographers.md`, "Direction of links"; `core-paper.md`, "The clock replaces perception"; `known-gaps.md`, gap 35). They would change with the next release to say that the id orders the two entries, not the two dates.

`ENTRIES.md` still gives the right advice: cite entries that already have a date. Under this rule, not doing so costs a flag, not the entry.

## The property

One sentence, with a test: **keep every file and an entry's own date, give every other entry any date or none, and the entry's verdict does not change.** The proposed checker passes it on 120 made-up ledgers with four re-datings each. The shipped checker fails the same test (`test_HELD_no_other_entrys_date_changes_whether_an_entry_is_valid`).

## What was run

```
python3 -m unittest proposals.built_on_rule.test_rule -v     # 15 tests, standard library only
python3 proposals/compare.py built_on_rule                   # every suite, twice; about four minutes
```

`compare.py built_on_rule` runs all 192 tests of this repository with the shipped checker and again with this rule in its place. 183 give the same result. 9 do not, and each is expected:

| Test | Why it changes |
| --- | --- |
| `test_BREAK_F2_author_of_a_cited_entry_invalidates_the_citer` | The attack no longer works |
| `test_BREAK_F2_host_withholding_a_cited_proof_turns_an_honest_entry_invalid` | The attack no longer works |
| `test_BREAK_H3_a_cut_proof_from_a_host_makes_an_honest_citing_entry_invalid_for_good` | The attack no longer works |
| `test_BREAK_H4_a_cut_proof_from_a_host_makes_the_owners_own_next_entry_invalid` | The attack no longer works |
| `test_BREAK_H4_a_late_proof_voids_a_retirement_and_an_honest_host_does_not_heal_it` | The attack no longer works |
| `test_BREAK_R5_text_in_the_headers_file_rewrites_the_report_a_person_reads` | It used F2 to make an invalid entry for its screen. R5 itself is not touched |
| `test_built_on_must_be_anchored_earlier` (`test_box.py`) | It states the old rule |
| `test_previous_entry_must_be_the_same_key_and_not_later` (`test_box.py`) | It states the old rule, second half |
| `test_a_verified_proof_dates_the_entry_and_the_time_rules_run_on_it` (`test_stamper.py`) | It states the old rule |

The tests show the code does what the rule says. They do not show the rule is sound.

## To decide

1. Part A, the built-on line: yes or no.
2. Part B, the previous-entry line: yes or no.
3. The wording of the two new lines in the report.
4. Whether a program should get the state of each link as a field in `--json`, and not only as text. Not written. T1 is the reason to want it.
