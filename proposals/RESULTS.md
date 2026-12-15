# Results: what was run on December 15, 2026

Against this repository at `11bc694`, with Python 3.13 on Linux, `coincurve` and `opentimestamps` installed.

## The proposals' own tests

```
python3 -m unittest proposals.built_on_rule.test_rule proposals.report.test_fix \
    proposals.host_tool.test_fix proposals.signer_guards.test_fix proposals.header_chain.test_chain
```

42 tests, all pass.

| Folder | Tests | Closes |
| --- | --- | --- |
| `built_on_rule/` | 15 | F2, H3, H4, and the three tests of the split (`SPLIT.md`) |
| `report/` | 8 | R5, T1, F6, gap 37 |
| `host_tool/` | 5 | H1, H2, T2 |
| `signer_guards/` | 8 | A1 (notice), A4 (guard), A7, T4, T5 |
| `header_chain/` | 6 | R6 |

## The repository's own tests, with every fix in place

```
python3 proposals/compare.py
```

192 tests. With the shipped tools all 192 pass. With every fix applied at once, 171 give the same result and 21 do not. Each of the 21 is expected:

**7 attacks no longer work.** Their BREAK tests fail, which is what a fix does to a BREAK test.

- `test_BREAK_F2_author_of_a_cited_entry_invalidates_the_citer`
- `test_BREAK_F2_host_withholding_a_cited_proof_turns_an_honest_entry_invalid`
- `test_BREAK_H1_a_host_pins_a_later_date_in_a_members_copy`
- `test_BREAK_H2_a_host_pins_no_date_at_all_with_a_proof_anyone_can_write`
- `test_BREAK_H3_a_cut_proof_from_a_host_makes_an_honest_citing_entry_invalid_for_good`
- `test_BREAK_H4_a_cut_proof_from_a_host_makes_the_owners_own_next_entry_invalid`
- `test_BREAK_H4_a_late_proof_voids_a_retirement_and_an_honest_host_does_not_heal_it`

**2 more tests of the attack book change with them.**

- `test_TRAP_T5_every_run_of_sign_is_a_new_entry_and_a_retired_key_still_signs`: the second sign now stops.
- `test_BREAK_R5_text_in_the_headers_file_rewrites_the_report_a_person_reads`: it used F2 to make an invalid entry for its screen, and the report now prints plain characters.

**3 tests state the old built-on rule.**

- `test_built_on_must_be_anchored_earlier` (`test_box.py`)
- `test_previous_entry_must_be_the_same_key_and_not_later` (`test_box.py`)
- `test_a_verified_proof_dates_the_entry_and_the_time_rules_run_on_it` (`test_stamper.py`)

**9 tests follow steps that now stop and ask for a switch.** This is the cost of the guards, and it is the thing to weigh before deciding them.

- 8 sign a file of 6 or 12 bytes as a public entry, which now needs `--short` (A4): `test_another_entry_under_the_id_asked_for` (`test_first_post.py`), and in `test_not_before.py` `test_a_host_with_no_header_for_the_block_gives_the_entry_alone`, `test_a_named_block_does_not_let_one_waiting_proof_replace_another`, `test_a_published_copy_and_a_fetched_copy_both_confirm_the_block`, `test_an_entry_with_no_stamp_yet_still_carries_its_block`, `test_the_header_of_another_block_is_left_behind`, `test_fetch_the_block_sign_it_stamp_it_and_the_checker_puts_it_between_two_blocks`, `test_the_signer_reads_the_block_from_the_file_and_writes_nothing_without_it`.
- 1 publishes an entry before it has a date, which now needs `--undated` (T2): `test_an_entry_published_before_its_block_gets_its_date_later` (`test_first_post.py`). Two of the eight above do the same after they sign.

That last test is the release saying that publishing before the block is a normal thing to do. The guard says it is the opening A1 needs. Both are true. Which one the tool should lean toward is the decision.

With the built-on rule alone (`python3 proposals/compare.py built_on_rule`), 183 of the 192 give the same result. That run was made before the two guards were written.

## Not run

- The header chain check on real Bitcoin headers. Its blocks are mined in the test.
- The second stamp of H4 at a real calendar. It is a mined block in the test.
- L6 from a fork, and anything else that takes GitHub.
- No tool was run on a Mac or on another Python. The release's own T8 says why that matters.

## Not shown

That any rule here is sound. The tests show each tool does what its fix says.
