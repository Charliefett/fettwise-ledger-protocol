# Breaks: the attack book

Every attack we know of against review release 0.2-review-1: who it hits, how it happens, how to prevent it today, and whether it works. We would rather publish these than have someone else find them.

**Where this comes from.** Two break attempts by the author's side, kept as tests:

- December 7 and 8, 2026: `v0.2/tests/test_break.py`, inside the signed release. Its open holes are in `v0.2/papers/known-gaps.md`.
- December 9, 2026: `breaks/test_attack_book.py`, run against this repository at `b58f046`. These findings are newer than the release, so they have no gap number yet. They go into `known-gaps.md` with the next release.
- December 9, 2026, later the same day: the pull request check, `tools/check_entries.py`, was fixed. It is outside the signed release, so it can change without a new one. L1 to L4 are held now. Three more holes in the check were found while it was fixed (L7 to L9), and the same change closes them.
- December 9, 2026, that evening: every step of the public guide (https://www.fettventures.com/ledger/guide) was run on a clean clone of this repository at `3fa7c77`. Seven traps came out of it (section T) and one limit of the build (section W). Nobody attacks in a trap. They have no gap number yet.
- December 9, 2026, that night: the first steps of `ENTRIES.md` were run at `6d2b975` on a Mac (macOS 15.5) with Apple's Python 3.9.6 and with Homebrew's Python 3.15.2, and on Linux with Python 3.13. One more trap came out of it (T8).
- December 15, 2026: every item in this book was gone through against this repository at `11bc694`, and `proposals/` now holds a written and tested fix, a design note or "stated limit" for each one (`proposals/README.md`). The fixes are not decided and nothing in `v0.2/` is changed. One more attack came out of the work (H4), and one trap was closed outside the release (T3).

**Run them yourself.**

```
python3 -m unittest breaks.test_attack_book -v            # from the top folder
cd v0.2 && python3 -m unittest tests.test_break -v
```

**How to read a status.**

| Status | Meaning | Test name |
| --- | --- | --- |
| Works | The attack succeeds today. | `BREAK`: the test passes when the attack works |
| Stated limit | It succeeds, and the papers already say the ledger does not show this. | `LIMIT` |
| Held | The attack fails. | `HELD` |
| Trap | Nobody attacks. The tools do what `SPEC.md` says, and a careful person is still caught. | `TRAP`: the test passes while the trap is there |
| Open | A hole in the design with nothing to run yet. | none |

**The count.** 18 attacks work. 5 are stated limits. 1 was tried on GitHub and held, with no test in this book (L6). 6 are open in the design with no test. 34 attempts held, 7 of them attacks on the pull request check that worked until it was fixed.

Counted on their own: 8 traps that need no attacker (section T), each with a test. One of them is closed (T3), so 7 are left. Three of them were wrong lines in this repository's own pages. Those lines are corrected, except one inside the signed release (T8).

No cryptographer has reviewed any of this (gap 29). An attack missing from this list is not an attack that fails.

---

## A. Attacks on the author of an entry

### A1. A copier gets the earlier date

- **How.** You sign an entry and show it, or the file, before your stamp is in a Bitcoin block. A stamp through the calendars can take hours. A copier signs the same fingerprint with their own key and reaches an earlier block, for example by paying for a Bitcoin transaction of their own. The checker names the copier first. Nothing warns you.
- **Prevent today.** Seal, anchor, then reveal. Show nothing until your proof reaches a block: not the file, not the fingerprint, not the entry. `signer.py sign` without `--sealed` writes a public entry into the ledger folder at once, so do not serve or sync that folder before the anchor.
- **Status.** Works: `test_BREAK_A1_a_copier_who_sees_the_fingerprint_before_the_anchor_is_first`. The prevention holds: `test_HELD_A1_seal_then_anchor_then_reveal`.

### A2. The first to anchor someone else's file is first

- **How.** A stranger fingerprints a file you wrote and never stamped. Their entry is valid and counts. If you stamp later, the checker names them first. The same happens when someone who saw your draft seals it early and reveals it after you publish (gap 23).
- **Prevent today.** Stamp before you show. The ledger says a key signed a fingerprint by a block. It does not say who wrote the file, and it says so (`SPEC.md`).
- **Status.** Stated limit: `test_LIMIT_A2_the_first_to_anchor_someone_elses_file_is_first`.

### A3. One changed byte is a different file

- **How.** A copier adds one space to your text. The fingerprint is different, so the ledger shows two unrelated entries and no priority line.
- **Prevent today.** Nothing in the ledger. Comparing two texts is outside it.
- **Status.** Stated limit: `test_LIMIT_A3_one_changed_byte_is_a_different_file_to_the_ledger`.

### A4. Short content is guessed from a public entry

- **How.** A public entry shows the SHA-256 of your file with nothing mixed in. The nonce is in the id, not in the fingerprint. If the file is short or predictable (a price, a name, yes or no), anyone can hash their guesses and find the one that matches. "The content stays with the author" is not true for a file like that.
- **Prevent today.** Add a line of random characters to a short file before you sign it, or keep the entry sealed.
- **Proposed, not decided.** Mix the nonce into the content fingerprint.
- **Status.** Works: `test_BREAK_A4_short_content_is_guessed_from_the_public_fingerprint`.

### A5. A thief plants a retirement that erases your later entries

- **How.** Someone copies your key file once (gap 39). They sign a retirement for your key, stamp it and keep it sealed. Nothing shows. You keep working for a year. Then they reveal it. Every entry you anchored after their stamp reads "does not count". The run still exits 0.
- **Prevent today.** Keep the key file off any disk a stranger or a program can read. There is no repair afterwards.
- **Proposed, not decided.** With one key, the ledger cannot tell the owner from a thief (gap 16). A second key that outranks the first (gap 19) is the lead.
- **Status.** Works: `test_BREAK_A5_a_thief_plants_a_sealed_retirement_that_erases_the_owners_later_entries`.

### A6. An author disowns entries that others built on

- **How.** The same move by the key's owner. An author stamps a retirement before their first entry and keeps it sealed. They publish, others build on it, and later they reveal the retirement. Their own entries stop counting. The entries built on them stay valid, and their authors are not told.
- **Prevent today.** Read an entry as a claim by a key, not as a promise that will stand. Keep your own copy of anything you build on.
- **Status.** Works: `test_BREAK_A6_an_author_disowns_entries_others_built_on`.

### A7. A key put back without its state file forks your own chain

- **How.** You keep `key.json` somewhere safe and delete the working folder. `state.json`, which holds the id of your last entry, goes with it. When you put the key back, the signer stops with "not a regular file". The quick fix, a state file that says there is no last entry, signs a second first entry. Both entries are flagged as a fork for good, and a fork is also the only trace a thief leaves.
- **Prevent today.** Keep `state.json` next to `key.json`. If it is gone, write it by hand with the id of your last entry before you sign: `{"last_id": "<64 hex characters>"}`.
- **Proposed, not decided.** The signer says what is missing and how to rebuild it.
- **Status.** Works: `test_BREAK_A7_a_key_put_back_without_its_state_file_forks_the_owners_chain`.

### A8. The file is lost, or saved again

- **How.** The ledger stores no file. If you lose yours, the entry proves that something existed and nobody can say what. If a program saves it again with other line endings or metadata, it no longer matches.
- **Prevent today.** Keep the exact bytes: a read-only copy, or a git commit.
- **Status.** Stated limit: `test_LIMIT_A8_a_file_saved_again_no_longer_matches_its_entry`.

### Gap 16 and gap 39. The key is copied

- **How.** The signer stores the key unencrypted. Whoever copies the file signs as you. Entries they anchor before you retire the key count.
- **Prevent today.** Treat every key made by this release as a review key.
- **Status.** Works: `test_KNOWN_OPEN_thief_before_retirement_still_counts` in `v0.2/tests/test_box.py`.

### Gap 19. The key is lost

- **How.** There is no recovery. You cannot sign again as that key, and you cannot retire it.
- **Status.** Open. Not designed.

### Gap 20. Two stamps land in one block

- **How.** Two entries with one fingerprint in the same block are a tie. The checker does not order them.
- **Status.** Works: `test_copy_loses_priority_and_same_block_is_a_tie` in `v0.2/tests/test_box.py`.

---

## B. Attacks on someone who builds on an entry

### F2. The entry you cite is dated late, or its proof is held back (gap 35)

- **How.** You build on entry T and your entry is anchored. If T is shown without a proof, or with a later date than yours, your entry is reported invalid, although your own anchor already shows T's id existed. T's author can do this by stamping late. A host can do it by holding back one proof. So can anyone who holds T's entry file and adds it to a folder without its proof.
- **Prevent today.** Cite only entries that already have a date on the same host (`ENTRIES.md`).
- **Proposed, not decided.** Another entry's date no longer makes an entry invalid. The citing entry keeps its own date and counts, and the report says the cited entry has no date or a later one. The cited entry gets no date from the link. Written and tested in `proposals/built_on_rule/`: 8 added and 3 removed lines of `checker.py`, to go into the next release if it is decided.
- **Status.** Works: `test_BREAK_F2_author_of_a_cited_entry_invalidates_the_citer`, `test_BREAK_F2_host_withholding_a_cited_proof_turns_an_honest_entry_invalid`. With the proposed rule both fail: `test_FIXED_F2_the_author_of_a_cited_entry_cannot_invalidate_the_citer`, `test_FIXED_F2_a_host_withholding_a_cited_proof_cannot_invalidate_the_citer`.

See also H3 and H4: a host can do this inside your own copy, and a later fetch does not undo it.

---

## R. Attacks on a reader

A ledger folder is one view. Nothing in it says what was left out.

### R1. A host hides a retirement, and a stolen key's entries count

- **How.** A key is stolen and its owner retires it. A host serves the thief's later entry and leaves out the retirement. In that view the thief's entry counts, with no flag.
- **Prevent today.** Check a key on more than one host before you rely on it.
- **Status.** Works: `test_BREAK_R1_a_host_that_hides_a_retirement_makes_the_stolen_keys_entries_count`.

### R2. A host hides the earlier entry

- **How.** Two entries have one fingerprint. A host leaves out the earlier one. The later one reads as the only one.
- **Prevent today.** As R1.
- **Status.** Works: `test_BREAK_R2_a_host_that_hides_the_earlier_entry_shows_the_copy_alone`.

### R3. One key shows two histories

- **How.** A key signs "I will pay 100" for one reader and "I will pay 1" for another. Each folder checks clean. The fork flag appears only when both entries are in the same folder.
- **Prevent today.** As R1. Share copies.
- **Proposed, not decided, for R1 to R3.** Nothing in v0.2 lets a reader learn what a host leaves out. `SPEC.md` section 11 lists it under "does not cover": no index, no listing, no rule for many hosts.
- **Status.** Works: `test_BREAK_R3_one_key_shows_two_histories_and_each_view_is_clean`.

### R4. One of many sealed guesses is revealed

- **How.** Someone seals "team A wins", "team B wins" and "team C wins" with three throwaway keys, then reveals the one that came true. The ledger shows one clean entry and no trace of the others.
- **Prevent today.** A revealed seal shows the file existed by that block. It does not show it was the only guess. The core paper says so.
- **Status.** Stated limit: `test_LIMIT_R4_one_of_many_sealed_guesses_is_revealed_and_the_rest_leave_no_trace`.

### R5. Text inside a file rewrites the report on your screen

- **How.** The checker prints two things from the folder as they are: the `source` string of `bitcoin-headers.json`, and file names. A new line and a terminal control code inside either one put a fake "ok" report on the screen and hide the real lines after it. The exit code and `--json` are not fooled.
- **Prevent today.** Go by the exit code or `--json`. To see what is really printed: `python3 checker.py ledger <folder> | cat -v`. Exit code 0 means nothing is invalid. It does not mean every entry has a date (T1).
- **Proposed, not decided.** Print only plain characters from a file, as the checker already does for calendar addresses.
- **Status.** Works: `test_BREAK_R5_text_in_the_headers_file_rewrites_the_report_a_person_reads`, `test_BREAK_R5_a_file_name_carries_control_codes_into_the_report`.

### R6. A forged block with enough work gives any date since 2013

- **How.** The checker does not show that a block header is in Bitcoin's chain. A header that is not in the chain passes if it carries the work the floor asks for, about 2^76 hashes, which `SPEC.md` puts at one eighth of the work of block 979155. Whoever does that work picks the height the block states, down to 227931 (2013), and the time printed beside it. One such block can date any number of entries made beforehand.
- **Prevent today.** Compare every block hash the checker prints with a Bitcoin node or two block explorers. The checker says this on every run. A date nobody compared is not a date.
- **Proposed in `SPEC.md`.** Carry a chain of headers, or ask a Bitcoin node.
- **Status.** Works at the floor's price: `test_BREAK_R6_only_the_work_floor_stands_between_a_forger_and_any_date_since_2013`. The test lowers the floor to do it. With the floor as shipped, the same files give no date.

### R7. A real stamp into an older block gets no date

- **How.** The other side of the floor. A real Bitcoin block mined at a difficulty under about 17.6 trillion is refused, so an OpenTimestamps proof somebody already holds from before late August 2020 gives no date here.
- **Prevent today.** Nothing. Lowering the floor makes R6 cheaper.
- **Status.** Stated limit: `test_LIMIT_R7_a_real_block_mined_at_a_difficulty_under_17_6_trillion_is_refused`.

### F6. A test ledger passes (gap 36)

- **How.** A folder whose block heights are simulated exits 0, and its entries read as valid and counted. The only sign a program can read is a free-text note.
- **Prevent today.** Read the "Anchors:" line. Trust a date only from `proofs/`.
- **Status.** Works: `test_BREAK_F6_simulated_heights_pass_with_exit_code_0`.

---

## H. Attacks on a member's own copy

`host.py fetch` checks every file before it writes. It also never replaces a proof that names a Bitcoin block, and that is the hole.

### H1. A host pins a later date in your copy

- **How.** An entry's proof reaches two blocks through two calendars. A host serves the proof with the earlier path cut off. Your copy takes the later date. When you fetch again from an honest host, the tool keeps the proof it has. Shown on the first entry of this ledger: 979432 in place of 979414.
- **Prevent today.** Fetch into an empty folder from a second host and compare the anchors. If they differ, delete the proof file in your copy and fetch again.
- **Status.** Works, on real data: `test_BREAK_H1_a_host_pins_a_later_date_in_a_members_copy`.

### H2. A host pins no date at all

- **How.** Anyone can write a proof file that says "this stamp is the merkle root of block N". It dates nothing. A host that serves it with a real entry gets it stored, because the entry is real. From then on your copy has no date for that entry, the run fails, and a fetch from an honest host keeps the bad proof.
- **Prevent today.** As H1.
- **Status.** Works, on real data: `test_BREAK_H2_a_host_pins_no_date_at_all_with_a_proof_anyone_can_write`.

### H3. A cut proof makes an honest entry invalid in your copy

- **How.** H1 and F2 together. Entry V builds on entry T. A host cuts T's proof so that T reads later than V. In your copy V is invalid, and fetching T again from an honest host does not repair it.
- **Prevent today.** As H1.
- **Proposed, not decided, for H1 to H3.** Keep whichever proof gives the earlier checked block, or merge the two.
- **Status.** Works: `test_BREAK_H3_a_cut_proof_from_a_host_makes_an_honest_citing_entry_invalid_for_good`. With the rule proposed for F2 the citing entry stays valid, and what is left is H1: `test_FIXED_H3_a_cut_proof_from_a_host_cannot_invalidate_a_citing_entry`.

### H4. A late proof of your last entry makes your next entry invalid, and voids your retirement

- **How.** H3 with one author. Your entry a has a date. Your next entry b follows a and is in a later block. A host serves a with a proof that reads later than b: the proof with its earlier path cut off (H1), or a new one, because anyone who knows a's stamp digest can stamp it again and stamping needs no key (`SPEC.md`, section 5). In a member's copy b is invalid, with "previous entry is anchored later than this one", and fetching a again from an honest host does not repair it. You do the same to yourself if you stamp a after b.
- **The retirement.** The signer chains a retirement to the key's last entry, so b can be the retirement. A thief with a stolen key stamps your last entry again and serves it with the late proof. In a copy that took that proof first, your retirement is invalid and has no effect, and the thief's later entries count. Asking a second host about the key, which is what R1 says to do, does not help: the retirement arrives and stays invalid.
- **Prevent today.** As H1: fetch into an empty folder from a second host and compare the anchors. Wait for an entry's proof to reach a block before you sign the next one.
- **Proposed, not decided.** The rule proposed for F2 covers this line too (`proposals/built_on_rule/`, part B). With it the retirement takes effect and the thief's entry does not count. Your own last entry is still pinned at the late date in that copy, which is H1.
- **Status.** Works: `test_BREAK_H4_a_cut_proof_from_a_host_makes_the_owners_own_next_entry_invalid`, `test_BREAK_H4_a_late_proof_voids_a_retirement_and_an_honest_host_does_not_heal_it`. Found on December 15, 2026. No gap number yet. The second stamp is a mined block, as in the other mined tests: it was not made at a real calendar. With the proposed rule both fail: `test_FOUND_a_cut_proof_makes_the_owners_own_next_entry_invalid`, `test_FOUND_a_late_proof_voids_a_retirement_and_an_honest_host_does_not_heal_it`.

---

## L. Attacks on a host that takes entries by pull request

This repository is such a host. `tools/check_entries.py` runs on every pull request that touches `ledger/`. A pass is not a review. Each of these needs the host to merge without reading the whole change.

L1 to L4 worked on December 9, 2026. L7 to L9 were found while those were fixed. The check was changed the same day and refuses all seven now. L6 was tried on GitHub the same day. It worked once, and held after a repository setting was added.

### L1. One junk header passed, then blocked every later pull request

- **How.** A pull request added a line to `bitcoin-headers.json`: any height, 80 zero bytes, nothing that shows a height. The check passed and the checker said nothing about it (gap 37). After the merge, the tools dropped that line whenever they wrote the file, as they are built to. The check read that as "block was changed or removed", so every pull request made by following `ENTRIES.md` failed until the host repaired the file by hand.
- **Fixed.** A block header that a pull request adds has to show its height, and a proof or a not-before block in the folder has to arrive at it.
- **Status.** Held: `test_HELD_L1_a_header_that_nothing_uses_is_refused`.

### L2. A pull request rewrote the line every reader sees

- **How.** The check compared headers and heights in `bitcoin-headers.json`, not the `source` string. A pull request set it to the text of R5 and passed. After the merge, everyone who ran the checker on this repository would have seen it.
- **Fixed.** Nothing in `bitcoin-headers.json` may change but its block headers, which may only be added. An author whose tools rewrote the `source` line puts it back as it is on the main branch.
- **Status.** Held: `test_HELD_L2_the_source_line_every_reader_sees_cannot_be_rewritten`. R5 itself is in the checker and still works.

### L3. A copy under another name passed

- **How.** A pull request added a copy of an existing entry under a file name that sorts first. The check passed. The report then listed the real file as the extra copy.
- **Fixed.** An entry file has to be named by its id, and no entry may be stored twice.
- **Status.** Held: `test_HELD_L3_a_copy_of_an_entry_under_another_name_is_refused`.

### L4. A rewritten host list and a proof of nothing passed

- **How.** `HOSTS.md` could change in any way, so a pull request that added an entry could also replace the list of hosts. It could add proof files that no entry uses.
- **Fixed.** A pull request that touches `ledger/` may change nothing outside it. A change to `HOSTS.md` goes in a pull request of its own, which the check does not run on and the host reads. A proof file has to be named by its stamp digest, and an entry in the folder has to have that stamp digest.
- **What that rules out.** This host does not take a proof without its entry. Someone who seals keeps the proof and sends it with the entry at the reveal.
- **Status.** Held: `test_HELD_L4_a_rewritten_hosts_list_and_a_proof_of_nothing_are_refused`.

### L6. The pull request brings its own workflow

- **How.** GitHub runs a `pull_request` workflow from the file in the pull request, not from the main branch. A pull request can change `.github/workflows/entries.yml` so that the check does nothing and still shows green. The script takes the checker from the main branch, but the workflow that called the script did not come from there.
- **Fixed.** The workflow uses the `pull_request_target` event. GitHub takes that workflow from the default branch, so a pull request cannot change it. The pull request's files are checked out as data and nothing from them is run. The run fails if the merge GitHub gives is not of the pull request and the target branch as they stand.
- **Tried, and it worked the first time.** On December 9, 2026, test pull request 8 replaced the workflow with one that does nothing and added a junk file under `ledger/`. GitHub blocks `pull_request_target` on a public repository unless an Actions policy allows it. The check from the main branch did not start. The pull request's own workflow ran and showed green.
- **Tried again, and it held.** The host added an Actions policy that allows `pull_request_target` for `.github/workflows/entries.yml` and no other event. The same pull request went red, with `FAIL changed: .github/workflows/entries.yml` and `FAIL not an entry or a proof: ledger/l6-test-junk.txt`. The pull request's own workflow did not start. The green mark from the first try stayed listed beside the red one, because it was the same commit.
- **What a host has to do.** The policy is a setting on the repository, not a file in it. A copy or a fork of this repository does not carry it. A host on GitHub adds it under Settings, Actions, Policies, then opens a pull request like number 8 and reads the result. Without the policy the check never starts and a pull request can show green.
- **Status.** Held on GitHub, for a pull request from a branch of this repository. Not tried from a fork. Not tried with a second workflow file that names its job `check`. There is no test in this book, because it takes GitHub to run it. With this event GitHub no longer holds runs from first-time contributors.

### L7. A file name drew its own report

- **How.** The check printed file names as they are. A name with a new line and a terminal control code put "PASS" on the screen of a host who ran the check by hand, and hid the real last line. The exit code was not fooled, so the check on GitHub stayed red.
- **Fixed.** The check prints plain characters only.
- **Status.** Held: `test_HELD_L7_text_from_a_pull_request_cannot_draw_its_own_report`.

### L8. A link to a folder and an empty folder went unseen

- **How.** The check compared files. A link to a folder is not a file, and neither is the empty folder that a pointer to another repository (a submodule) leaves in a checkout. A pull request could add either one anywhere and pass.
- **Fixed.** The check sees folders and links, and refuses a new one.
- **Status.** Held: `test_HELD_L8_a_link_to_a_folder_and_an_empty_folder_are_seen`. The test makes an empty folder. A real submodule pointer, checked out with git, left such a folder and was refused. It was not run on GitHub.

### L9. A name that ends in a new line was let in unread

- **How.** A file named `<64 hex>.json` followed by a new line fitted the pattern for a new entry. The checker reads only names that end in `.json`, so it skipped the file. A pull request could put a file holding anything into `ledger/` and pass. The same for a proof.
- **Fixed.** The whole name has to fit the pattern.
- **Status.** Held: `test_HELD_L9_a_name_that_ends_in_a_new_line_is_not_taken_for_an_entry`.

- **Prevent today, for L6 and for whatever is not found yet.** The host reads every changed file, runs `python3 tools/check_entries.py` from a clean clone of the main branch, goes by its exit code, and compares each block hash with a Bitcoin node, as `ENTRIES.md` says.
- **Not looked at.** The check compares what files hold, not whether a file is marked as a program. A pull request can set that mark and pass. Nothing in this repository is run that way.

What the check also stops: `test_HELD_L5_a_pull_request_cannot_change_remove_or_smuggle`. A changed or respaced entry, a removed file, a replaced header, a changed checker, a content file, a link, an entry with no stamp, and an entry with a changed signature all fail. An honest pull request still passes: `test_an_honest_pull_request_still_passes` replays the second entry of this ledger.

---

## T. Traps: nobody attacks, and a careful person is still caught

Found on December 9, 2026, while every step of the public guide was run on a clean clone of this repository at `3fa7c77`. In each of these the tools do what `SPEC.md` says. They are listed because a person who follows the steps can walk into them alone, and because an attacker can lean on the first two. T8 was found later that night, on a Mac.

### T1. Exit code 0 does not mean every entry has a date

- **How.** A proof file is missing, still waiting at the calendars, or names a block with no header on file. The entry reads `no date`, the summary reads `1 unanchored`, and `checker.py ledger` still ends with exit code 0. The exit code is 1 only when an entry is invalid or a proof file is bad. A script that goes by the exit code alone takes an undated entry for a dated one. A host can cause it by leaving one proof out.
- **Prevent today.** Read each entry's line: `ok` with an anchor number is a date, and `no date` is not. A program reads `summary.unanchored` in the `--json` report and wants 0. `tools/check_entries.py` does that for a pull request.
- **Proposed, not decided.** A way to ask the checker to fail when any entry has no date.
- **Status.** Works: `test_TRAP_T1_exit_code_0_with_an_entry_that_has_no_date`.

### T2. The host tool publishes an entry that has no date

- **How.** `host.py publish` copies an entry whose proof is missing. It prints `proof    none there. No date from this source.` and ends with exit code 0. The entry is then in the folder a web server serves, public and undated, which is the opening A1 needs. `host.py fetch` does the same in the other direction: a host can serve an entry without its proof (`SPEC.md`, section 11), the fetch ends with exit code 0, and the member's copy reads `no date`.
- **Prevent today.** Before you publish, run `python3 checker.py ledger <your ledger>` and publish only an entry that reads `ok` with an anchor. After a fetch, read the lines it prints. The pull request check refuses an entry with no date (`ENTRIES.md`).
- **Proposed, not decided.** `publish` refuses an entry with no date unless it is told to go on.
- **Status.** Works: `test_TRAP_T2_the_host_tool_publishes_an_entry_that_has_no_date`.

### T3. The ignore rule named two folders

- **How.** The top `.gitignore` kept `v0.2/me/` and `v0.2/myledger/` out of git, the names `ENTRIES.md` uses, and nothing else. A key folder made with another `--home` name was not ignored. Neither was your content file, a host folder, or a copy you fetched beside them. `git add -A` or `git add .` staged all of it, and a push made it public. The pull request check then failed with `not an entry or a proof`, and by then the key file was already on GitHub.
- **Fixed.** On December 15, 2026 the top `.gitignore` was widened: everything inside `v0.2/` that is not part of the release is ignored. `.gitignore` is outside the signed release, so it could change without a new one.
- **What that does not reach.** A key folder made outside `v0.2/`. Stage with `git add ledger/` and nothing else, and read `git status` before you commit (`ENTRIES.md`). A key file that was pushed is a copied key: retire the key.
- **Status.** Held: `test_HELD_T3_the_ignore_rule_covers_whatever_is_made_inside_the_release_folder`.

### T4. The signer cannot print its help without coincurve

- **How.** `signer.py` imports the `coincurve` library on its first lines. Without it every signer command stops with `ModuleNotFoundError: No module named 'coincurve'`, `--help` included. The checker, the stamper and the host tool need nothing installed.
- **Prevent today.** Install `coincurve` first, the way `ENTRIES.md` says (T8). Nothing is lost by the stop.
- **Status.** Works: `test_TRAP_T4_the_signer_cannot_print_its_help_without_coincurve`.

### T5. Every run of sign is a new entry, and a retired key still signs

- **How.** `signer.py sign` on the same file twice makes two entries with two ids. There is no unsign. Your next entry is chained to the second one, so leaving the second out shows as a chain gap. And `signer.py retire` only signs the retirement: the signer goes on signing with that key afterwards. Entries anchored after the retirement do not count (`SPEC.md`, section 7), and nothing says so when they are signed.
- **Prevent today.** Sign once, and write down the entry id the first time. After `retire`, stop using the key.
- **Proposed, not decided.** The signer says when this key has already signed the same fingerprint, and stops once the key has signed its retirement.
- **Status.** Works: `test_TRAP_T5_every_run_of_sign_is_a_new_entry_and_a_retired_key_still_signs`.

### T6. The release folder stops matching once a tool has run

- **How.** `README.md` shows that `v0.2/` is the signed release file with `diff -r`, and it said that no output means they match. That holds on a fresh clone and after the checker has run. The host tool and the signer import the other tools, and most Pythons then leave a `v0.2/__pycache__/` folder. From then on the same command prints `Only in v0.2: __pycache__`. Seen with Python 3.13 on Linux and with Homebrew's Python on a Mac. Apple's own Python (`/usr/bin/python3`) keeps its cache in another place and the command stays silent. With any Python, after the steps in `ENTRIES.md` it also lists `me`, `myledger` and your own files. A reader who expects silence sees a difference and cannot tell whether it matters.
- **Corrected.** `README.md` now says which lines are yours.
- **Status.** Works: `test_TRAP_T6_the_release_folder_is_not_byte_for_byte_once_a_tool_has_run`. The test is skipped on a Python that keeps its cache elsewhere.

### T7. The pull request check fails on the folder you made the entry in

- **How.** `tools/check_entries.py` reads every file in both folders, ignored by git or not. That is on purpose: a pull request cannot hide a file from it (L8). `ENTRIES.md` said to run it with "your branch" as the second folder. Run on the clone the entry was made in, it fails on `v0.2/me/` and `v0.2/myledger/`, and on `v0.2/__pycache__/` where Python left one (T6), with one line for each file. It prints file names and never what a file holds.
- **Corrected.** `ENTRIES.md` now gives the commands for two clean checkouts.
- **Status.** Works: `test_TRAP_T7_the_pull_request_check_fails_on_the_folder_an_entry_was_made_in`.

### T8. The install step stops before the first tool runs

- **How.** `ENTRIES.md` and the guide began with `pip install coincurve`. A Mac with Apple's Python has no `pip` command, and the step stops with `command not found: pip`. Homebrew's Python refuses the install with `externally-managed-environment`. And `coincurve` 21.0.0 has no build for Python 3.15: the install fails there inside a virtual environment too, so the signer does not run on that Python at all. Seen on macOS 15.5 with Apple's Python 3.9.6 and Homebrew's Python 3.15.2. The checker, the stamper and the host tool need nothing installed, and they ran on both.
- **Prevent today.** Make a virtual environment with a Python that `coincurve` has a build for, and install with `python3 -m pip` (`ENTRIES.md`). Tried and working: Python 3.9.6 on a Mac, Python 3.13 on Linux.
- **Corrected.** `ENTRIES.md` now starts with a virtual environment and says which Pythons were tried. The top `.gitignore` names `.venv/`: Python 3.9 leaves that folder unignored, and `git add -A` would stage it.
- **Not corrected.** `v0.2/README.md` is inside the signed release and still says `pip install coincurve`. It changes with the next release.
- **Status.** Works: `test_TRAP_T8_the_release_readme_still_gives_the_plain_install_line`. The failures themselves depend on the machine and have no test.

---

## W. The whole ledger: open in the design, nothing to run

| Gap | What is open |
| --- | --- |
| 17 | One person, many keys. Rings of keys that cite each other. |
| 18 | Flooding the ledger with entries. |
| 21 | Calendars can refuse a stamp. They cannot forge one. The tool needs two to accept. |
| 22 | Nobody is paid to host. Any copy can be the next host. |
| 29 | No cryptographer has reviewed v0.2. |

Open in the build: gap 37 (a header whose height proof fails is reported only when something names it; L1 used this), gap 38 (the checker reads a block's first transaction only as far as its input script), gap 39 (the key is stored unencrypted; A5 and gap 16 start here).

Open in the build, with no gap number yet: **the headers file does not split.** `bitcoin-headers.json` is one file for a whole ledger folder, and every fetch downloads all of it. In this repository it was 7,975 bytes with three blocks and it is 10,079 bytes with four, so a block adds about 2.1 to 2.7 KB. Entries dated by the same block share one header. Bitcoin makes about 52,560 blocks a year. If every one of them dated an entry on one host, the file would gain 110 to 140 MB a year. That is a sum, not a measurement. Nothing in v0.2 splits the file.

---

## Tried and held

25 tests named HELD in `v0.2/tests/test_break.py`, and 10 in `breaks/test_attack_book.py`. Nine of the ten are attacks that were tried. The tenth is the trap T3, closed on December 15, 2026.

- **Moving a real stamp to another block.** The first real stamp filed under block 979000, or under block 0, gets no date. An entry cannot claim it was signed after a block that does not exist. A host fetch does not carry a relabeled header into a member's copy, and a host cannot hold a header's place in a copy.
- **Passing off a block as a block of another height.** A node inside the merkle tree offered as the first transaction, the transaction with its witness data, another transaction or another path, a transaction that states the height but is not in the block, a block from before blocks stated their height, a header without the work, a cheap made-up block.
- **Taking priority without the content, and backdating a retirement with a stolen key.**
- **Forged and reused signatures.** A forged signature, a malleated signature, a swapped signed field, a signature replayed from another entry, another entry's proof, a duplicate JSON key, uppercase hex.
- **A copier against an author who seals first** (A1).
- **A pull request that changes, removes or smuggles a file** (L5).
- **A pull request with a junk header, a rewritten source line, a copy of an entry, a rewritten host list, a proof of nothing, a file name that draws a report, a hidden folder or link, or a name that ends in a new line** (L1 to L4, L7 to L9). Each of these worked until the check was fixed on December 9, 2026.

The tests in `test_box.py`, `test_stamper.py`, `test_first_post.py` and `test_not_before.py` cover more. `v0.2/README.md` lists what they show.

## Report a break

Open an issue in this repository with:

1. What you did, as commands or as a test.
2. What the checker said.
3. What it should have said, and why.

A failing test is the best report. Wrong claims in the papers and prior work that already does this are wanted as much as broken code.
