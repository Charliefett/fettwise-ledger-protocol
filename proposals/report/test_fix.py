"""Tests for the proposed report fixes: R5, T1, F6. Each runs the shipped
checker and the proposed one on the same folder.

Run from the top folder:  python3 -m unittest proposals.report.test_fix -v
"""
import io
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from helpers import REAL, REAL_DIGEST, Case, box, fix, fp, digest_of, patching, run, tb   # noqa: E402

NEW = patching.load([fix("report")])["checker"]
ESC = "\x1b"
FAKE = "x)\n\nENTRIES\n  ok       id 4d4328d9711e  anchor 100\nSUMMARY: 1 entry files: 1 count, 0 invalid." + ESC + "[8m"


def sim(folder, entries, heights, source="test"):
    os.makedirs(os.path.join(folder, "entries"))
    for e in entries:
        with open(os.path.join(folder, "entries", e["id"].hex() + ".json"), "w") as f:
            json.dump(box.entry_to_json(e), f)
    with open(os.path.join(folder, box.TEST_ANCHORS_FILE), "w") as f:
        json.dump({"source": source, "anchors": {digest_of(e).hex(): h for e, h in zip(entries, heights)}}, f)
    return folder


def screen(checker, folder):
    out = io.StringIO()
    checker.print_report(checker.check_ledger(folder), out=out)
    return out.getvalue()


class Report(Case):

    def test_FIXED_R5_text_in_a_file_cannot_rewrite_the_report(self):
        e = tb.make_entry(tb.key(500), fp("x"))
        d = sim(os.path.join(self.tmp(), "l"), [e], [7], source=FAKE)
        old, new = screen(box, d), screen(NEW, d)
        self.assertIn(ESC, old)
        self.assertIn("\n  ok       id 4d4328d9711e  anchor 100\n", old)       # the fake line is on the screen
        self.assertNotIn(ESC, new)
        self.assertNotIn("\n  ok       id 4d4328d9711e", new)                 # it is not a line of its own
        self.assertIn("\\x1b[8m", new)                                        # it is shown as what it is
        self.assertEqual(len(new.splitlines()), len(screen(NEW, sim(os.path.join(self.tmp(), "m"), [e], [7])).splitlines()))

    def test_FIXED_R5_a_file_name_cannot_rewrite_the_report(self):
        e = tb.make_entry(tb.key(501), fp("y"))
        d = sim(os.path.join(self.tmp(), "l"), [e], [7])
        name = "a\n  ok       id feedfeedfeed  anchor 1" + ESC + "[8m.json"
        with open(os.path.join(d, "entries", name), "w") as f:
            f.write("{}")                                                     # not an entry: its name is printed
        old, new = screen(box, d), screen(NEW, d)
        self.assertIn(ESC, old)
        self.assertNotIn(ESC, new)
        self.assertNotIn("\n  ok       id feedfeedfeed", new)

    def test_SAME_a_clean_report_prints_the_same(self):
        self.assertEqual(screen(box, REAL), screen(NEW, REAL))

    def test_FIXED_T1_a_program_can_ask_for_every_entry_to_have_a_date(self):
        copy = os.path.join(self.tmp(), "copy")
        shutil.copytree(REAL, copy)
        self.assertEqual(run(NEW.main, "ledger", copy, "--require-dates")[0], 0)   # both real entries are dated
        os.remove(os.path.join(copy, box.PROOFS_DIR, REAL_DIGEST + ".ots"))
        self.assertEqual(run(box.main, "ledger", copy)[0], 0)                       # the trap
        self.assertEqual(run(NEW.main, "ledger", copy)[0], 0)                       # unchanged without the switch
        code, _, err = run(NEW.main, "ledger", copy, "--require-dates")
        self.assertEqual(code, 3)
        self.assertIn("NO DATE", err)

    def test_FIXED_F6_a_test_ledger_no_longer_ends_with_exit_code_0(self):
        e = tb.make_entry(tb.key(502), fp("z"))
        d = sim(os.path.join(self.tmp(), "l"), [e], [7])
        self.assertEqual(run(box.main, "ledger", d)[0], 0)                          # the break
        code, _, err = run(NEW.main, "ledger", d)
        self.assertEqual(code, 4)
        self.assertIn("NOT BITCOIN", err)
        self.assertEqual(run(NEW.main, "ledger", d, "--simulated")[0], 0)
        self.assertIs(json.loads(run(NEW.main, "ledger", d, "--json", "--simulated")[1])["simulated"], True)
        code, out, _ = run(NEW.main, "ledger", REAL, "--json")
        self.assertEqual(code, 0)
        self.assertIs(json.loads(out)["simulated"], False)

    def test_SAME_the_report_gains_one_field_and_loses_none(self):
        old, new = box.check_ledger(REAL), NEW.check_ledger(REAL)
        self.assertEqual((new.pop("simulated"), new.pop("refused_headers")), (False, {}))
        self.assertEqual(old, new)

    def test_FIXED_gap_37_a_header_that_is_not_used_is_always_reported(self):
        # The junk header of L1: 80 zero bytes under a height, nothing that
        # shows the height. No proof names it. The shipped checker says
        # nothing about it at all.
        copy = os.path.join(self.tmp(), "copy")
        shutil.copytree(REAL, copy)
        path = os.path.join(copy, box.HEADERS_FILE)
        with open(path) as f:
            obj = json.load(f)
        obj["headers"]["900000"] = "00" * 80
        with open(path, "w") as f:
            json.dump(obj, f)
        self.assertNotIn("900000", screen(box, copy))
        self.assertNotIn("900000", json.dumps(box.check_ledger(copy)))
        self.assertIn("900000", NEW.check_ledger(copy)["refused_headers"])
        self.assertIn("BLOCK HEADERS ON FILE THAT ARE NOT USED", screen(NEW, copy))
        self.assertIn("\n  block 900000  ", screen(NEW, copy))

    def test_HELD_an_invalid_ledger_still_ends_with_exit_code_1_whatever_the_switches(self):
        bad = tb.make_entry(tb.key(503), fp("w"))
        bad["sig"] = bytes(64)
        d = sim(os.path.join(self.tmp(), "l"), [bad], [7])
        for extra in ((), ("--simulated",), ("--require-dates",), ("--simulated", "--require-dates")):
            self.assertEqual(run(NEW.main, "ledger", d, *extra)[0], 1)
