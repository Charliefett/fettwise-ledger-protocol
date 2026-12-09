"""The first post and the first host, start to finish. Working construction v0.2.

Run from the box folder:   python3 -m unittest discover -s tests -v

The five steps, in order:
  1. sign the release file
  2. stamp the file and its signature together
  3. check it with a checker from a clean checkout (checker.py alone, nothing else)
  4. publish the entry on a host, fetch it back, check the fetched copy offline
  5. check the same entry from the member's copy with the host unreachable

Nothing here touches the internet. The calendars, the block explorers, the
blocks and the host are made up and run on 127.0.0.1. Made-up blocks are
easy blocks, so these tests lower the checker's work floor for themselves
and say so. The release file is a stand-in and the key is a throwaway.
"""
import functools
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

import checker as box          # noqa: E402
import host                    # noqa: E402
import signer                  # noqa: E402
import stamper                 # noqa: E402
from test_stamper import FakeNet, block, headers_json, lower_work_floor, made_up_proof, mine, quiet   # noqa: E402

REAL_FLOOR = box.MAX_TARGET
RELEASE = (b"STAND-IN RELEASE FILE for the first-post test.\n"
           b"This is not the release. It claims nothing.\n")
# Run a checker that lives alone in a folder, with the work floor it is told.
EASY_DRIVER = ("import sys; sys.path.insert(0, sys.argv[1]); import checker; "
               "checker.MAX_TARGET = 2**255; checker.BIP34_HEIGHT = 0; sys.exit(checker.main(sys.argv[2:]))")


class _QuietStatic(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def serve_folder(case, folder):
    """A plain static web server over a folder. Returns (url, stop)."""
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(_QuietStatic, directory=folder))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stopped = []

    def stop():
        if not stopped:
            stopped.append(True)
            server.shutdown()
            server.server_close()

    case.addCleanup(stop)
    return "http://127.0.0.1:%d" % server.server_address[1], stop


def read_folder(folder):
    """{served path: bytes} for every file under a host folder."""
    out = {}
    for base, _, names in os.walk(folder):
        for name in names:
            full = os.path.join(base, name)
            with open(full, "rb") as f:
                out["/" + os.path.relpath(full, folder).replace(os.sep, "/")] = f.read()
    return out


class Pipe(unittest.TestCase):
    """Shared steps. Holds no tests of its own."""

    def setUp(self):
        lower_work_floor(self)                         # made-up easy blocks only
        self.net = FakeNet(self)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.home = os.path.join(self.tmp, "author")
        self.ledger = os.path.join(self.tmp, "ledger")
        self.hostdir = os.path.join(self.tmp, "host")
        self.member = os.path.join(self.tmp, "member")
        self.release = os.path.join(self.tmp, "release.txt")
        with open(self.release, "wb") as f:
            f.write(RELEASE)
        # A clean checkout, as far as checking goes: checker.py and nothing else.
        self.clean = os.path.join(self.tmp, "clean-checkout")
        os.makedirs(self.clean)
        shutil.copy(os.path.join(ROOT, "checker.py"), self.clean)
        self.cals = None

    # -- the author's side

    def sign(self, path=None):
        """Step 1. Returns (entry id, stamp digest, stamp file)."""
        if not os.path.exists(os.path.join(self.home, "release", "key.json")):
            code, text = quiet(signer.main, ["--home", self.home, "--ledger", self.ledger,
                                             "keygen", "release"])
            self.assertEqual(code, 0, text)
        code, text = quiet(signer.main, ["--home", self.home, "--ledger", self.ledger,
                                         "sign", "release", path or self.release])
        self.assertEqual(code, 0, text)
        eid = re.search(r"entry ([0-9a-f]{64})", text).group(1)
        digest = re.search(r"stamp digest ([0-9a-f]{64})", text).group(1)
        stamp_file = re.search(r"The stamp file is (\S+)", text).group(1)
        return eid, digest, stamp_file

    def stamp(self, stamp_file):
        """Step 2, first half: the calendars take the commitment. No block yet."""
        self.cals = [self.net.calendar(), self.net.calendar()]
        code, text = quiet(stamper.main, ["stamp", "--ledger", self.ledger, *self.cal_args(), stamp_file])
        self.assertEqual(code, 0, text)

    def cal_args(self):
        return [a for c in self.cals for a in ("--calendar", c.url)]

    def confirm(self, height=700):
        """Step 2, second half: Bitcoin (made up) takes it; the proof and headers come back."""
        self.cals[0].mine(height)
        self.cals[1].mine(height + 3)
        code, text = quiet(stamper.main, ["upgrade", "--ledger", self.ledger, *self.cal_args()])
        self.assertEqual(code, 0, text)
        code, text = quiet(stamper.main, ["headers", "--ledger", self.ledger,
                                          "--explorer", self.net.explorer(),
                                          "--explorer", self.net.explorer()])
        self.assertEqual(code, 0, text)
        return height

    def posted(self):
        """Steps 1 and 2 together. Returns (entry id, stamp digest, block height)."""
        eid, digest, stamp_file = self.sign()
        self.stamp(stamp_file)
        return eid, digest, self.confirm()

    def publish(self, eid, content=True):
        argv = ["publish", "--ledger", self.ledger, "--to", self.hostdir, eid]
        return quiet(host.main, argv + (["--content", self.release] if content else []))

    def fetch(self, url, eid, to=None, content=True):
        argv = ["fetch", "--from", url, "--to", to or self.member, eid]
        return quiet(host.main, argv + (["--content"] if content else []))

    # -- the checker, from a clean checkout

    def clean_checker(self, *argv, easy_blocks=False):
        """Run the checker that lives alone in self.clean, in its own process.

        easy_blocks=False is the checker exactly as it is. easy_blocks=True
        lowers its work floor so that this test's made-up blocks can count."""
        if easy_blocks:
            cmd = [sys.executable, "-I", "-S", "-B", "-c", EASY_DRIVER, self.clean, *argv]
        else:
            cmd = [sys.executable, "-I", "-S", "-B", os.path.join(self.clean, "checker.py"), *argv]
        return subprocess.run(cmd, cwd=self.clean, capture_output=True, text=True,
                              env={"PATH": os.defpath})

    def clean_row(self, folder, eid, easy_blocks=True):
        run = self.clean_checker("ledger", folder, "--json", easy_blocks=easy_blocks)
        rows = {r["id"]: r for r in json.loads(run.stdout)["entries"]}
        return run.returncode, rows[eid]

    def row(self, folder, eid):
        return {r["id"]: r for r in box.check_ledger(folder)["entries"]}[eid]

    def assert_checks_from(self, folder, eid, height, content):
        """The whole verdict, from a clean checkout: signed, dated, and this content."""
        self.assertEqual(os.listdir(self.clean), ["checker.py"])
        code, row = self.clean_row(folder, eid)
        self.assertEqual((code, row["status"], row["anchor"], row["counts"]), (0, "valid", height, True))
        entry_file = os.path.join(folder, "entries", eid + ".json")
        run = self.clean_checker("content", entry_file, content)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("match: this file is the content the entry points to", run.stdout)


class FirstPost(Pipe):

    def test_the_five_steps(self):
        # 1. Sign the release file.
        eid, digest, stamp_file = self.sign()
        with open(os.path.join(self.ledger, "entries", eid + ".json")) as f:
            entry = json.load(f)
        self.assertEqual(entry["content_fp"], box.sha256(RELEASE).hex())
        self.assertEqual(self.clean_checker("entry", os.path.join(
            self.ledger, "entries", eid + ".json")).returncode, 0)

        # 2. Stamp the file and its signature together. What is stamped is
        #    label | id | signature, and the id holds the file's fingerprint.
        with open(stamp_file, "rb") as f:
            stamped = f.read()
        self.assertEqual(stamped, box.STAMP_LABEL + bytes.fromhex(entry["id"]) + bytes.fromhex(entry["sig"]))
        self.assertEqual(box.sha256(stamped).hex(), digest)
        self.stamp(stamp_file)
        sent = [body for c in self.cals for body in c.got]
        self.assertEqual(len(sent), 2)
        self.assertNotIn(bytes.fromhex(digest), sent)             # a calendar sees a salted commitment only
        self.assertIsNone(self.clean_row(self.ledger, eid)[1]["anchor"])     # stamped is not dated
        height = self.confirm()

        # 3. Check it with the checker from a clean checkout.
        self.assert_checks_from(self.ledger, eid, height, self.release)
        #    The checker exactly as it is gives no date from a made-up block.
        code, row = self.clean_row(self.ledger, eid, easy_blocks=False)
        self.assertEqual((row["status"], row["anchor"]), ("valid", None))
        self.assertEqual(code, 1)

        # 4. Publish the entry on a host, fetch it back, check the fetched copy offline.
        code, text = self.publish(eid)
        self.assertEqual(code, 0, text)
        url, stop_host = serve_folder(self, self.hostdir)
        code, text = self.fetch(url, eid)
        self.assertEqual(code, 0, text)
        self.assertIn(f"arrives at block {height}", text)
        fetched_content = os.path.join(self.member, "content", box.sha256(RELEASE).hex())
        self.assert_checks_from(self.member, eid, height, fetched_content)
        got, served = read_folder(self.member), read_folder(self.hostdir)
        self.assertEqual(json.loads(got.pop("/bitcoin-headers.json"))["headers"],      # the same headers;
                         json.loads(served.pop("/bitcoin-headers.json"))["headers"])   # the source note differs
        self.assertEqual(got, served)                             # every other file, byte for byte
        self.assertFalse(os.path.exists(os.path.join(self.member, "key.json")))

        # 5. The host is unreachable. The member's copy checks the same.
        stop_host()
        elsewhere = os.path.join(self.tmp, "elsewhere")
        code, text = self.fetch(url, eid, to=elsewhere)
        self.assertEqual(code, 1)
        self.assertIn("cannot reach the host", text)
        self.assertFalse(os.path.exists(elsewhere))
        shutil.rmtree(self.hostdir)                               # and its files are gone
        shutil.rmtree(self.ledger)                                # and so are the author's
        shutil.rmtree(self.home)
        self.assert_checks_from(self.member, eid, height, fetched_content)

    def test_a_member_copy_can_be_the_next_host(self):
        eid, _, height = self.posted()
        self.assertEqual(self.publish(eid)[0], 0)
        url, stop_host = serve_folder(self, self.hostdir)
        self.assertEqual(self.fetch(url, eid)[0], 0)
        stop_host()
        shutil.rmtree(self.hostdir)
        second_url, _ = serve_folder(self, self.member)           # the member serves their own copy
        third = os.path.join(self.tmp, "third")
        code, text = self.fetch(second_url, eid, to=third)
        self.assertEqual(code, 0, text)
        self.assert_checks_from(third, eid, height, os.path.join(third, "content", box.sha256(RELEASE).hex()))

    def test_an_entry_published_before_its_block_gets_its_date_later(self):
        eid, digest, stamp_file = self.sign()
        self.stamp(stamp_file)
        self.assertEqual(self.publish(eid)[0], 0)                 # the proof is still waiting
        url, _ = serve_folder(self, self.hostdir)
        code, text = self.fetch(url, eid)
        self.assertEqual(code, 0, text)
        self.assertIn("still waiting at the calendars", text)
        self.assertIsNone(self.row(self.member, eid)["anchor"])
        waiting = read_folder(self.member)["/proofs/" + digest + ".ots"]

        height = self.confirm()
        code, text = self.publish(eid)
        self.assertEqual(code, 0, text)
        self.assertIn("replaced a waiting proof", text)
        code, text = self.fetch(url, eid)
        self.assertEqual(code, 0, text)
        self.assertIn("replaced a waiting proof", text)
        self.assertEqual(self.row(self.member, eid)["anchor"], height)

        # A host that goes back to the waiting proof cannot take the date away.
        files = read_folder(self.hostdir)
        files["/proofs/" + digest + ".ots"] = waiting
        code, text = self.fetch(self.net._serve(lambda m, p, b: (200, files[p]) if p in files else (404, b"")), eid)
        self.assertEqual(code, 0, text)
        self.assertIn("kept the proof that was already there", text)
        self.assertEqual(self.row(self.member, eid)["anchor"], height)


class WhatAHostCannotDo(Pipe):
    """A host is not trusted. Each test serves one wrong file."""

    def setUp(self):
        super().setUp()
        self.eid, self.digest, self.height = self.posted()
        code, text = self.publish(self.eid)
        self.assertEqual(code, 0, text)
        self.files = read_folder(self.hostdir)
        self.entry_path = "/entries/" + self.eid + ".json"
        self.proof_path = "/proofs/" + self.digest + ".ots"

    def serve(self):
        files = self.files
        return self.net._serve(lambda m, p, b: (200, files[p]) if p in files else (404, b""))

    def refused(self, why):
        code, text = self.fetch(self.serve(), self.eid)
        self.assertEqual(code, 1, text)
        self.assertIn(why, text)
        self.assertFalse(os.path.exists(self.member), "something was written")

    def test_the_honest_host_passes(self):
        code, text = self.fetch(self.serve(), self.eid)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.row(self.member, self.eid)["anchor"], self.height)

    def test_another_entry_under_the_id_asked_for(self):
        other = os.path.join(self.tmp, "other.txt")
        with open(other, "wb") as f:
            f.write(b"another file")
        other_id, _, _ = self.sign(other)
        with open(os.path.join(self.ledger, "entries", other_id + ".json"), "rb") as f:
            self.files[self.entry_path] = f.read()
        self.refused("a different entry")

    def test_a_changed_field_or_signature(self):
        entry = json.loads(self.files[self.entry_path])
        for field, why in (("content_fp", "id does not match the fields"),
                           ("sig", "signature does not verify")):
            changed = dict(entry)
            changed[field] = ("0" if entry[field][0] != "0" else "1") + entry[field][1:]
            self.files[self.entry_path] = json.dumps(changed).encode()
            self.refused(why)

    def test_a_proof_of_something_else(self):
        self.files[self.proof_path] = made_up_proof(os.urandom(32), self.height)[0]
        self.refused("the proof there is for something else")

    def test_a_header_of_another_block_is_left_behind_and_gives_no_date(self):
        headers = json.loads(self.files["/bitcoin-headers.json"])
        swapped = {int(h): block(int(h)) for h in headers["headers"]}       # real blocks of those heights, not these
        self.files["/bitcoin-headers.json"] = json.dumps(headers_json(swapped, "a host")).encode()
        code, text = self.fetch(self.serve(), self.eid)
        self.assertEqual(code, 0, text)
        self.assertIn("the header there was refused", text)
        self.assertFalse(os.path.exists(os.path.join(self.member, box.HEADERS_FILE)))
        self.assertIsNone(self.row(self.member, self.eid)["anchor"])

    def test_content_that_is_not_the_file(self):
        self.files["/content/" + box.sha256(RELEASE).hex()] = RELEASE + b"one more line\n"
        self.refused("does not match the entry's fingerprint")

    def test_content_that_is_missing(self):
        del self.files["/content/" + box.sha256(RELEASE).hex()]
        self.refused("the content is not there")
        code, text = self.fetch(self.serve(), self.eid, content=False)   # the entry alone still checks
        self.assertEqual(code, 0, text)

    def test_an_answer_that_is_too_large(self):
        self.files[self.entry_path] = b" " * (box.MAX_FILE_BYTES + 1) + self.files[self.entry_path]
        self.refused("larger than")

    def test_a_second_signature_cannot_take_the_place_of_the_one_in_the_copy(self):
        self.assertEqual(self.fetch(self.serve(), self.eid)[0], 0)
        before = read_folder(self.member)
        first = box.parse_entry(json.loads(self.files[self.entry_path]))
        secret = signer.Author(self.home, "release").secret()
        again = signer.make_entry(secret, RELEASE, None, [], nonce=first["nonce"], aux=os.urandom(32))
        self.assertEqual(again["id"], first["id"])
        self.assertNotEqual(again["sig"], first["sig"])
        self.files[self.entry_path] = json.dumps(box.entry_to_json(again)).encode()
        code, text = self.fetch(self.serve(), self.eid)
        self.assertEqual(code, 1, text)
        self.assertIn("a different file for this entry id is already there", text)
        self.assertEqual(read_folder(self.member), before)


class PublishRules(Pipe):

    def test_publish_refuses_what_does_not_check(self):
        eid, _, _ = self.posted()
        wrong = os.path.join(self.tmp, "wrong.txt")
        with open(wrong, "wb") as f:
            f.write(RELEASE + b"edited after signing\n")
        code, text = quiet(host.main, ["publish", "--ledger", self.ledger, "--to", self.hostdir,
                                       eid, "--content", wrong])
        self.assertEqual(code, 1)
        self.assertIn("does not match the entry's fingerprint", text)
        self.assertFalse(os.path.exists(self.hostdir))

        path = os.path.join(self.ledger, "entries", eid + ".json")
        with open(path) as f:
            entry = json.load(f)
        entry["built_on"] = ["00" * 32]
        with open(path, "w") as f:
            json.dump(entry, f)
        code, text = self.publish(eid)
        self.assertEqual(code, 1)
        self.assertIn("id does not match the fields", text)
        self.assertFalse(os.path.exists(self.hostdir))

    def test_simulated_test_ledgers_are_never_published_or_published_into(self):
        eid, _, _ = self.posted()
        os.makedirs(self.hostdir)
        with open(os.path.join(self.hostdir, box.TEST_ANCHORS_FILE), "w") as f:
            f.write("{}")
        code, text = self.publish(eid)
        self.assertEqual(code, 1)
        self.assertIn("simulated test ledger", text)
        with open(os.path.join(self.ledger, box.TEST_ANCHORS_FILE), "w") as f:
            f.write("{}")
        code, text = quiet(host.main, ["publish", "--ledger", self.ledger,
                                       "--to", os.path.join(self.tmp, "host2"), eid])
        self.assertEqual(code, 1)
        self.assertIn("simulated test ledger", text)

    def test_an_entry_id_is_64_lowercase_hex_and_nothing_else(self):
        for bad in ("../../etc/passwd", "A" * 64, "ab" * 31, "ab" * 32 + "/x"):
            with self.assertRaises(SystemExit):
                quiet(host.main, ["fetch", "--from", "http://127.0.0.1:9", "--to", self.member, bad])
        self.assertFalse(os.path.exists(self.member))


class HostTool(unittest.TestCase):

    def test_host_uses_the_standard_library_the_checker_and_the_stamper_only(self):
        import ast
        with open(os.path.join(ROOT, "host.py")) as f:
            src = f.read()
        names = set()
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or "").split(".")[0])
        self.assertEqual(names, {"argparse", "os", "sys", "tempfile", "urllib", "checker", "stamper"})
        for word in ("signer", "coincurve", "PrivateKey", "key.json", "secret"):
            self.assertNotIn(word, src)


if __name__ == "__main__":
    unittest.main()
