"""Proposed guards in the signer: A1, A4, A7, T4 and T5.

None of these changes an entry, an id or a signature. They are stops and
messages in the tool, before a key is used in a way its owner cannot undo.

A1  After a public sign, the signer says the entry has no date yet and
    must not be shown.
A4  A public sign of a file under 32 bytes stops, unless --short is given.
A7  A missing state.json stops with what the file holds and how to write it.
T4  `signer.py --help` works without coincurve.
T5  Signing the same file again stops, unless --again is given. A key that
    signed its retirement no longer signs.
"""

PATCHES = {"signer.py": [
    # T4
    ('''\
from coincurve import PrivateKey
''', '''\
try:
    from coincurve import PrivateKey
except ModuleNotFoundError:
    class PrivateKey:                       # --help still prints; a key command says what is missing
        def __init__(self, *args, **kwargs):
            raise SystemExit("the signer needs the coincurve library for this. In a virtual "
                             "environment: python3 -m pip install coincurve (ENTRIES.md)")
'''),
    # A7
    ('''\
    def last_id(self):
        v = box.load_json(self.path("state.json"))["last_id"]
''', '''\
    def last_id(self):
        if not os.path.lexists(self.path("state.json")):
            raise box.Bad("state.json is missing from " + self.dir + ". It holds the id of this key's "
                          'last entry. Before you sign, write it by hand as {"last_id": "<64 hex '
                          'characters>"} with the id of the last entry this key signed. Use '
                          '{"last_id": null} only if this key has never signed: a wrong value signs a '
                          "second first entry, and that fork stays for good (BREAKS.md, A7). Nothing was signed.")
        v = box.load_json(self.path("state.json"))["last_id"]
'''),
    # T5: the state file remembers a retirement.
    ('''\
    def _save_state(self, last_id):
        tmp = self.path("state.json.tmp")
        with open(tmp, "wb") as f:
            f.write(_json_bytes({"last_id": None if last_id is None else last_id.hex()}))
''', '''\
    def _save_state(self, last_id, retired=False):
        tmp = self.path("state.json.tmp")
        state = {"last_id": None if last_id is None else last_id.hex()}
        if retired:
            state["retired"] = True
        with open(tmp, "wb") as f:
            f.write(_json_bytes(state))
'''),
    ('''\
    def sign(self, content, built_on, ledger, sealed=False, not_before=None):
        entry = make_entry(self.secret(), content, self.last_id(), built_on, not_before=not_before)
''', '''\
    def retired(self):
        path = self.path("state.json")
        return os.path.lexists(path) and bool(box.load_json(path).get("retired"))

    def signed_before(self, content_fp, ledger):
        """Id of an entry of this key with this fingerprint, public or sealed, or None."""
        me = pubkey_of(self.secret()).hex()
        for folder in (os.path.join(ledger, "entries"), self.path("sealed")):
            if not os.path.isdir(folder):
                continue
            for name in sorted(os.listdir(folder)):
                if not name.endswith(".json"):
                    continue
                try:
                    obj = box.load_json(os.path.join(folder, name))
                except (box.Bad, OSError):
                    continue
                if (isinstance(obj, dict) and obj.get("pubkey") == me
                        and obj.get("content_fp") == content_fp.hex()):
                    return obj.get("id")
        return None

    def sign(self, content, built_on, ledger, sealed=False, not_before=None, again=False):
        if self.retired():
            raise box.Bad("this key has signed its retirement. An entry stamped after it does not count "
                          "(SPEC.md, section 7). Make a new key. Nothing was signed.")
        seen = None if again else self.signed_before(box.sha256(content), ledger)
        if seen:
            raise box.Bad(f"this key already signed this exact file, as entry {seen}. Every run of sign "
                          "is a new entry and there is no unsign (BREAKS.md, T5). To sign it again, add "
                          "--again. Nothing was signed.")
        entry = make_entry(self.secret(), content, self.last_id(), built_on, not_before=not_before)
'''),
    ('''\
        entry = make_retirement(self.secret(), self.last_id())
        return self.record(entry, ledger, sealed=False)
''', '''\
        if self.retired():
            raise box.Bad("this key has already signed its retirement. Nothing was signed.")
        entry = make_retirement(self.secret(), self.last_id())
        out = self.record(entry, ledger, sealed=False)
        self._save_state(entry["id"], retired=True)
        return out
'''),
    # The switches, and A4.
    ('''\
    s.add_argument("--sealed", action="store_true")
''', '''\
    s.add_argument("--sealed", action="store_true")
    s.add_argument("--again", action="store_true", help="sign a file this key has already signed")
    s.add_argument("--short", action="store_true", help="sign a file under 32 bytes as a public entry")
'''),
    ('''\
            with open(args.content, "rb") as f:
                content = f.read()
''', '''\
            with open(args.content, "rb") as f:
                content = f.read()
            if len(content) < 32 and not args.sealed and not args.short:
                raise box.Bad(f"this file is {len(content)} bytes. A public entry shows the SHA-256 of the "
                              "file with nothing mixed in, so a short or predictable file can be guessed "
                              "from it (BREAKS.md, A4). Add a line of random characters to the file, or "
                              "sign it with --sealed. To sign it as it is, add --short. Nothing was signed.")
'''),
    ('''\
            eid, digest = who.sign(content, args.built_on, args.ledger, args.sealed, nb)
''', '''\
            eid, digest = who.sign(content, args.built_on, args.ledger, args.sealed, nb, args.again)
'''),
    # A1
    ('''\
        print("NOT STAMPED. The stamp file is " + who.path("stamps", digest + ".stamp"))
''', '''\
        print("NOT STAMPED. The stamp file is " + who.path("stamps", digest + ".stamp"))
        if args.cmd == "sign" and not args.sealed:
            print("PUBLIC, AND NO DATE YET. Do not serve, sync or show this entry, its fingerprint or "
                  "its file before the proof reaches a Bitcoin block: a copier could get the earlier "
                  "date (BREAKS.md, A1). To keep an entry private until then, sign with --sealed.")
'''),
]}
