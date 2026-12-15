"""Proposed fix for F2 (gap 35) and H3: the built-on rule, and the same
rule one line down for the previous entry.

Nothing in v0.2/ is changed: that folder is the signed release file. This
file holds the proposed rule as two replacements of the checker's own text.
`patched()` reads v0.2/checker.py, makes the replacements in memory and
returns the result as a module. If the checker's text drifts, the load
fails, so the proposal can never be tested against a checker it was not
written for.

The rule, in one line: another entry's date can no longer make an entry
invalid. See README.md in this folder for the reason and the limits.
"""
import os
import types

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
CHECKER = os.path.join(TOP, "v0.2", "checker.py")

# ---------------------------------------------------------------- part A
# The built-on link. Today: a cited entry that is shown with no date, or
# with a later date, makes the citing entry INVALID.

OLD_BUILT_ON = '''\
            elif h is not None:
                if t["anchor"] is None or t["anchor"] > h:
                    row["reasons"].append(f"builds on {target.hex()[:12]}, which is not anchored earlier")
                elif t["anchor"] == h:
                    row["flags"].append(f"same block as built-on {target.hex()[:12]}: order undefined (open gap 20)")
'''

NEW_BUILT_ON = '''\
            elif h is not None:
                if t["anchor"] is None:
                    row["flags"].append(f"built-on {target.hex()[:12]} has no date here: "
                                        f"this entry's own anchor shows that id existed by block {h}")
                elif t["anchor"] > h:
                    row["flags"].append(f"built-on {target.hex()[:12]} is stamped later, at {t['anchor']}: "
                                        f"this entry's own anchor shows that id existed by block {h}")
                elif t["anchor"] == h:
                    row["flags"].append(f"same block as built-on {target.hex()[:12]}: order undefined (open gap 20)")
'''

# ---------------------------------------------------------------- part B
# The previous entry of the same key. Today: a previous entry that reads
# later makes the entry INVALID. A host can cause that with a cut proof.

OLD_PREV = '''\
            elif h is not None and p["anchor"] is not None and p["anchor"] > h:
                row["reasons"].append("previous entry is anchored later than this one")
'''

NEW_PREV = '''\
            elif h is not None and p["anchor"] is not None and p["anchor"] > h:
                row["flags"].append(f"previous entry is stamped later, at {p['anchor']}: "
                                    f"this entry's own anchor shows that id existed by block {h}")
'''

# ---------------------------------------------------------------- part C
# Not part of the fix. Only for the split in proposals/SPLIT.md: the one
# line left where another entry decides whether an entry is valid. With it
# moved to a flag, a verdict on an entry needs that entry alone.

OLD_OTHER_KEY = '''\
            elif p["_e"]["pubkey"] != e["pubkey"]:
                row["reasons"].append("previous entry belongs to another key")
'''

NEW_OTHER_KEY = '''\
            elif p["_e"]["pubkey"] != e["pubkey"]:
                row["flags"].append("previous entry belongs to another key: this entry is in no chain")
'''

# What the two old lines print, for tests that compare the two checkers.
RELAXED = ("which is not anchored earlier", "previous entry is anchored later than this one")


# For proposals/patching.py, which applies every fix at once.
PATCHES = {"checker.py": [(OLD_BUILT_ON, NEW_BUILT_ON), (OLD_PREV, NEW_PREV)]}


def patched_source(built_on=True, prev=True, other_key=False):
    with open(CHECKER, encoding="utf-8") as f:
        src = f.read()
    for use, old, new in ((built_on, OLD_BUILT_ON, NEW_BUILT_ON), (prev, OLD_PREV, NEW_PREV),
                          (other_key, OLD_OTHER_KEY, NEW_OTHER_KEY)):
        if src.count(old) != 1:
            raise RuntimeError("v0.2/checker.py is not the text this proposal was written for")
        if use:
            src = src.replace(old, new)
    return src


def patched(built_on=True, prev=True, name="checker_proposed", other_key=False):
    """The shipped checker with the proposed rule, as a module. Nothing is
    written to disk."""
    mod = types.ModuleType(name)
    mod.__file__ = CHECKER
    exec(compile(patched_source(built_on, prev, other_key), CHECKER, "exec"), mod.__dict__)
    return mod


def diff():
    """The proposal as a unified diff against v0.2/checker.py."""
    import difflib
    with open(CHECKER, encoding="utf-8") as f:
        old = f.read().splitlines(keepends=True)
    new = patched_source().splitlines(keepends=True)
    return "".join(difflib.unified_diff(old, new, "v0.2/checker.py", "v0.2/checker.py (proposed)"))


if __name__ == "__main__":
    print(diff(), end="")