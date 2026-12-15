"""Load the tools of v0.2/ with proposed fixes applied, in memory.

Nothing in v0.2/ is changed: that folder is the signed release file. A fix
is a list of replacements of a tool's own text. Each old text has to be in
the file exactly once, or the load fails, so a fix can never be tested
against a tool it was not written for.

    import patching
    tools = patching.load(patching.all_fixes())    # every fix at once
    tools["checker"].check_ledger(folder)

A fix is a module with PATCHES = {"checker.py": [(old, new), ...], ...}.
"""
import importlib.util
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(HERE)
BOX = os.path.join(TOP, "v0.2")
ORDER = ("checker", "stamper", "host", "signer")       # each imports the ones before it
FIXES = ("built_on_rule/rule.py", "report/fix.py", "host_tool/fix.py", "signer_guards/fix.py")


def _module(path):
    name = "fix_" + os.path.basename(os.path.dirname(path))
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def all_fixes():
    return [_module(os.path.join(HERE, p)) for p in FIXES]


def source(tool, fixes):
    """The text of v0.2/<tool>.py with the fixes applied."""
    with open(os.path.join(BOX, tool + ".py"), encoding="utf-8") as f:
        src = f.read()
    for fix in fixes:
        for old, new in fix.PATCHES.get(tool + ".py", []):
            if src.count(old) != 1:
                raise RuntimeError(f"v0.2/{tool}.py is not the text {fix.__name__} was written for:\n{old}")
            src = src.replace(old, new)
    return src


def load(fixes, install=False):
    """{tool name: module}. With install=True the modules also take the
    tools' places in sys.modules, for a run of the repository's own tests."""
    saved = {n: sys.modules.get(n) for n in ORDER}
    out = {}
    try:
        for tool in ORDER:
            mod = types.ModuleType(tool)
            mod.__file__ = os.path.join(BOX, tool + ".py")
            sys.modules[tool] = mod                     # the next tool imports this one
            try:
                exec(compile(source(tool, fixes), mod.__file__, "exec"), mod.__dict__)
            except ModuleNotFoundError:                 # the signer without coincurve
                sys.modules.pop(tool, None)
                continue
            out[tool] = mod
    finally:
        if not install:
            for n, m in saved.items():
                if m is None:
                    sys.modules.pop(n, None)
                else:
                    sys.modules[n] = m
    return out


def diff(fixes):
    import difflib
    parts = []
    for tool in ORDER:
        with open(os.path.join(BOX, tool + ".py"), encoding="utf-8") as f:
            old = f.read().splitlines(keepends=True)
        new = source(tool, fixes).splitlines(keepends=True)
        parts.extend(difflib.unified_diff(old, new, f"v0.2/{tool}.py", f"v0.2/{tool}.py (proposed)"))
    return "".join(parts)


if __name__ == "__main__":
    print(diff(all_fixes()), end="")
