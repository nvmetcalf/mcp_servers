"""Fail on a dangerous primitive that carries no written, named sanction.

Reads syntax, not text. A grep over this tree for the same hazards produced 125 hits
that were `re.compile`, the word "eval" inside a docstring describing the threat, and
`getattr` on an AST node -- noise that trains a reader to skip the report. Parsing
means a hazard mentioned in prose is invisible to the scanner and a hazard in code is
not.

Detected: eval / exec / compile / __import__ calls; os.system and os.popen;
subprocess with shell=True (including a non-literal flag, which cannot be reviewed by
reading the call site); imports of pickle, marshal, shelve, dill and ctypes; yaml.load;
torch.load; numpy load with allow_pickle; and extractall.

Hazards that are wanted are sanctioned as named (file, kind) pairs with the reason
beside them in SANCTIONS below. A sanction that stops matching anything FAILS, because
an allowlist that no longer corresponds to code is how a removed hazard keeps its
permission for whatever lands there next.

STATED LIMIT: this cannot see a hazard built inside a string that is later executed,
such as verification.py's generated child program. What bounds that is exec_guard,
which runs its own corpus, and the gap is named here rather than left implied.
"""

import ast
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402

# (forward-slashed file, kind) -> why it is allowed. Keep each reason specific:
# "it is fine" is not a reason, and a later reader cannot tell whether it still is.
SANCTIONS = {
    ("rag_tools.py", "ctypes"):
        "ctypes.windll.kernel32.GetDriveTypeW classifies a drive as fixed, removable "
        "or remote before the indexer decides whether to walk it, so a network or "
        "removable share is refused rather than traversed. One read-only Win32 call; "
        "no FFI, no callbacks, and nothing is loaded from an untrusted path",
}

BANNED_IMPORTS = {
    "pickle": "pickle", "cPickle": "pickle", "dill": "pickle",
    "marshal": "marshal", "shelve": "shelve", "ctypes": "ctypes",
}
BANNED_CALLS = {"eval": "eval", "exec": "exec", "compile": "compile",
                "__import__": "__import__"}
SUBPROCESS_RUNNERS = ("run", "Popen", "call", "check_output", "check_call")


def _attr_chain(node):
    """('os', 'system') for os.system, or None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return tuple(reversed(parts))
    return None


def _kwarg(call, name):
    return next((kw for kw in call.keywords if kw.arg == name), None)


def scan(source: str, path: str):
    """[(lineno, kind, detail)] of hazards in one module."""
    tree = ast.parse(source, filename=path)
    found = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                kind = BANNED_IMPORTS.get(alias.name.split(".")[0])
                if kind:
                    found.append((node.lineno, kind, "imports %s" % alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            kind = BANNED_IMPORTS.get(node.module.split(".")[0])
            if kind:
                found.append((node.lineno, kind, "imports from %s" % node.module))

        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in BANNED_CALLS:
                found.append((node.lineno, BANNED_CALLS[func.id],
                              "calls %s()" % func.id))
            chain = _attr_chain(func) if isinstance(func, ast.Attribute) else None
            if chain:
                if chain[-2:] == ("os", "system"):
                    found.append((node.lineno, "os.system", "calls os.system()"))
                elif chain[-2:] == ("os", "popen"):
                    found.append((node.lineno, "os.popen", "calls os.popen()"))
                elif chain[-1] == "extractall":
                    found.append((node.lineno, "extractall",
                                  "extracts an archive with no size bound"))
                elif chain[-1] == "load" and len(chain) >= 2 \
                        and chain[-2] in ("yaml", "torch"):
                    found.append((node.lineno, "%s.load" % chain[-2],
                                  "deserialises input that may be untrusted"))
                elif chain[-1] in SUBPROCESS_RUNNERS and "subprocess" in chain:
                    shell = _kwarg(node, "shell")
                    if shell is not None:
                        if isinstance(shell.value, ast.Constant):
                            if shell.value.value is True:
                                found.append((node.lineno, "subprocess_shell_true",
                                              "subprocess.%s(shell=True)"
                                              % chain[-1]))
                        else:
                            found.append((node.lineno, "subprocess_shell_dynamic",
                                          "subprocess.%s(shell=<non-literal>): the "
                                          "flag cannot be reviewed by reading the "
                                          "call site" % chain[-1]))
            pickle_kw = _kwarg(node, "allow_pickle")
            if pickle_kw is not None and isinstance(pickle_kw.value, ast.Constant) \
                    and pickle_kw.value.value:
                found.append((node.lineno, "numpy_allow_pickle",
                              "allow_pickle=True on a load call"))

    return found


def selftest() -> str:
    """Each hazard must fire on planted code, and safe code must not trip it."""
    bad = (
        "import os, pickle, subprocess\n"
        "def a(s):\n"
        "    return eval(s)\n"
        "def b(p):\n"
        "    return pickle.loads(p)\n"
        "def c(z):\n"
        "    return z.extractall('/tmp')\n"
        "def d(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n"
        "def e(cmd, flag):\n"
        "    return subprocess.Popen(cmd, shell=flag)\n"
        "def f(p):\n"
        "    return os.system(p)\n"
        "def g(n):\n"
        "    return os.popen(n)\n"
    )
    kinds = {k for _, k, _ in scan(bad, "<control>")}
    for want in ("eval", "pickle", "extractall", "subprocess_shell_true",
                 "subprocess_shell_dynamic", "os.system", "os.popen"):
        if want not in kinds:
            raise AssertionError("did not detect %s (got %s)" % (want, sorted(kinds)))

    good = (
        "import re, subprocess\n"
        "def compile_pattern(p):\n"
        "    return re.compile(p)  # 'compile' here is regex, not the builtin\n"
        "def run_it(argv):\n"
        "    return subprocess.run(argv, shell=False)\n"
        "def describe():\n"
        '    """This module refuses eval() and pickle.loads() on purpose."""\n'
        "    return getattr(object, '__name__', None)\n"
    )
    safe = scan(good, "<control>")
    if safe:
        raise AssertionError("flagged safe code: %s" % safe)
    return ("detected eval, pickle, extractall, shell=True, a non-literal shell "
            "flag, os.system and os.popen; spared re.compile, a docstring mention, "
            "getattr and shell=False")


def main() -> int:
    gate = gl.main_gate("_check_dangerous_primitives.py")
    gate.run_selftest(selftest)

    files = list(gl.python_files())
    if not files:
        gate.abort("no python files found; refusing to certify an empty tree")
    matched = set()
    for path in files:
        key = gl.rel(path).replace("\\", "/")
        try:
            found = scan(gl.read_text(path), key)
        except (OSError, UnicodeDecodeError) as exc:
            gate.fail("%s: unreadable: %s" % (key, exc))
            continue
        except SyntaxError as exc:
            gate.fail("%s: does not parse: line %s: %s" % (key, exc.lineno, exc.msg))
            continue
        for lineno, kind, detail in found:
            if (key, kind) in SANCTIONS:
                matched.add((key, kind))
                continue
            gate.fail("%s:%d %s (%s) with no sanction. Remove it, or add "
                      "(%r, %r) to SANCTIONS with the reason beside it"
                      % (key, lineno, kind, detail, key, kind))

    for pair in sorted(set(SANCTIONS) - matched):
        gate.fail("sanction for %s is dead: nothing matches it any more" % (pair,))

    if gate.ok:
        gate.summary("no unsanctioned dangerous primitive in %d modules (%d "
                     "sanction(s) in use)" % (len(files), len(matched)))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

