"""Fail on dead imports, redefined module names, and handlers that keep nothing.

The handler rule exists because of a specific outage: a tool answered
`Error: PubMed query failed: ...` on every call, which satisfied the "return an
error string, never raise" convention, while an AttributeError made every single call
crash. The handler had discarded the exception, so the message described the
operation instead of the fault, and the smoke run saw a well-formed error and moved
on. A broad handler that binds nothing is where a real bug goes to become a
permanent, plausible-looking failure.

So a handler catching Exception/BaseException, or a bare `except:`, must either bind
what it caught (`as exc`) or explain itself in a comment beside it. Both are cheap;
the absence of both is the smell.

Pre-existing silent handlers are counted per file in _hygiene_baseline.json and
tolerated, so this gate can be turned on without rewriting eighteen servers first.
It fails on any NEW one. A baseline is a debt register, not a clean bill: the count
is printed every run so the debt stays visible instead of being normalised.
"""

import ast
import io
import json
import os
import sys
import tokenize

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

BASELINE = _workspace.join("_hygiene_baseline.json")
REASON_WORDS = ("because", "reason", "safe", "optional", "best-effort",
                "best effort", "never", "intentionally", "deliberately",
                "guard", "fallback", "not installed", "missing", "unsupported",
                "legacy", "compat", "ignore")


def comments_in(source: str) -> dict:
    """line number -> comment text. A handler's excuse must be findable this way."""
    out = {}
    try:
        reader = io.StringIO(source).readline
        for tok in tokenize.generate_tokens(reader):
            if tok.type == tokenize.COMMENT:
                out[tok.start[0]] = tok.string
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return out


def _is_broad(node) -> bool:
    if node is None:
        return True  # bare `except:`
    if isinstance(node, ast.Tuple):
        return any(_is_broad(e) for e in node.elts)
    if isinstance(node, ast.Name):
        return node.id in ("Exception", "BaseException")
    if isinstance(node, ast.Attribute):
        return node.attr in ("Exception", "BaseException")
    return False


def _justified(handler, comments: dict) -> bool:
    """A reason comment on the except line, the try line, or inside the body."""
    lines = {handler.lineno, handler.lineno - 1}
    for stmt in handler.body:
        lines.update(range(stmt.lineno, (stmt.end_lineno or stmt.lineno) + 1))
    for ln in lines:
        for candidate in (comments.get(ln), comments.get(ln - 1)):
            if candidate and any(w in candidate.lower() for w in REASON_WORDS):
                return True
    return False


def scan(source: str, path: str):
    """(unused_imports, redefinitions, silent_handlers) for one module."""
    tree = ast.parse(source, filename=path)
    comments = comments_in(source)

    loaded = {n.id for n in ast.walk(tree)
              if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    exported = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets):
            exported = {e.value for e in ast.walk(stmt.value)
                        if isinstance(e, ast.Constant) and isinstance(e.value, str)}

    unused = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            continue
        if "noqa" in comments.get(node.lineno, "") or \
           "noqa" in comments.get(node.lineno - 1, ""):
            continue
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name.split(".")[0]
            if bound not in loaded and bound not in exported:
                unused.append((node.lineno, bound))

    redefs = []
    seen = {}
    for stmt in tree.body:
        names = []
        kind = None
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if any(getattr(getattr(d, "func", d), "id", "") == "overload"
                   for d in stmt.decorator_list):
                continue  # @overload signatures are meant to repeat a name
            names = [stmt.name]
        elif isinstance(stmt, ast.Assign):
            names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            names = [stmt.target.id]
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            names = [(a.asname or a.name.split(".")[0]) for a in stmt.names
                     if a.name != "*"]
            # `import requests` then `import requests.adapters` binds the SAME name
            # twice by design -- the second statement rebinds the root to the same
            # module object after making the submodule reachable. Flagging that is
            # flagging correct code, so the import root is remembered and a repeat
            # of the same root is not a redefinition.
            kind = "import:" + ",".join(sorted(
                a.name for a in stmt.names if a.name != "*"))
        for name in names:
            if name != "_" and name in seen:
                prev_line, prev_kind = seen[name]
                same_import = (kind and prev_kind
                               and kind.split(":", 1)[1].split(".")[0]
                               == prev_kind.split(":", 1)[1].split(".")[0])
                if not same_import:
                    redefs.append((stmt.lineno, name, prev_line))
            seen[name] = (stmt.lineno, kind)

    silent = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        if not _is_broad(node.type) or node.name:
            continue
        if not _justified(node, comments):
            silent.append(node.lineno)
    return unused, redefs, silent


def selftest() -> str:
    """One planted fault of each kind must fire; correct code must not."""
    bad = (
        "import sys\n"
        "import os\n"
        "def f():\n"
        "    try:\n"
        "        return os.getcwd()\n"
        "    except Exception:\n"
        "        return None\n"
        "def f():\n"
        "    return os.sep\n"
    )
    unused, redefs, silent = scan(bad, "<control>")
    if [n for _, n in unused] != ["sys"]:
        raise AssertionError("did not flag the unused import 'sys' (got %r)" % unused)
    if not redefs:
        raise AssertionError("did not flag the redefined 'f'")
    if not silent:
        raise AssertionError("did not flag the silent broad handler")

    good = (
        "import os  # noqa: re-exported for callers\n"
        "import json\n"
        "import requests\n"
        "import requests.adapters\n"
        "def load(p):\n"
        "    try:\n"
        "        return json.loads(p)\n"
        "    except Exception as exc:\n"
        "        return {'error': str(exc)}\n"
        "def probe(p):\n"
        "    try:\n"
        "        return os.stat(p).st_size\n"
        "    except Exception:\n"
        "        return -1  # best-effort: a missing path is not an error here\n"
        "def mount(session):\n"
        "    session.mount('https://', requests.adapters.HTTPAdapter())\n"
        "    return requests.get\n"
    )
    g_unused, g_redefs, g_silent = scan(good, "<control>")
    if g_unused or g_redefs or g_silent:
        raise AssertionError("flagged clean code: %s %s %s"
                             % (g_unused, g_redefs, g_silent))
    return ("flagged unused 'sys', the silent handler and the redefined 'f'; "
            "spared a bound handler, a justified one and a noqa'd import")


def _counts(files):
    """Per-file counts of each finding class, keyed by forward-slashed relpath."""
    unused, redefs, silent = {}, {}, {}
    for path in files:
        key = gl.rel(path).replace("\\", "/")
        try:
            u, r, s = scan(gl.read_text(path), key)
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            # Recorded as a sentinel rather than dropped: a file that cannot be
            # parsed must not vanish from the report as if it were clean.
            unused[key] = "UNREADABLE: %s" % exc
            continue
        if u:
            unused[key] = len(u)
        if r:
            redefs[key] = len(r)
        if s:
            silent[key] = len(s)
    return {"unused_imports": unused, "redefinitions": redefs,
            "silent_handlers": silent}


def main() -> int:
    gate = gl.main_gate("_check_hygiene.py")
    gate.run_selftest(selftest)

    files = list(gl.python_files())
    if not files:
        gate.abort("no python files found; refusing to certify an empty tree")

    if "--write-baseline" in sys.argv:
        data = _counts(files)
        with io.open(BASELINE, "w", encoding="utf-8", newline="\r\n") as fh:
            fh.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
        print("baseline written: %d unused import(s), %d redefinition(s), "
              "%d silent handler(s) across %d files"
              % (sum(v for v in data["unused_imports"].values()
                     if isinstance(v, int)),
                 sum(data["redefinitions"].values()),
                 sum(data["silent_handlers"].values()), len(files)))
        return 0

    if not os.path.isfile(BASELINE):
        gate.abort("baseline missing: %s (run `python _check_hygiene.py "
                   "--write-baseline` after reviewing the count)" % gl.rel(BASELINE))
    baseline = gl.load_json(BASELINE)
    for section in ("unused_imports", "redefinitions", "silent_handlers"):
        if section not in baseline:
            gate.abort("baseline %s has no %r section; it predates this gate's "
                       "checks and must be rewritten" % (gl.rel(BASELINE), section))

    totals = {"unused_imports": 0, "redefinitions": 0, "silent_handlers": 0}
    for path in files:
        key = gl.rel(path).replace("\\", "/")
        try:
            source = gl.read_text(path)
        except (OSError, UnicodeDecodeError) as exc:
            gate.fail("%s: unreadable: %s" % (key, exc))
            continue
        try:
            unused, redefs, silent = scan(source, key)
        except SyntaxError as exc:
            gate.fail("%s: does not parse: line %s: %s" % (key, exc.lineno, exc.msg))
            continue
        for label, found in (("unused_imports", unused),
                             ("redefinitions", redefs),
                             ("silent_handlers", silent)):
            totals[label] += len(found)
            allowed = int(baseline[label].get(key, 0))
            if len(found) > allowed:
                # unused_imports and redefinitions are (lineno, name) tuples;
                # silent_handlers are bare linenos. This used to index item[0]
                # unconditionally, so the gate raised TypeError instead of reporting
                # the finding -- and a gate that dies on its first real finding
                # reports a clean tree to whoever was waiting on it.
                detail = ", ".join(
                    str(item[0] if isinstance(item, tuple) else item)
                    for item in found[:8])
                gate.fail("%s has %d new-in-kind %s (lines %s); baseline allows %d. "
                          "Fix the code, or re-baseline only after reviewing each "
                          "one" % (key, len(found), label.replace("_", " "),
                                   detail, allowed))

    gate.note("baseline debt still open: %d unused import(s), %d redefinition(s), "
              "%d silent broad handler(s) -- tolerated, not approved"
              % (totals["unused_imports"], totals["redefinitions"],
                 totals["silent_handlers"]))
    if gate.ok:
        gate.summary("no new dead imports, redefined names or silent handlers in "
                     "%d modules (%d servers)" % (len(files),
                                                  len(gl.server_sources())))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())


