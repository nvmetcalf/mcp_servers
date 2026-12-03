"""Fail if a server reads a name it never binds.

The bug class this exists for: a module does

    try:
        import nibabel as nib
    except ImportError:
        nib = None

and a refactor turns the handler into `pass`, or drops the guard's else arm. `nib`
is then bound only when the import succeeds, and every call into that tool raises
NameError -- while the module still imports fine on any machine that has nibabel
installed, which is every machine that runs this suite. The server answers, with an
error string, forever, and nothing else in the suite notices.

So a name bound ONLY inside a module-level try body, and not by that try's handlers,
else or finally, is treated as unbound. That is the precise shape of a lost guard. A
correct `except ImportError: nib = None` binds it and is spared.

Everywhere else resolution is deliberately an over-approximation: a name is
considered bound in a function if it is bound ANYWHERE in that function's subtree, so
a genuine use-before-assignment inside one function is not reported. The claim being
checked is "this name is bound nowhere at all", and over-approximating cannot produce
a false alarm about that -- which is the failure mode that would get this gate
ignored. It can miss, and the miss is stated here rather than hidden by a green line.

A module containing `from x import *` is skipped and reported, because star imports
bind an unknowable set of names and guessing would produce noise.
"""

import ast
import builtins
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402

BUILTIN_NAMES = set(dir(builtins)) | {
    "__name__", "__file__", "__doc__", "__package__", "__spec__", "__loader__",
    "__builtins__", "__debug__", "__path__", "__class__",
}


def _add_args(a, out: set) -> None:
    """Every parameter name of a FunctionDef or Lambda args node."""
    for arg in (list(getattr(a, "posonlyargs", [])) + list(a.args)
                + list(a.kwonlyargs) + ([a.vararg] if a.vararg else [])
                + ([a.kwarg] if a.kwarg else [])):
        out.add(arg.arg)


# Binders whose `args` attribute is an arguments node. Lambda belongs here: a name
# introduced by `key=lambda kv: kv[1]` is bound exactly as a def parameter is, and
# omitting it made every lambda in the tree read as an undefined name.
_ARG_BINDERS = tuple(t for t in (getattr(ast, "Lambda", None),
                                 ast.FunctionDef, ast.AsyncFunctionDef) if t)
_MATCH_BINDERS = tuple(t for t in (getattr(ast, "MatchAs", None),
                                   getattr(ast, "MatchStar", None)) if t)
_TYPE_BINDERS = tuple(t for t in (getattr(ast, "TypeVar", None),
                                  getattr(ast, "TypeVarTuple", None),
                                  getattr(ast, "ParamSpec", None)) if t)


def _targets_bound(node, out: set) -> None:
    """Every name `node` binds, descending into its whole subtree."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, (ast.Store, ast.Del)):
            out.add(sub.id)
        elif isinstance(sub, ast.ExceptHandler) and sub.name:
            out.add(sub.name)
        elif isinstance(sub, (ast.Import, ast.ImportFrom)):
            for alias in sub.names:
                if alias.name != "*":
                    out.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(sub.name)
            if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _add_args(sub.args, out)
        elif isinstance(sub, _ARG_BINDERS):
            _add_args(sub.args, out)
        elif isinstance(sub, _MATCH_BINDERS) and getattr(sub, "name", None):
            out.add(sub.name)
        elif isinstance(sub, _TYPE_BINDERS) and getattr(sub, "name", None):
            out.add(sub.name)
        elif isinstance(sub, ast.MatchMapping) and getattr(sub, "rest", None):
            out.add(sub.rest)
        elif isinstance(sub, (ast.Global, ast.Nonlocal)):
            out.update(sub.names)


class ModuleScopes:
    """Module bindings, try-guarded bindings, and per-function over-approximations."""

    def __init__(self, tree):
        self.has_star = False
        unconditional = set()
        conditional = set()
        for stmt in tree.body:
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    if alias.name == "*":
                        self.has_star = True
            if isinstance(stmt, ast.Try):
                everything = set()
                _targets_bound(stmt, everything)
                handler_bound = set()
                for sub in (list(stmt.handlers) + list(stmt.orelse)
                            + list(stmt.finalbody)):
                    _targets_bound(sub, handler_bound)
                conditional |= (everything - handler_bound)
                unconditional |= handler_bound
            else:
                _targets_bound(stmt, unconditional)
        self.module_bound = unconditional
        # Bound only by the try body: a guard whose failure arm binds nothing.
        self.guarded = conditional - unconditional
        self.func_bound = {}
        for fn in [n for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            names = set()
            _targets_bound(fn, names)
            self.func_bound[id(fn)] = names

    def unresolved(self, name: str, stack) -> str:
        """"" if resolvable, else why the name is not."""
        if name in BUILTIN_NAMES:
            return ""
        if name in self.module_bound:
            return ""
        for fn in stack:
            if name in self.func_bound.get(id(fn), ()):
                return ""
        if name in self.guarded:
            return ("is bound only inside a module-level try body whose handler "
                    "binds nothing, so it is undefined whenever that import fails")
        return "is never bound in this module"


class Walker(ast.NodeVisitor):
    def __init__(self, scopes, path, report):
        self.scopes = scopes
        self.path = path
        self.report = report
        self.stack = []

    def _visit_func(self, node):
        self.stack.append(node)
        self.generic_visit(node)
        self.stack.pop()

    visit_FunctionDef = _visit_func
    visit_AsyncFunctionDef = _visit_func

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            why = self.scopes.unresolved(node.id, self.stack)
            if why:
                self.report(self.path, node.lineno, node.id, why)
        self.generic_visit(node)


def check_source(source: str, path: str, report) -> bool:
    """True if the module was checkable; False when it star-imports."""
    tree = ast.parse(source, filename=path)
    scopes = ModuleScopes(tree)
    if scopes.has_star:
        return False
    Walker(scopes, path, report).visit(tree)
    return True


def selftest() -> str:
    """A lost import guard must fire; a real guard and clean code must not."""
    caught = []
    report = lambda p, ln, n, why: caught.append((ln, n))  # noqa: E731

    lost_guard = (
        "import os\n"
        "try:\n"
        "    import nibabel as nib\n"
        "except ImportError:\n"
        "    pass\n"
        "def load(p):\n"
        "    return nib.load(p), os.sep, helper(p)\n"
    )
    check_source(lost_guard, "<control>", report)
    names = [n for _, n in caught]
    if "nib" not in names:
        raise AssertionError("did not flag `nib`, bound only in a try body whose "
                             "handler binds nothing")
    if "helper" not in names:
        raise AssertionError("did not flag a wholly undefined name")

    good_guard = []
    check_source(
        "try:\n"
        "    import nibabel as nib\n"
        "except ImportError:\n"
        "    nib = None\n"
        "def load(p):\n"
        "    return nib.load(p)\n",
        "<control>", lambda p, ln, n, why: good_guard.append(n))
    if good_guard:
        raise AssertionError("flagged a correct import guard: %s" % good_guard)

    clean = []
    check_source(
        "import os\n"
        "try:\n"
        "    import ujson as json\n"
        "except ImportError:\n"
        "    import json\n"
        "def go(p, *a, **k):\n"
        "    total = 0\n"
        "    for row in a:\n"
        "        total += sum(v for v in row)\n"
        "    pairs = sorted(k.items(), key=lambda kv: kv[1], reverse=True)\n"
        "    first = (lambda e: e[0] if e else None)(pairs)\n"
        "    try:\n"
        "        data = json.loads(p)\n"
        "    except ValueError as exc:\n"
        "        return str(exc)\n"
        "    class Box:\n"
        "        attr = total\n"
        "    return Box.attr, os.sep, k, total, data, pairs, first\n",
        "<control>", lambda p, ln, n, why: clean.append(n))
    if clean:
        raise AssertionError("flagged clean code: %s" % clean[:4])
    return ("flagged a lost import guard and an undefined name; spared a correct "
            "guard, a comprehension, a class body and *args/**kwargs")


def main() -> int:
    gate = gl.main_gate("_check_bindings.py")
    gate.run_selftest(selftest)

    servers = gl.server_sources()
    if not servers:
        gate.abort("no server modules found; refusing to certify an empty tree")
    skipped = []
    for name, path in servers:
        try:
            source = gl.read_text(path)
        except (OSError, UnicodeDecodeError) as exc:
            gate.fail("%s: unreadable: %s" % (name, exc))
            continue
        try:
            if not check_source(source, gl.rel(path),
                                lambda p, ln, n, why: gate.fail(
                                    "%s:%d %r %s" % (p, ln, n, why))):
                skipped.append(name)
        except SyntaxError as exc:
            gate.fail("%s: does not parse: line %s: %s"
                      % (name, exc.lineno, exc.msg))

    if skipped:
        gate.note("%d server(s) skipped for star imports, where bound names are "
                  "unknowable: %s" % (len(skipped), ", ".join(skipped)))
    if gate.ok:
        gate.summary("no unbound names in %d servers" % len(servers))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

