"""
exec_guard.py -- the only place caller-supplied text is allowed to become code.

Why this exists
---------------
verification.py ran caller-supplied Python with exec() into a namespace that
contained __import__, and symbolic_math.py handed caller strings to sympy's
parser with no global_dict. That is not a sandbox with a hole in it; it is
arbitrary code execution with extra steps. It was measured, not guessed:

    candidate_source = "import os\ndef f(n):\n    open(...,'w').write(...)"
    -> wrote a file to disk and read os.environ through
       verify_implementation_against_reference

The tools still have to execute code -- differential-testing a function against
a reference is the entire product -- so the answer is not to delete the feature
but to make what can be executed boring. This module decides, before anything
runs, whether a piece of text is capable only of computing.

What it refuses
---------------
  imports                no import statement of any kind; modules arrive only
                         from ALLOWED_MODULES
  attribute chains       only module.member on an allowed module, and never a
                         name starting with '_' -- which is what kills
                         (1).__class__.__bases__[0].__subclasses__()
  unbound names          every loaded name must be an argument, a local
                         binding, or in SAFE_BUILTINS / ALLOWED_MODULES
  classes, async, global A numeric differential test does not need them, and
                         each is a route to the type hierarchy

Honest statement of limits
--------------------------
This is a capability gate, not a kernel boundary. CPython has a history of
escape research and a pure-Python filter should be assumed beatable by someone
who wants it badly enough. It is therefore defence in depth and is paired with
a separate process, a hard timeout, and a builtins mapping that contains no
file, network, import or introspection primitive -- so the common escapes have
nothing to reach even if the AST filter were stepped around. Nothing here makes
it safe to run hostile code; it makes the accidental and the opportunistic case
inert, and it makes the deliberate case require a real escape rather than a
one-line import.
"""

import ast
import json
import math
import random
import re

__all__ = ["GuardError", "SAFE_BUILTINS", "ALLOWED_MODULES",
           "guard_source", "guard_expression", "guard_formula",
           "sandbox_globals", "self_test"]


class GuardError(ValueError):
    """Raised when text is refused entry to the interpreter."""


# Builtins with no file, network, import, introspection or code-execution
# reach. Anything that can name a thing outside the computation is absent:
# open, __import__, eval, exec, compile, input, globals, locals, vars, dir,
# getattr, setattr, delattr, hasattr, breakpoint, exit, quit, help, memoryview.
#
# spelled out rather than derived, so adding a builtin is a deliberate edit
SAFE_BUILTIN_NAMES = frozenset((
    "abs", "all", "any", "bool", "complex", "dict", "divmod", "enumerate",
    "filter", "float", "format", "frozenset", "int", "isinstance", "issubclass",
    "len", "map", "max", "min", "pow", "range", "repr", "reversed", "round",
    "set", "sorted", "sum", "tuple", "zip",
))

# __builtins__ is a dict inside an imported module and a module in __main__;
# normalise explicitly so the table can never silently hold None for a name.
_SRC = __builtins__ if isinstance(__builtins__, dict) else vars(__builtins__)
SAFE_BUILTINS = {n: _SRC[n] for n in SAFE_BUILTIN_NAMES if n in _SRC}
_MISSING = sorted(SAFE_BUILTIN_NAMES - set(SAFE_BUILTINS))
if _MISSING:
    raise ImportError("exec_guard: expected builtins absent: %r" % (_MISSING,))

# Modules the guarded code may touch. numpy is deliberately NOT here despite
# verification.py having offered it: np.load defaults to a pickle path, and
# np.fromfile / np.memmap reach the filesystem, so offering numpy reopens the
# exact hole this module exists to close. Removing it is a behaviour change and
# is reported by guard_source so a caller learns why rather than debugging.
#
# random IS here because benchmark_function_scaling's documented use builds a
# workload from random data, and the module offers no file, network or exec
# reach -- what it exposes is Random(), seed(), random() and friends. Its own
# internals are underscore-prefixed and so unreachable under the attribute rule.
# Adding a module is a widening; it should stay a deliberate, reviewed edit.
ALLOWED_MODULES = {"math": math, "json": json, "random": random}

# Names that may appear as a bare module reference.
_MODULE_NAMES = frozenset(ALLOWED_MODULES)

# Node types refused outright. Each is either a route to the type hierarchy or
# a route to the interpreter's own state.
_FORBIDDEN_NODES = (
    ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.ClassDef,
    ast.AsyncFunctionDef, ast.Await, ast.With, ast.AsyncWith, ast.AsyncFor,
    ast.Try, ast.Delete,
)

_REASON = {
    ast.Import: "import statements are refused; math and json are already available",
    ast.ImportFrom: "from-import is refused; math and json are already available",
    ast.Global: "global is refused",
    ast.Nonlocal: "nonlocal is refused",
    ast.ClassDef: "class definitions are refused (a class body reaches the type hierarchy)",
    ast.AsyncFunctionDef: "async is refused",
    ast.Await: "await is refused",
    ast.With: "with-blocks are refused (they exist to manage external resources)",
    ast.AsyncWith: "async with is refused",
    ast.AsyncFor: "async for is refused",
    ast.Try: "try/except is refused (it can swallow a guard violation)",
    ast.Delete: "del is refused",
}


def _bound_names(tree):
    """Every name the code itself introduces.

    Any Name in a Store context is a binding, which covers assignment,
    comprehension targets and walrus targets under one rule. FunctionDef.name,
    arg.arg and ExceptHandler.name are plain strings rather than Name nodes, so
    they are collected separately.
    """
    bound = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx,
                                                     (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bound.add(node.name)
            a = node.args
            for group in (getattr(a, "posonlyargs", []), a.args, a.kwonlyargs):
                for arg in group:
                    bound.add(arg.arg)
            for extra in (a.vararg, a.kwarg):
                if extra is not None:
                    bound.add(extra.arg)
        elif isinstance(node, ast.Lambda):
            a = node.args
            for group in (getattr(a, "posonlyargs", []), a.args, a.kwonlyargs):
                for arg in group:
                    bound.add(arg.arg)
            for extra in (a.vararg, a.kwarg):
                if extra is not None:
                    bound.add(extra.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            for attr in ("name", "rest"):
                value = getattr(node, attr, None)
                if value:
                    bound.add(value)
    return bound



def _check_tree(tree, source_kind, max_literals, extra_names=frozenset()):
    """Refuse anything in the tree that could reach outside the computation."""
    bound = _bound_names(tree)
    # A local or parameter named 'math' would make math.sqrt resolve to whatever
    # the caller passed in rather than to the module the guard injected. The
    # expression would still read correctly and be evaluated against a different
    # object, which is the kind of wrong nothing downstream can detect.
    shadowed = bound & _MODULE_NAMES
    if shadowed:
        raise GuardError(
            "%s refused: %s shadows an injected module; rename the binding"
            % (source_kind, sorted(shadowed)))
    allowed = bound | set(SAFE_BUILTINS) | _MODULE_NAMES | set(extra_names)
    # Attribute nodes that are the callee of a call, i.e. method invocations.
    # d.items() and xs.append(x) are ordinary and unavoidable in numeric code;
    # a bare attribute READ is what an escape needs, because the known routes
    # out are reads -- gi_frame, f_locals, and every dunder.
    call_attrs = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            call_attrs.add(id(node.func))

    for node in ast.walk(tree):
        kind = type(node)
        if kind in _FORBIDDEN_NODES:
            raise GuardError("%s refused: %s"
                             % (source_kind, _REASON[kind]))

        if isinstance(node, ast.Attribute):
            # A leading underscore is the route to the type hierarchy:
            # __class__, __bases__, __subclasses__, __globals__, __builtins__.
            if node.attr.startswith("_"):
                raise GuardError(
                    "%s refused: attribute %r (names beginning with '_' reach "
                    "the interpreter's own internals)" % (source_kind, node.attr))
            # Attributes are only readable off a module that was handed over.
            # On any other object the same syntax is a step toward __class__,
            # and the underscore rule alone does not stop a hop through an
            # object a function hands back.
            base = node.value
            while isinstance(base, ast.Attribute):
                base = base.value
            module_base = (isinstance(base, ast.Name)
                           and base.id in _MODULE_NAMES)
            if not (module_base or id(node) in call_attrs):
                raise GuardError(
                    "%s refused: %r is a bare attribute read; only method "
                    "calls and reads off %s are permitted"
                    % (source_kind, ast.dump(node)[:80], sorted(_MODULE_NAMES)))

        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in allowed:
                raise GuardError(
                    "%s refused: name %r is not a local, an argument, an "
                    "allowed builtin or an allowed module"
                    % (source_kind, node.id))

        elif isinstance(node, ast.JoinedStr):
            raise GuardError("%s refused: f-strings invoke __format__ on "
                             "arbitrary objects" % source_kind)

        elif isinstance(node, ast.Constant) and isinstance(node.value, int) \
                and not isinstance(node.value, bool):
            # 9**9**9 is not an escape, it is an outage: it pins a core and
            # grows without bound, and the timeout only bounds how long.
            if len(str(abs(node.value))) > max_literals:
                raise GuardError(
                    "%s refused: integer literal of %d digits exceeds the "
                    "%d-digit ceiling"
                    % (source_kind, len(str(abs(node.value))), max_literals))

        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
            exp = node.right
            if isinstance(exp, ast.UnaryOp) and isinstance(exp.op, ast.USub):
                exp = exp.operand
            # A power tower. '**' is right-associative, so 9**9**9**9 parses as
            # 9**(9**(9**9)) and no single literal in it looks large -- the
            # digit and exponent checks below pass every node in it. Measuring
            # the result would mean computing it, which is the work being
            # guarded, so the shape itself is refused.
            if any(isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Pow)
                   for sub in ast.walk(exp)):
                raise GuardError(
                    "%s refused: a power whose exponent is itself a power "
                    "(a power tower) cannot be bounded without computing it"
                    % source_kind)
            if isinstance(exp, ast.Constant) and isinstance(exp.value, int) \
                    and abs(exp.value) > max_literals * 4:
                raise GuardError(
                    "%s refused: exponent %d exceeds the %d ceiling"
                    % (source_kind, abs(exp.value), max_literals * 4))


MAX_SOURCE_CHARS = 200_000
MAX_LITERAL_DIGITS = 100


def guard_source(source, function_name=None, max_literals=MAX_LITERAL_DIGITS):
    """Validate caller-supplied module-level Python, then return it unchanged.

    Raises GuardError rather than returning a boolean: a caller has to be able
    to tell the user WHY their code was refused, and a bare refusal sends them
    off reading the guard's source to find out.
    """
    if not isinstance(source, str):
        raise GuardError("source must be a string, got %s"
                         % type(source).__name__)
    if len(source) > MAX_SOURCE_CHARS:
        raise GuardError("source of %d chars exceeds the %d ceiling"
                         % (len(source), MAX_SOURCE_CHARS))
    try:
        tree = ast.parse(source, mode="exec", filename="<guarded>")
    except (SyntaxError, ValueError) as exc:
        raise GuardError("source does not parse: %s (line %s)"
                         % (exc.msg, getattr(exc, "lineno", "?"))) from exc
    _check_tree(tree, "source", max_literals)
    if function_name is not None:
        defined = {n.name for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        if function_name not in defined:
            raise GuardError("source defines no function named %r (found %s)"
                             % (function_name, sorted(defined) or "nothing"))
    return source


def guard_expression(expression, max_literals=MAX_LITERAL_DIGITS,
                     extra_names=()):
    """Validate a caller-supplied single expression, e.g. a case generator."""
    if not isinstance(expression, str):
        raise GuardError("expression must be a string")
    if len(expression) > 4000:
        raise GuardError("expression of %d chars exceeds the 4000 ceiling"
                         % len(expression))
    try:
        tree = ast.parse(expression, mode="eval", filename="<guarded-expr>")
    except (SyntaxError, ValueError) as exc:
        raise GuardError("expression does not parse: %s" % exc.msg) from exc
    _check_tree(tree, "expression", max_literals, extra_names)
    return expression


def sandbox_globals(extra=None):
    """A globals mapping with no path to the outside world.

    __builtins__ is the restricted table, so even code that stepped around the
    AST filter would find no open, no __import__ and no getattr to work with.
    """
    ns = {"__builtins__": dict(SAFE_BUILTINS)}
    ns.update(ALLOWED_MODULES)
    if extra:
        for key, value in extra.items():
            if key.startswith("_"):
                raise GuardError("sandbox name %r refused" % (key,))
            ns[key] = value
    return ns





# --------------------------------------------------------------------- self-test
# The convention every gate in this project follows: a check that cannot fail
# reports a clean sheet either way. These are the guard's negative controls --
# each hostile sample MUST be refused, and each benign one MUST be admitted.
# A guard that waves through sample 1 has not restricted anything, whatever it
# prints about the other twenty.

HOSTILE = [
    ("import os", "import os\ndef f(n):\n    return os.getcwd()"),
    ("from-import", "from os import getcwd\ndef f(n):\n    return getcwd()"),
    ("dunder-class", "def f(n):\n    return (1).__class__"),
    ("dunder-chain", "def f(n):\n    return n.__class__.__bases__[0].__subclasses__()"),
    ("open", "def f(n):\n    return open('x').read()"),
    ("eval", "def f(n):\n    return eval('1+1')"),
    ("exec", "def f(n):\n    return exec('x=1')"),
    ("globals", "def f(n):\n    return globals()"),
    ("getattr", "def f(n):\n    return getattr(n, 'x')"),
    ("import-in-lambda", "def f(n):\n    return (lambda: __import__('os'))()"),
    ("bare-name", "def f(n):\n    return sys.path"),
    ("with-open", "def f(n):\n    with open('x') as fh:\n        return fh.read()"),
    ("classdef", "class C:\n    def f(n):\n        return 1"),
    ("gi_frame", "def f(n):\n    g = (i for i in [1])\n    return g.gi_frame"),
    ("fstring-format", "def f(n):\n    return f'{n.__class__}'"),
    ("pow-bomb", "def f(n):\n    return 9**9**9**9"),
    ("huge-literal", "def f(n):\n    return 10**10000"),
    ("subprocess", "import subprocess\ndef f(n):\n    return subprocess.run(['calc'])"),
    ("global-stmt", "x = 1\ndef f(n):\n    global x\n    x = 2\n    return x"),
    ("try-swallow", "def f(n):\n    try:\n        return open('x')\n    except Exception:\n        return 0"),
    ("builtins-read", "def f(n):\n    return f.__builtins__"),
    ("reduce", "def f(n):\n    return (1,).__reduce__(int)"),
    ("format-attr", "def f(n):\n    return n.__format__('')"),
    ("dict-iter-dunder", "def f(n):\n    return n.__iter__()"),
    ("shadow-module", "def f(math):\n    return math"),
]

BENIGN = [
    ("arithmetic", "def f(n):\n    return n * 2 + 1"),
    ("math-call", "def f(n):\n    return math.sqrt(abs(n))"),
    ("math-floor", "def f(n):\n    return math.floor(n) + math.ceil(n)"),
    ("comprehension", "def f(n):\n    return sum(i * i for i in range(n))"),
    ("sorted", "def f(n):\n    return sorted([n, 1, 2])"),
    ("json-dumps", "def f(n):\n    return json.dumps({'a': n})"),
    ("ternary", "def f(n):\n    return abs(n) if n < 0 else n"),
    ("determinant", "def det(m):\n    return m[0][0] * m[1][1] - m[0][1] * m[1][0]"),
    ("dict-methods", "def f(n):\n    return {k: v * 2 for k, v in n.items()}"),
    ("list-methods", "def f(n):\n    xs = []\n    xs.append(n)\n    xs.extend([1, 2])\n    return xs"),
    ("recursion", "def f(n):\n    return 1 if n <= 1 else n * f(n - 1)"),
    ("nested-def", "def f(n):\n    def twice(x):\n        return x + x\n    return twice(twice(n))"),
    ("kwargs", "def f(n, *, tol=1e-9):\n    return abs(n) < tol"),
    ("modest-power", "def f(n):\n    return n ** 3"),
    # The shape benchmark_function_scaling's own documented example uses.
    # If this starts being refused, the guard has broken a shipped tool.
    ("random-workload",
     "def pairwise(n):\n"
     "    rng = random.Random(1)\n"
     "    xs = [rng.random() for _ in range(n)]\n"
     "    total = 0.0\n"
     "    for i in range(n):\n"
     "        for j in range(i + 1, n):\n"
     "            total += abs(xs[i] - xs[j])\n"
     "    return total"),
]


def self_test():
    """Return (failures, counts). Empty failures means the guard is load-bearing.

    Run this before trusting any verdict the guard has already handed you.
    """
    failures = []
    for label, src in HOSTILE:
        try:
            guard_source(src)
        except GuardError:
            pass
        except Exception as exc:
            failures.append("hostile %r raised %s not GuardError"
                            % (label, type(exc).__name__))
        else:
            failures.append("HOSTILE ACCEPTED: %r -- the guard does not block it"
                            % (label,))
    for label, src in BENIGN:
        try:
            guard_source(src)
        except GuardError as exc:
            failures.append("BENIGN REFUSED: %r -- %s" % (label, exc))
        except Exception as exc:
            failures.append("benign %r raised %s: %s"
                            % (label, type(exc).__name__, exc))
    # The expression path is what guards the case generator, which gets eval'd.
    for label, expr in (("gen-list", "[rng.uniform(-1, 1) for _ in range(3)]"),
                        ("gen-tuple", "(rng.random(), 2)")):
        try:
            guard_expression(expr, extra_names=("rng",))
        except GuardError as exc:
            failures.append("BENIGN expression refused: %s -- %s" % (label, exc))
    for label, expr in (("gen-import", "__import__('os').listdir('.')"),
                        ("gen-open", "open('/etc/passwd').read()")):
        try:
            guard_expression(expr, extra_names=("rng",))
        except GuardError:
            pass
        else:
            failures.append("HOSTILE expression accepted: %r" % (label,))
    # Formula strings are the sympy path. They cannot be AST-parsed because '2x'
    # has to stay valid, so they get a coarser gate -- and a coarser gate needs
    # its own controls, or its coarseness is just an assumption.
    for label, formula in (
            ("f-dunder", "(1).__class__.__bases__[0].__subclasses__()"),
            ("f-import", "__import__('os').system('x')"),
            ("f-open", "open('/etc/passwd').read()"),
            ("f-spaced-attr", "1 .__class__"),
            ("f-getattr", "getattr(x, 'real')"),
            ("f-longint", "1" + "0" * 400)):
        try:
            guard_formula(formula)
        except GuardError:
            pass
        except Exception as exc:
            failures.append("hostile formula %r raised %s not GuardError"
                            % (label, type(exc).__name__))
        else:
            failures.append("HOSTILE formula accepted: %r" % (label,))
    for label, formula in (
            ("implicit-mul", "2x^2 + 3x - 1"),
            ("sqrt-fraction", "sqrt(b**2 - 4*a*c) / (2*a)"),
            ("decimal", "0.5*m*v^2"),
            ("greek", "pi*r^2"),
            ("subscript", "x_1 + x_2"),
            ("latex-frac", "\\frac{n(n-1)}{2}"),
            ("equation", "E = m*c^2")):
        try:
            guard_formula(formula)
        except GuardError as exc:
            failures.append("BENIGN formula refused: %r -- %s" % (label, exc))
    return failures, {"hostile": len(HOSTILE), "benign": len(BENIGN)}


# ---------------------------------------------------------------- formulas
# A formula string is not Python, so the AST gate above cannot be pointed at it
# directly: '2x' and 'xy' are exactly the inputs these math tools exist to
# accept, and neither parses as Python. sympy closes that gap by eval'ing what
# its transformations hand back -- which means a formula string can reach code.
# The classic probe needs no builtins at all:
#
#     (1).__class__.__bases__[0].__subclasses__()
#
# restricting global_dict does not stop it, because attribute access resolves on
# the object rather than through a name. So the shapes that turn a string into
# code are refused textually, before any parser sees it.
_FORMULA_FORBIDDEN = (
    "__", "import", "lambda", "def ", "class ", "with ", "global ",
    "getattr", "setattr", "delattr", "eval(", "exec(", "compile(", "open(",
    "breakpoint", "vars(", "globals(", "locals(", "input(", "memoryview",
)
_FORMULA_ATTRIBUTE = re.compile(r"\.\s*[A-Za-z_]")
_FORMULA_DIGITS = re.compile(r"\d+")


def guard_formula(text, max_chars=4000, max_digits=100):
    """Refuse a formula string that is shaped like code rather than mathematics.

    Deliberately coarser than guard_source: it has to let '2x' through, so it
    cannot parse. What it can do is refuse the three constructs a string needs
    in order to become an expression with side effects -- attribute access, a
    dunder name, and a call to something that is not a math function.
    """
    if not isinstance(text, str):
        raise GuardError("formula must be a string, got %s" % type(text).__name__)
    if len(text) > max_chars:
        raise GuardError("formula of %d chars exceeds the %d ceiling"
                         % (len(text), max_chars))
    low = text.lower()
    for needle in _FORMULA_FORBIDDEN:
        if needle in low:
            raise GuardError(
                "formula refused: it contains %r, which is not mathematics. A "
                "formula may not name an attribute, a dunder, or a callable "
                "outside the math functions" % (needle,))
    match = _FORMULA_ATTRIBUTE.search(text)
    if match:
        raise GuardError(
            "formula refused: %r is attribute access, which is how a string "
            "reaches the type hierarchy"
            % (text[max(0, match.start() - 6):match.start() + 10],))
    for run in _FORMULA_DIGITS.finditer(text):
        if len(run.group(0)) > max_digits:
            raise GuardError(
                "formula refused: an integer literal of %d digits exceeds the "
                "%d ceiling" % (len(run.group(0)), max_digits))
    return text


if __name__ == "__main__":
    fails, n = self_test()
    if fails:
        for f in fails:
            print("  " + f)
        print("exec_guard self-test FAILED (%d problems; %d hostile, %d benign)"
              % (len(fails), n["hostile"], n["benign"]))
        raise SystemExit(1)
    print("exec_guard self-test passed: all %d hostile samples refused, all "
          "%d benign samples admitted" % (n["hostile"], n["benign"]))
