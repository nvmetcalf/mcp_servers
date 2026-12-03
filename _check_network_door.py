"""Fail if a server opens a socket outside guarded_get without a written reason.

guarded_get is the only sanctioned way to fetch a URL a model chose: it refuses
non-public addresses, re-validates and pins every redirect hop, and caps the body.
A raw requests.get() next to it bypasses all of that silently, and turns a fetch tool
into a read primitive for the whole internal network -- a public host that 302s to
http://169.254.169.254/ is the entire SSRF exploit and needs no vulnerability on the
host that was checked.

So every network-shaped call must be either guarded_get, or carry a `NET-EXEMPT:`
comment in the enclosing function giving the reason. Exemptions are legitimate --
an operator-configured vault host, a loopback inference daemon, the guard's own
session -- but they must be written down, because "the model does not choose this
URL" is a claim about the code, not a property the code has.

Two further rules:

  * `verify=False` is never allowed, exempt or not. A pinned transport that stops
    checking who owns the certificate would pass every other gate in this suite.
  * Any request-making call must state `allow_redirects=` explicitly. requests
    follows redirects by default, so a call that never mentions it can be sent to a
    private address by one 302 from a host that passed every check -- and an
    exemption about the URL does not get to assert that claim on its behalf.

Detection is by AST, not grep: a call inside a string cannot hide, and a mention of
requests.get in a docstring cannot raise a false alarm. The self-test proves both.
"""

import ast
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402

MARKER = "NET-EXEMPT"
ROOTS = ("requests", "httpx", "aiohttp", "urllib", "socket", "http", "session",
         "sess")
VERBS = ("get", "post", "put", "delete", "head", "options", "patch")


def _root_name(node):
    """Leftmost identifier of an attribute chain, lowercased."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    if isinstance(node, ast.Call):
        return _root_name(node.func)
    if isinstance(node, ast.Name):
        return node.id.lower()
    return ""


def _call_name(node):
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return ""


def network_calls(tree):
    """Yield (call, verb, root) for every network-shaped call in the module."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        verb = _call_name(node)
        root = _root_name(node.func)
        if root in ROOTS and verb in VERBS + ("Session", "urlopen", "request"):
            yield node, verb, root
        elif verb in ("urlopen", "create_connection"):
            yield node, verb, root


def _func_ranges(tree):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append((node.lineno, node.end_lineno or node.lineno))
    return out


def _exempted(call, func_ranges, comments):
    """A NET-EXEMPT marker on the call itself, or anywhere in its function."""
    for start, end in func_ranges:
        if start <= call.lineno <= end:
            for line, text in comments.items():
                if start <= line <= end and MARKER in text:
                    return True
    for line in range(call.lineno, (call.end_lineno or call.lineno) + 1):
        if MARKER in comments.get(line, ""):
            return True
    return False


def has_kwarg(call, name):
    return any(kw.arg == name for kw in call.keywords)


def kwarg_is_false(call, name):
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant):
            if kw.value.value is False:
                return True
    return False


def scan(source: str, path: str):
    """(unsanctioned, no_redirect_policy, verify_false) for one module."""
    tree = ast.parse(source, filename=path)
    comments = gl.comments_in(source)
    func_ranges = _func_ranges(tree)

    unsanctioned, no_policy, bad_verify = [], [], []
    for call, verb, root in network_calls(tree):
        if kwarg_is_false(call, "verify"):
            bad_verify.append((call.lineno, verb, root))
        if _call_name(call) == "guarded_get":
            continue
        if not _exempted(call, func_ranges, comments):
            unsanctioned.append((call.lineno, verb, root))
        elif verb in VERBS and not has_kwarg(call, "allow_redirects"):
            no_policy.append((call.lineno, verb, root))
    return unsanctioned, no_policy, bad_verify


def selftest() -> str:
    """Every rule must fire on a planted fault and spare the sanctioned shapes."""
    src = (
        "import requests\n"
        "from content_safety import guarded_get\n"
        "def bare(url):\n"
        "    return requests.get(url)\n"
        "def exempt(url):\n"
        "    # NET-EXEMPT: fixed authority -- literal host, model cannot change it\n"
        "    return requests.get(url, allow_redirects=False)\n"
        "def no_policy(url):\n"
        "    # NET-EXEMPT: operator host\n"
        "    return requests.post(url)\n"
        "def insecure(url):\n"
        "    # NET-EXEMPT: operator host\n"
        "    return requests.get(url, allow_redirects=False, verify=False)\n"
        "def guarded(url):\n"
        "    return guarded_get(url)\n"
        "def only_a_docstring():\n"
        '    """This tool never calls requests.get anywhere."""\n'
        "    return 1\n"
    )
    unsanctioned, no_policy, bad_verify = scan(src, "<control>")
    if [v for _, v, _ in unsanctioned] != ["get"]:
        raise AssertionError("unsanctioned detection wrong: %r" % unsanctioned)
    if [v for _, v, _ in no_policy] != ["post"]:
        raise AssertionError("missing redirect policy not flagged: %r" % no_policy)
    if [v for _, v, _ in bad_verify] != ["get"]:
        raise AssertionError("verify=False not flagged: %r" % bad_verify)
    return ("flagged a bare requests.get, an exempt call with no redirect policy "
            "and verify=False; spared guarded_get, an exempt call that states "
            "allow_redirects=False, and a docstring mention")


def main() -> int:
    gate = gl.main_gate("_check_network_door.py")
    gate.run_selftest(selftest)

    servers = gl.server_sources()
    if not servers:
        gate.abort("no server modules found; refusing to certify an empty tree")
    excused = 0
    for name, path in servers:
        try:
            source = gl.read_text(path)
        except (OSError, UnicodeDecodeError) as exc:
            gate.fail("%s: unreadable: %s" % (name, exc))
            continue
        try:
            unsanctioned, no_policy, bad_verify = scan(source, gl.rel(path))
        except SyntaxError as exc:
            gate.fail("%s: does not parse: line %s: %s"
                      % (name, exc.lineno, exc.msg))
            continue
        key = gl.rel(path).replace("\\", "/")
        for lineno, verb, root in bad_verify:
            gate.fail("%s:%d %s.%s passes verify=False, which is never allowed"
                      % (key, lineno, root or "?", verb))
        for lineno, verb, root in unsanctioned:
            gate.fail("%s:%d %s.%s opens a socket outside guarded_get with no "
                      "%s reason comment" % (key, lineno, root or "?", verb, MARKER))
        for lineno, verb, root in no_policy:
            gate.fail("%s:%d %s.%s is exempt but does not state allow_redirects=, "
                      "so it follows redirects by default"
                      % (key, lineno, root or "?", verb))
        excused += len(bad_verify) + len(unsanctioned) + len(no_policy)

    if gate.ok:
        gate.summary("every network call is either guarded_get or carries a written "
                     "reason (%d servers scanned, %d excused call(s))"
                     % (len(servers), excused))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

