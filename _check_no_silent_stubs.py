"""Fail if a registered tool is a stub, or caps its output without saying so.

Two claims a tool can make that automation cannot otherwise distinguish from truth.

A STUB is a registered tool whose body is only `pass`, `...`, or
`raise NotImplementedError`, or that returns a literal saying it is not implemented.
It appears in tools/list, a smoke run sees it answer, and a reader concludes the
capability exists.

An INVISIBLE CAP is a result sliced to a literal length with no marker in the payload.
Truncation is often right -- bounding output is the point of several tools here. What
is not acceptable is truncation the caller cannot see. This gate's first run found four
real ones: an inspected URL echoed at 400 characters with no length, so a reader could
not tell a 400-character URL from a 4000-character one in the one tool whose job is
reading hostile URLs; a file list capped at 50 that read as complete; error highlights
capped at 15 of up to 20 collected; and a note id abbreviated inside an error message
that told the user to go act on it.

PROXY, STATED: a cap counts as disclosed when the enclosing function's own source
mentions truncation. That is a checkable proxy for "the payload reports its own limit",
not a proof -- a function could contain the word and still omit the field. It is much
better than no check, and it is named here so a green line is not read as stronger
than it is. Slices under 10 are ignored: those are coordinate pairs, not output caps.
"""

import ast
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

CAPS_BASELINE = _workspace.join("_caps_baseline.json")

DISCLOSE = ("truncat", "omitted", "more_items", "clipped", "elided", "beyond",
            "chars_skipped", "lines_skipped", "first_n", "max_reported")
MIN_CAP = 10
STUB_TEXT = ("not implemented", "unimplemented", "not yet implemented", "stub",
             "coming soon", "placeholder")


def _body_without_docstring(func):
    body = list(func.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(
            body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    return body


def _is_stub(func) -> str:
    """Why this function is a stub, or "" if it does real work."""
    body = _body_without_docstring(func)
    if not body:
        return "empty body"
    if all(isinstance(s, ast.Pass) for s in body):
        return "body is only pass"
    if all(isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
           and s.value.value is Ellipsis for s in body):
        return "body is only Ellipsis"
    if len(body) == 1 and isinstance(body[0], ast.Raise):
        exc = body[0].exc
        # `raise NotImplementedError` and `raise NotImplementedError("x")` are the
        # same claim. The first is an ast.Name and the second an ast.Call, so a
        # check that only accepts the parenthesised form misses the common case.
        target = exc.func if isinstance(exc, ast.Call) else exc
        if getattr(target, "id", None) == "NotImplementedError":
            return "raises NotImplementedError"
    for node in ast.walk(func):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            low = node.value.value.lower()
            if len(low) < 160 and any(p in low for p in STUB_TEXT):
                return "returns the literal %r" % node.value.value[:60]
    return ""


def _undisclosed_caps(func) -> list:
    """Literal slices inside the function with no disclosure marker nearby."""
    source = getattr(func, "source_text", "")
    text = ast.get_source_segment(source, func) or ""
    if any(word in text.lower() for word in DISCLOSE):
        return []
    caps = []
    for node in ast.walk(func):
        if not isinstance(node, ast.Subscript) or not isinstance(node.slice, ast.Slice):
            continue
        upper = node.slice.upper
        if isinstance(upper, ast.Constant) and isinstance(upper.value, int) \
                and upper.value >= MIN_CAP:
            caps.append((node.lineno, upper.value))
    return caps


def tool_functions(path: str, names):
    """{tool_name: FunctionDef} for the registered names found in one module."""
    source = gl.read_text(path)
    tree = ast.parse(source, filename=path)
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.name in names:
            node.source_text = source
            out.setdefault(node.name, node)
    return out


def selftest() -> str:
    """A stub and an undisclosed cap must fire; a disclosed cap must be spared."""
    source = (
        "def stubbed(a):\n"
        "    '''Documented.'''\n"
        "    raise NotImplementedError\n"
        "def lying(a):\n"
        "    return 'tool not implemented yet'\n"
        "def capped(items):\n"
        "    return {'rows': items[:50]}\n"
        "def honest(items):\n"
        "    shown = items[:50]\n"
        "    return {'rows': shown, 'truncated': len(items) > 50,\n"
        "            'items_omitted': max(0, len(items) - 50)}\n"
        "def pair(point):\n"
        "    return point[:2]\n"
    )
    funcs = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.FunctionDef):
            node.source_text = source
            funcs[node.name] = node

    if not _is_stub(funcs["stubbed"]):
        raise AssertionError("missed a body that only raises NotImplementedError")
    if not _is_stub(funcs["lying"]):
        raise AssertionError("missed a literal 'not implemented' return")
    if _is_stub(funcs["honest"]):
        raise AssertionError("called a real implementation a stub")
    if [c for _, c in _undisclosed_caps(funcs["capped"])] != [50]:
        raise AssertionError("missed the undisclosed [:50] cap: %r"
                             % _undisclosed_caps(funcs["capped"]))
    if _undisclosed_caps(funcs["honest"]):
        raise AssertionError("flagged a cap that reports its own limit")
    if _undisclosed_caps(funcs["pair"]):
        raise AssertionError("flagged a [:2] pair slice as an output cap")
    return ("flagged a NotImplementedError stub, a 'not implemented' literal and an "
            "undisclosed [:50] cap; spared a payload carrying 'truncated' and a "
            "[:2] pair")


def main() -> int:
    gate = gl.main_gate("_check_no_silent_stubs.py")
    gate.run_selftest(selftest)

    registry_path = _workspace.registry_path()
    if not os.path.isfile(registry_path):
        gate.abort("registry missing: %s" % gl.rel(registry_path))
    registry = gl.load_json(registry_path)
    servers = registry.get("servers") or {}
    if not servers:
        gate.abort("registry has no servers; refusing to certify an empty set")

    modules = dict(gl.SERVER_MODULES)
    guard_path = _workspace.join(gl.GUARD_MODULE)
    guard_levers = set(gl.guard_tool_names())
    guard_funcs = {}
    if os.path.isfile(guard_path):
        try:
            guard_funcs = tool_functions(guard_path, guard_levers)
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            gate.fail("%s cannot be inspected, so the guardrail levers cannot be "
                      "resolved to a body: %s" % (gl.GUARD_MODULE, exc))
    checked = 0
    caps = []
    for server, spec in sorted(servers.items()):
        module = modules.get(server)
        if not module:
            gate.fail("registry server %r has no known module to inspect" % server)
            continue
        path = _workspace.join(module)
        if not os.path.isfile(path):
            gate.fail("%s: module %s missing" % (server, module))
            continue
        names = set((spec.get("tools") or {}).keys())
        if not names:
            gate.fail("%s: registry lists zero tools" % server)
            continue
        try:
            funcs = tool_functions(path, names)
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            gate.fail("%s: cannot inspect: %s" % (server, exc))
            continue
        for name in sorted(names):
            func = funcs.get(name)
            if func is None:
                # The guardrail levers are registered by policy_guard.install()
                # through add_tool, so their bodies live in policy_guard.py and
                # not in the server that advertises them. Resolve them there
                # rather than wave the name through: a lever is still a tool in
                # tools/list, and rag_guardrail_add that did nothing would be
                # exactly as misleading here as a stub in rag_tools.py.
                func = guard_funcs.get(name)
            if func is None:
                gate.fail("%s: %s is registered but no such function exists in "
                          "%s or %s" % (server, name, module, gl.GUARD_MODULE))
                continue
            checked += 1
            stub = _is_stub(func)
            if stub:
                gate.fail("%s: tool %s is a stub -- %s. It is advertised in "
                          "tools/list, so a caller cannot tell it does nothing"
                          % (server, name, stub))
            for lineno, cap in _undisclosed_caps(func):
                caps.append((server, name, lineno, cap))

    # Stubs are never baselined: a tool that does nothing and is advertised is a
    # defect on the day it appears. Caps are, because this gate's disclosure proxy
    # is coarse and 61 pre-existing caps is not a list to fix blind. The baseline is
    # a debt register -- the total is printed every run, and any NEW undisclosed cap
    # or any increase fails.
    counts = {}
    for server, name, _lineno, _cap in caps:
        counts["%s::%s" % (server, name)] = counts.get("%s::%s" % (server, name), 0) + 1

    if "--write-baseline" in sys.argv:
        with io.open(CAPS_BASELINE, "w", encoding="utf-8", newline="\r\n") as fh:
            fh.write(json.dumps(counts, indent=2, sort_keys=True) + "\n")
        print("caps baseline written: %d undisclosed cap(s) across %d tool(s)"
              % (len(caps), len(counts)))
        return 0

    if not os.path.isfile(CAPS_BASELINE):
        gate.abort("caps baseline missing: %s (run `python _check_no_silent_stubs.py "
                   "--write-baseline` after reviewing the list)" % gl.rel(CAPS_BASELINE))
    baseline = gl.load_json(CAPS_BASELINE)
    for key, count in sorted(counts.items()):
        allowed = int(baseline.get(key, 0))
        if count > allowed:
            where = [(ln, cap) for s, n, ln, cap in caps
                     if "%s::%s" % (s, n) == key]
            gate.fail("%s has %d undisclosed output cap(s), baseline allows %d "
                      "(slices %s). Put the limit in the payload -- a 'truncated' "
                      "flag or an omitted count -- or re-baseline after reviewing "
                      "each one" % (key, count, allowed,
                                    ", ".join("[:%d]@%d" % (c, l) for l, c in where)))

    gate.note("%d undisclosed output cap(s) across %d tool(s) at baseline -- "
              "tolerated, not approved" % (len(caps), len(counts)))
    if gate.ok:
        gate.summary("no tool is a stub, and no new cap hides its own limit (%d "
                     "tools inspected across %d servers)"
                     % (checked, len(servers)))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

