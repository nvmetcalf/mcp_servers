"""The guardrail layer is installed on every server, and a refusal actually bites.

Why this is a gate and not just a module
----------------------------------------
policy_guard.py is the cautionary case in this repo, named as such by
_check_phi_wiring.py's own docstring: implemented, smoke-tested against a
throwaway MCPServer, and imported by nothing for months. A guard that exists but
is not wired is worth exactly what no guard is worth, and the failure is
invisible -- every call still returns a plausible success, because the only thing
missing is a refusal. Smoke-passing and wired-in are different claims, and the
check that separates them is a reference search for the install call, not another
test of the module.

So this gate asserts three things, in increasing order of cost:

  1. SOURCE (fast, imports nothing): every declared server module contains a
     module-level `policy_guard.install(mcp, "<name>")`, the name is the one that
     module's own MCPServer was constructed with, the receiver is `mcp`, and the
     call sits AFTER the last `@mcp.tool()` definition. Ordering is not
     pedantry: the input schema is computed at registration, so installing
     against an empty table wraps nothing and leaves every tool bare while
     coverage still reports the server as installed.

  2. COVERAGE (imports all eighteen in a child): coverage_report() names all
     eighteen, lists nothing unguarded, and every server's dispatch is wrapped.
     A child because server modules reassign sys.stdout at module scope -- the
     thing under test must not corrupt the process reporting on it.

  3. BEHAVIOUR (the part a reference search cannot establish): a call that a
     shipped guardrail refuses is refused THROUGH THE PROTOCOL PATH, and the
     refusal text names the guardrail id. Naming the id is what distinguishes
     "the guard refused" from "the tool happened to error for another reason" --
     rag_clear_store rejects a missing confirm on its own, so a bare refusal
     here would prove nothing about the guard. Then the prerequisite rule is
     satisfied and the same call is allowed, which proves the layer does not
     merely deny everything, and a corrupted ledger denies a call that was
     allowed moments before, which proves fail-closed is real.

Measured, and asserted as measured rather than as documented: the SDK re-raises a
tool failure as `Error executing tool X: ...`, so the guard's `rule_ids` and
`reason_code` attributes do NOT survive to an MCP client. The rule id reaches the
client inside the message text, and the structured ids reach the ledger. The
assertions below check exactly that, not the stronger claim the wrapper makes in
process.
"""

import ast
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

POLICY_DIR = _workspace.join("_scratch", "policy_wiring_ledger")
CHILD_TIMEOUT_SECONDS = 600

# The marker every refusal ends with: "[guardrail <id> v<n>; N rule(s) matched
# this call]". Asserting the id rather than the sentence means a refusal from the
# tool's own body cannot be mistaken for a refusal from the guard.
REFUSAL_MARKER = "[guardrail %s"


# --------------------------------------------------------------------------
# 1. the source-level check: the install call exists, names itself correctly,
#    and runs after registration
# --------------------------------------------------------------------------

def _tool_def_lines(tree):
    """Line numbers of module-level functions decorated with @mcp.tool()."""
    lines = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            text = ast.dump(dec)
            if "attr='tool'" in text and "id='mcp'" in text:
                lines.append(node.lineno)
                break
    return lines


def _install_calls(tree):
    """Module-level policy_guard.install(...) calls: (receiver, name, lineno)."""
    found = []
    for node in tree.body:
        if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)):
            continue
        call = node.value
        func = call.func
        if not (isinstance(func, ast.Attribute) and func.attr == "install"):
            continue
        if not (isinstance(func.value, ast.Name)
                and func.value.id == "policy_guard"):
            continue
        receiver = "mcp"
        if call.args and isinstance(call.args[0], ast.Name):
            receiver = call.args[0].id
        name = None
        if len(call.args) > 1 and isinstance(call.args[1], ast.Constant):
            name = call.args[1].value
        found.append((receiver, name, node.lineno))
    return found


def check_source(source, declared):
    """Problems for one server module. `declared` is its MCPServer name.

    Pure and string-in/answers-out so the self-test can feed it planted faults.
    """
    problems = []
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return ["%s does not parse: %s" % (declared, exc)]

    imported = any(
        (isinstance(n, ast.Import)
         and any(a.name == "policy_guard" for a in n.names))
        or (isinstance(n, ast.ImportFrom) and n.module == "policy_guard")
        for n in tree.body)
    if not imported:
        problems.append("%s never imports policy_guard" % declared)

    calls = _install_calls(tree)
    if not calls:
        problems.append(
            "%s never calls policy_guard.install() -- the guard is not wired "
            "into this server, so its tools run unchecked" % declared)
        return problems
    if len(calls) > 1:
        problems.append("%s calls policy_guard.install() %d times; one server "
                        "should be installed once" % (declared, len(calls)))

    tool_lines = _tool_def_lines(tree)
    for receiver, name, lineno in calls:
        if receiver != "mcp":
            problems.append("%s installs on %r, not on mcp"
                            % (declared, receiver))
        if name != declared:
            problems.append("%s installs as %r; the name must match the "
                            "MCPServer it guards, or the ledger records calls "
                            "against a server that does not exist"
                            % (declared, name))
        if tool_lines and lineno < max(tool_lines):
            problems.append(
                "%s installs at line %d, before the last @mcp.tool() at line "
                "%d; the schema is computed at registration, so wrapping "
                "before it guards nothing" % (declared, lineno, max(tool_lines)))
    return problems


def selftest():
    """Plant every fault this gate claims to catch, and prove each one fires."""
    good = (
        "import policy_guard\n"
        "mcp = None\n"
        "@mcp.tool()\n"
        "def alpha():\n"
        "    pass\n"
        "@mcp.tool()\n"
        "def beta():\n"
        "    pass\n"
        'policy_guard.install(mcp, "srv")\n'
        'if __name__ == "__main__":\n'
        "    mcp.run()\n"
    )
    faults = [
        ("a removed install call",
         good.replace('policy_guard.install(mcp, "srv")\n', ""), "install"),
        ("an install under the wrong server name",
         good.replace('"srv"', '"other"'), "must match"),
        ("an install before registration",
         good.replace('policy_guard.install(mcp, "srv")\n', "")
             .replace("mcp = None\n",
                      'mcp = None\npolicy_guard.install(mcp, "srv")\n'),
         "before the last"),
        ("an install on the wrong receiver",
         good.replace("install(mcp,", "install(app,"), "not on mcp"),
        ("a missing import",
         good.replace("import policy_guard\n", ""), "never imports"),
        ("a duplicated install",
         good + 'policy_guard.install(mcp, "srv")\n', "2 times"),
    ]
    for label, source, needle in faults:
        problems = check_source(source, "srv")
        if not any(needle in p for p in problems):
            raise AssertionError("%s was missed -- detector said %r"
                                 % (label, problems))
    if check_source(good, "srv"):
        raise AssertionError("the correct module reported %r"
                             % check_source(good, "srv"))
    return ("caught a removed install, a wrong server name, an install before "
            "registration, a wrong receiver, a missing import and a duplicate; "
            "spared the correct module")


# --------------------------------------------------------------------------
# 2 + 3. the child: import all eighteen, then make a refusal, an allowance and
#        a fail-closed denial actually happen
# --------------------------------------------------------------------------

ERASE_RULE = "guard-archive-erase-needs-confirm"
PREREQ_RULE = "guard-archive-stats-need-descriptives"
# SERVER_MODULES records the entry-point FILENAME; importlib wants the module.
MODULES = [module[:-3] if module.endswith(".py") else module
           for _name, module in gl.SERVER_MODULES]


def child():
    """Run in a fresh interpreter against a throwaway ledger; print JSON.

    A throwaway ledger is not hygiene, it is determinism: require_prior_call is
    satisfied by an earlier allow, so reusing the real ledger would let a call
    recorded by an unrelated session decide whether this gate's denial fires.
    """
    import asyncio
    import importlib
    import time

    shutil.rmtree(POLICY_DIR, ignore_errors=True)
    os.makedirs(POLICY_DIR)
    os.environ["MCP_POLICY_DIR"] = POLICY_DIR

    out = {"import_errors": {}, "probes": {}}
    started = time.time()
    for module in MODULES:
        try:
            importlib.import_module(module)
        except BaseException as exc:  # noqa: BLE001 - one bad import must not hide the rest
            out["import_errors"][module] = "%s: %s" % (type(exc).__name__, exc)
    out["import_seconds"] = round(time.time() - started, 1)

    import policy_guard as pg

    cov = pg.coverage_report()
    out["installed"] = cov["installed_servers"]
    out["coverage_complete"] = cov["coverage_complete"]
    out["unguarded"] = cov["unguarded"]
    out["report_problem"] = cov.get("report_problem", "")
    out["tool_total"] = sum(e["tool_count"] for e in cov["servers"].values())
    out["server_problems"] = {s: e["problem"]
                              for s, e in cov["servers"].items() if e["problem"]}
    out["dispatch_unguarded"] = [s for s, e in cov["servers"].items()
                                 if not e["dispatch_guarded"]]
    out["introspection"] = sorted({n for e in cov["servers"].values()
                                   for n in e["introspection"]})

    rag = importlib.import_module("rag_tools")
    stats = importlib.import_module("data_analysis")

    async def attempt(server_mcp, tool, args):
        """(ran, text). A refusal raises; the refusal text IS the result."""
        try:
            got = await server_mcp.call_tool(tool, args)
            return True, str(got)
        except BaseException as exc:  # noqa: BLE001 - denial is what is being measured
            return False, str(exc)

    async def probes():
        res = {}
        ran, text = await attempt(rag.mcp, "rag_clear_store", {"confirm": ""})
        res["erase_denied"] = not ran
        # Full text, not a prefix: the guardrail id is appended at the END of the
        # refusal, after the statement and the how-to-proceed, so a truncated
        # copy reads as a refusal that named nothing. It did this to the gate
        # first, and the gate was the thing at fault.
        res["erase_text"] = text

        group1 = json.dumps([1.0, 2.0, 3.0, 4.0])
        group2 = json.dumps([2.0, 3.0, 5.0, 8.0])
        ran, text = await attempt(stats.mcp, "execute_paper_statistical_tests",
                                  {"group1_json": group1,
                                   "group2_json": group2})
        res["prereq_denied"] = not ran
        res["prereq_text"] = text

        await attempt(stats.mcp, "summarize_dataset_statistics",
                      {"group1_json": group1, "group2_json": group2})
        ran, text = await attempt(stats.mcp, "execute_paper_statistical_tests",
                                  {"group1_json": group1,
                                   "group2_json": group2,
                                   "test_type": "ttest_ind"})
        res["prereq_satisfied_allows"] = ran
        res["allow_text"] = "" if ran else text[:300]

        ran, text = await attempt(rag.mcp, "rag_guardrail_status", {})
        res["introspection_lever_ran"] = ran

        @rag.mcp.tool()
        def late_registered_probe(x: str = "") -> str:
            """Registered after install(); must be wrapped before its body."""
            return "body-ran:" + x

        await attempt(rag.mcp, "late_registered_probe", {"x": "1"})
        holder = rag.mcp._tool_manager._tools["late_registered_probe"]
        res["late_tool_wrapped"] = bool(pg.is_guarded(getattr(holder, "fn", None)))
        del rag.mcp._tool_manager._tools["late_registered_probe"]
        return res

    out["probes"] = asyncio.run(probes())

    # Two files live in the policy directory and they are not the same thing:
    # log_path() is the hash-chained POLICY ledger (rule_add / rule_revoke),
    # ledger_path() is the DECISION log the refusals land in. Reading the first
    # for a denial finds the seeded rules and nothing else, and reports that as
    # "the guard never recorded anything".
    with open(pg.ledger_path(), encoding="utf-8") as handle:
        decisions = [json.loads(line) for line in handle if line.strip()]
    out["ledger_denials"] = sorted({rid
                                    for rec in decisions
                                    if rec.get("outcome") == "deny"
                                    for rid in rec.get("rule_ids") or ()})

    # Fail-closed. Damage the POLICY chain, then a call that was allowed a moment
    # ago must be refused. This is the behaviour that reads as a bug until you
    # recall what a damaged policy means: it is what tampering looks like.
    path = pg.log_path()
    with open(path, "rb") as handle:
        raw = handle.read()
    cut = len(raw) // 2
    with open(path, "wb") as handle:
        handle.write(raw[:cut] + b"x" + raw[cut + 1:])
    pg.invalidate_cache()
    ran, text = asyncio.run(attempt(stats.mcp, "summarize_dataset_statistics",
                                    {"group1_json": "[1,2,3]"}))
    out["fail_closed_denied"] = not ran
    out["fail_closed_text"] = text[:300]
    return out


# --------------------------------------------------------------------------
# the parent
# --------------------------------------------------------------------------

def run_child():
    """(payload, problem). The child prints one compact JSON line, last."""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["RAG_CONFIG"] = _workspace.join("rag_config.json")
    try:
        proc = subprocess.run(
            [sys.executable, os.path.abspath(__file__), "--child"],
            cwd=_workspace.repo(), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=CHILD_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return None, ("child did not return within %ds"
                      % CHILD_TIMEOUT_SECONDS)
    except OSError as exc:
        return None, "could not spawn child: %s" % exc
    out = proc.stdout.decode("utf-8", errors="replace")
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line), ""
            except ValueError:
                continue
    err = proc.stderr.decode("utf-8", errors="replace").strip()
    return None, ("no JSON from the child (exit %d); stderr tail: %s"
                  % (proc.returncode, err[-500:] or "empty"))


def parent(gate):
    """Source check on every module, then the child's measured coverage."""
    sources = gl.server_sources()
    if len(sources) != len(gl.SERVER_NAMES):
        gate.fail("only %d of %d declared server modules are on disk, so the "
                  "wiring check is looking at a partial tree"
                  % (len(sources), len(gl.SERVER_NAMES)))
    for name, path in sources:
        for problem in check_source(gl.read_text(path), name):
            gate.fail(problem)

    payload, problem = run_child()
    if problem:
        gate.abort("could not measure coverage: %s" % problem)

    if payload["import_errors"]:
        gate.fail("servers that will not import, so nothing on them is guarded: "
                  "%s" % json.dumps(payload["import_errors"])[:400])

    installed = set(payload["installed"])
    declared = set(gl.SERVER_NAMES)
    if declared - installed:
        gate.fail("servers not installed with the guard: %s"
                  % ", ".join(sorted(declared - installed)))
    if not payload["coverage_complete"]:
        gate.fail("coverage_report says coverage is incomplete: unguarded=%s "
                  "report_problem=%r"
                  % (payload["unguarded"][:10], payload["report_problem"]))
    if payload["unguarded"]:
        gate.fail("tools reached dispatch without a wrapper: %s"
                  % ", ".join(payload["unguarded"][:10]))
    if payload["server_problems"]:
        gate.fail("install reported problems: %s"
                  % json.dumps(payload["server_problems"])[:400])
    if payload["dispatch_unguarded"]:
        gate.fail("servers whose call_tool is not wrapped: %s"
                  % ", ".join(payload["dispatch_unguarded"]))
    return payload


def behaviour(gate, payload):
    """The part a reference search cannot establish: it actually refuses."""
    probes = payload["probes"]
    if not probes["erase_denied"]:
        gate.fail("rag_clear_store with an empty confirm RAN -- the shipped "
                  "guardrail did not refuse it")
    elif (REFUSAL_MARKER % ERASE_RULE) not in probes["erase_text"]:
        gate.fail("the erase refusal did not name its guardrail, so it cannot "
                  "be told apart from the tool's own check: %s"
                  % probes["erase_text"][:200])
    if not probes["prereq_denied"]:
        gate.fail("execute_paper_statistical_tests ran without the descriptives "
                  "call its guardrail requires")
    elif (REFUSAL_MARKER % PREREQ_RULE) not in probes["prereq_text"]:
        gate.fail("the prerequisite refusal did not name its guardrail: %s"
                  % probes["prereq_text"][:200])
    if not probes["prereq_satisfied_allows"]:
        gate.fail("the guarded call was still refused AFTER its prerequisite "
                  "ran, so the layer denies unconditionally rather than by "
                  "rule: %s" % probes["allow_text"][:200])
    if not probes["introspection_lever_ran"]:
        gate.fail("rag_guardrail_status could not run, so a damaged ledger has "
                  "no way to report its own diagnosis")
    if not probes["late_tool_wrapped"]:
        gate.fail("a tool registered after install() reached its body without "
                  "being wrapped -- the coverage assertion is not holding")

    if ERASE_RULE not in payload["ledger_denials"]:
        gate.fail("the refusal was never recorded against its rule id. The "
                  "ledger is the only place the structured id survives, "
                  "because the SDK re-wraps the tool error and drops it: %s"
                  % payload["ledger_denials"])
    if not payload["fail_closed_denied"]:
        gate.fail("a corrupted policy ledger did NOT deny a call -- fail-closed "
                  "is decoration: %s" % payload["fail_closed_text"][:200])

    gate.note("%d servers, %d tools wrapped, %s exempt as read-only levers, "
              "%ss to import all eighteen"
              % (len(payload["installed"]), payload["tool_total"],
                 ", ".join(payload["introspection"]) or "nothing",
                 payload["import_seconds"]))
    gate.note("measured: the SDK re-raises a tool failure as 'Error executing "
              "tool X: ...', so rule_ids and reason_code stop at the process "
              "boundary; the rule id reaches the client inside the message, and "
              "the ledger keeps the structured one")
    gate.summary(
        "all %d servers install the guard after registration; a refused call "
        "was refused through the protocol path and named its guardrail, the "
        "prerequisite opened it, a late-registered tool was wrapped before its "
        "body ran, and a damaged ledger denied a call allowed seconds earlier"
        % len(gl.SERVER_NAMES))


def main() -> int:
    if "--child" in sys.argv:
        try:
            payload = child()
        except BaseException as exc:  # noqa: BLE001 - the child must say why it died
            sys.stderr.write("child failed: %s: %s\n"
                             % (type(exc).__name__, exc))
            raise
        print(json.dumps(payload))
        return 0
    gate = gl.main_gate("_check_policy_wiring.py")
    gate.run_selftest(selftest)
    behaviour(gate, parent(gate))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())
