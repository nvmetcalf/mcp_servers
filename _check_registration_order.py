"""Gate: the registry's tool list matches what each server module defines, and
is ordered by a convention that is stated rather than merely observed.

Why this exists beside _generate_registry.py, which already confirms the registry
against a live tools/list from every server:

  * that gate is a GENERATOR. It rebuilds the registry from the live servers, so
    drift between a module's source and the committed registry is silently
    repaired on the next run instead of reported. A tool that vanished from the
    registry because its module failed to import at generation time leaves no
    trace there.
  * that gate costs ~64s and 18 spawned processes; this one costs under a second
    and imports nothing, so it works as a pre-flight check.
  * this one checks the ORDER convention, which the generator does not claim.

The order convention was measured, not assumed (_scratch/regorder_probe.py ->
regorder.txt): all 18 servers store tools SORTED and 0 of 18 store them in
source-definition order. Asserting source order would have failed a correct
registry, which is worse than no gate because it trains everyone to ignore the
gate list. Sorted means position carries no meaning, so nothing may address a
tool by index -- which is what this gate keeps honest.

A name defined twice in one module is reported separately: the second registration
shadows the first silently, and both the registry and a live tools/list can look
healthy while it happens.
"""
import io
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402  (the shared guard-lever reader, not a helper)

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTRY = os.path.join(HERE, "master_tool_registry.json")

# policy_guard registers its own guardrail levers with mcp.add_tool inside
# install(), not with an @mcp.tool() decorator in the server module, so the
# extractor below cannot see them and would report six real, live tools as
# invented. The names come from _gate_lib, which reads them out of that module's
# META_TOOLS: a hardcoded allowlist here would be a second source of truth that
# goes stale the day a lever is added, and it fails in the direction that hides
# the drift. _check_no_silent_stubs.py uses the same reader, so the two gates
# cannot disagree about which tools the guard owns.

# A tool may carry decorators between @mcp.tool() and its def. The archives
# server stacks @archive_gate.guard('xnat') in that position, and the original
# pattern here was r"@mcp\.tool\(\)\s*\ndef\s+(\w+)", which required the def to
# follow immediately. All twelve XNAT and LONI tools therefore read as absent
# from a source file that defines them, and the gate reported a correct registry
# as wrong. That false failure is almost certainly why this gate was left off the
# suite rather than fixed -- and the self-test below never caught it, because it
# tested check_server's comparison logic and never once tested this extractor.
# A detector that over-matches is as untrustworthy as one that matches nothing.
DECORATED = re.compile(
    r"@mcp\.tool\(\)"
    r"(?:\s*@[\w.]+(?:\([^()\n]*\))?)*"   # any number of stacked decorators
    r"\s*\ndef\s+([A-Za-z_0-9]+)")


def source_names(path):
    """The tool names a module registers, in definition order."""
    with io.open(path, encoding="utf-8", errors="replace") as handle:
        return DECORATED.findall(handle.read())


def registry_names(meta):
    """The tool names a registry entry records, in stored order."""
    tools = meta.get("tools") or {}
    if isinstance(tools, dict):
        return list(tools)
    return list(tools)


def check_server(reg_names, src_names, entry_exists, guard_names=()):
    """Problems for one server. Empty list means the pair agrees.

    `guard_names` are the tools the guardrail layer registers on this server at
    install() time. They are real tools that answer a live tools/list; they are
    simply not declared with @mcp.tool() in this module, so the source scan
    cannot see them.
    """
    problems = []
    if not entry_exists:
        problems.append("entry point is not a file")
        return problems
    duplicates = sorted(set(n for n in src_names if src_names.count(n) > 1))
    if duplicates:
        problems.append("registered twice in source: %s" % ", ".join(duplicates))
    missing = sorted(set(src_names) - set(reg_names))
    if missing:
        problems.append("defined in source, absent from registry: %s"
                        % ", ".join(missing))
    extra = sorted(set(reg_names) - set(src_names) - set(guard_names))
    if extra:
        problems.append("in registry, not defined in source: %s"
                        % ", ".join(extra))
    if reg_names != sorted(reg_names):
        problems.append("registry order is not sorted; position means "
                        "something nothing states")
    return problems


def run(registry_path, root):
    """(problems_by_server, checked_count)."""
    with io.open(registry_path, encoding="utf-8-sig") as handle:
        reg = json.load(handle)
    servers = reg.get("servers") or reg
    guard_names = gl.guard_tool_names()
    found = {}
    holders = []
    for name in sorted(servers):
        meta = servers[name]
        entry = meta.get("entry_point") or ""
        path = entry if os.path.isabs(entry) else os.path.join(root, entry)
        names = registry_names(meta)
        found[name] = check_server(names,
                                   source_names(path) if os.path.isfile(path)
                                   else [],
                                   os.path.isfile(path),
                                   guard_names)
        if guard_names and set(guard_names) <= set(names):
            holders.append(name)
    if guard_names and len(holders) != 1:
        # install() registers the levers once, on one server, because they all
        # act on a single shared ledger and 6 x 18 copies would spend 108 slots
        # of every client's context for nothing. A registry that shows them
        # nowhere means the guard stopped publishing them; one that shows them
        # everywhere means someone widened install(). Both are worth a failure.
        found.setdefault("<guardrail levers>", []).append(
            "the guardrail levers %s appear on %d servers (%s); they belong on "
            "exactly one" % (",".join(guard_names), len(holders),
                             ", ".join(holders) or "none"))
    return found, len(servers)


def self_test_extractor():
    """Prove the extractor sees a stacked decorator, not just a bare one.

    This is the half of the gate the original self-test never covered. It fed
    check_server hand-written name lists, so the regex that actually reads the
    source files could be -- and was -- wrong about every guarded tool in the
    archives server, while the self-test printed "passed". Testing the
    comparator without the scanner tests the part that was never broken.
    """
    source = (
        "@mcp.tool()\n"
        "def bare_tool(x):\n"
        "    pass\n"
        "\n"
        "@mcp.tool()\n"
        "@archive_gate.guard('xnat')\n"
        "def guarded_tool(y):\n"
        "    pass\n"
        "\n"
        "@mcp.tool()\n"
        "@a.deco\n"
        "@b.deco(1, 'two')\n"
        "def doubly_decorated(z):\n"
        "    pass\n"
        "\n"
        "class NotATool:\n"
        "    def method(self):\n"
        "        pass\n"
    )
    got = DECORATED.findall(source)
    want = ["bare_tool", "guarded_tool", "doubly_decorated"]
    if got != want:
        print("SELF-TEST FAILED: extractor read %r, expected %r" % (got, want))
        return 1
    if "guarded_tool" not in DECORATED.findall(source):
        # Unreachable given the check above, kept because it names the exact
        # regression this gate shipped with.
        print("SELF-TEST FAILED: a guarded tool was invisible to the extractor")
        return 1
    return 0


def self_test_guard_extractor():
    """The META_TOOLS reader must be tested, not trusted.

    This file shipped for a long while with a self-test that fed check_server
    hand-written name lists and never once exercised the regex reading the real
    sources, so the extractor was wrong about twelve tools and still printed
    "passed". Same trap, new code: an allowlist built by an untested reader is
    worse than no allowlist, because it silently forgives whatever it failed to
    read.
    """
    source = (
        "def rag_guardrail_status():\n"
        "    return ''\n"
        "\n"
        "META_TOOLS = (\n"
        "    (rag_guardrail_status, \"rag_guardrail_status\"),\n"
        "    (rag_guardrail_audit, \"rag_guardrail_audit\"),\n"
        ")\n"
        "\n"
        "OTHER = ((\"not\", \"a_tool_tuple\"),)\n"
    )
    path = os.path.join(HERE, gl.GUARD_MODULE)
    if not os.path.isfile(path):
        print("SELF-TEST FAILED: %s is missing, so the guard allowlist is "
              "silently empty" % gl.GUARD_MODULE)
        return 1
    if gl.guard_names_from_source(source) != ["rag_guardrail_status",
                                              "rag_guardrail_audit"]:
        print("SELF-TEST FAILED: the META_TOOLS reader missed a synthetic lever")
        return 1
    names = gl.guard_tool_names()
    if not names:
        print("SELF-TEST FAILED: guard_tool_names read nothing from the real "
              "%s -- the registry's six live levers would be reported as "
              "invented" % gl.GUARD_MODULE)
        return 1
    if len(set(names)) != len(names):
        print("SELF-TEST FAILED: guard_tool_names duplicated %r" % names)
        return 1
    # A synthetic source with the wrong shape must yield nothing rather than
    # guess, because guessing here means forgiving a real mismatch.
    if gl.guard_names_from_source("X = (1, 2)\n") != []:
        print("SELF-TEST FAILED: an unrelated constant produced tool names")
        return 1
    return 0


def self_test():
    """A gate that cannot catch a planted fault is decoration, not a gate."""
    if self_test_extractor():
        return 1
    if self_test_guard_extractor():
        return 1
    good = ["alpha", "beta", "gamma"]
    checks = [
        ("clean registry passes", check_server(good, list(good), True), False),
        ("missing tool is caught",
         check_server(["alpha", "beta"], good, True), True),
        ("invented tool is caught",
         check_server(good, ["alpha", "beta"], True), True),
        ("unsorted order is caught",
         check_server(["beta", "alpha", "gamma"],
                      ["beta", "alpha", "gamma"], True), True),
        ("duplicate registration is caught",
         check_server(good, ["alpha", "alpha", "beta", "gamma"], True), True),
        ("missing entry point is caught",
         check_server(good, [], False), True),
        ("a guardrail lever is forgiven",
         check_server(good + ["rag_guardrail_status"], good, True,
                      ["rag_guardrail_status"]), False),
        ("an invented tool is still caught beside a lever",
         check_server(good + ["rag_guardrail_status", "made_up_tool"], good,
                      True, ["rag_guardrail_status"]), True),
    ]
    for label, problems, want_problem in checks:
        if bool(problems) != want_problem:
            print("SELF-TEST FAILED: %s -> %r" % (label, problems))
            return 1
    print("        detector self-test passed: caught a removed tool, an "
          "invented tool, an unsorted list, a duplicate registration and a "
          "missing entry point; spared the correct registry and the guard's "
          "own levers")
    return 0


def main():
    if self_test():
        return 1
    try:
        found, count = run(REGISTRY, HERE)
    except (OSError, ValueError) as exc:
        print("FAIL  cannot read the registry: %s" % exc)
        return 1
    bad = dict((k, v) for k, v in found.items() if v)
    for name in sorted(bad):
        for problem in bad[name]:
            print("FAIL  %-18s %s" % (name, problem))
    if bad:
        print("\n%d of %d servers disagree with the registry"
              % (len(bad), count))
        return 1
    with io.open(REGISTRY, encoding="utf-8-sig") as handle:
        reg = json.load(handle)
    servers = reg.get("servers") or reg
    total = sum(len(registry_names(m)) for m in servers.values())
    print("        registry matches source definitions and is sorted in every "
          "server (%d tools across %d servers)" % (total, count))
    return 0


if __name__ == "__main__":
    sys.exit(main())
