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

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTRY = os.path.join(HERE, "master_tool_registry.json")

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


def check_server(reg_names, src_names, entry_exists):
    """Problems for one server. Empty list means the pair agrees."""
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
    extra = sorted(set(reg_names) - set(src_names))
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
    found = {}
    for name in sorted(servers):
        meta = servers[name]
        entry = meta.get("entry_point") or ""
        path = entry if os.path.isabs(entry) else os.path.join(root, entry)
        found[name] = check_server(registry_names(meta),
                                   source_names(path) if os.path.isfile(path)
                                   else [],
                                   os.path.isfile(path))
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


def self_test():
    """A gate that cannot catch a planted fault is decoration, not a gate."""
    if self_test_extractor():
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
    ]
    for label, problems, want_problem in checks:
        if bool(problems) != want_problem:
            print("SELF-TEST FAILED: %s -> %r" % (label, problems))
            return 1
    print("        detector self-test passed: caught a removed tool, an "
          "invented tool, an unsorted list, a duplicate registration and a "
          "missing entry point; spared the correct registry")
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
