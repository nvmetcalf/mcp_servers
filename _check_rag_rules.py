"""_check_rag_rules.py -- the rule catalogue does not claim more than the code does.

Why a gate for a list of sentences
----------------------------------
`rag_rules.py` is the only place in this workspace that states, per guarantee,
whether something in code actually refuses a call or whether the guarantee is a
sentence in a text file. Its whole value is that distinction, and every way of
losing it is silent:

  * a rule gains `enforced_by` after someone moves the guard, and now an advisory
    rule reads as a boundary;
  * a refusal marker is renamed in the guard and the rule keeps citing the old
    one, so a reader greps for it, finds nothing, and concludes the guard is
    missing;
  * a probe is written against a field the tool never had, so it returns True
    forever and the "verified_now" badge means nothing.

All three happened while this module was being written. Four rules carried refusal
codes (PHI_REFUSED, PATH_DENIED, CONFIG_INVALID, PATH_ESCAPE) that existed nowhere
in the tree -- invented because they were the tidy shape a refusal code should
have. Each read exactly like a real one. The path probe called
`check_path_containment(root, candidate)` with the arguments reversed and asserted
on a field named `contained` that the tool does not return, so it could not have
failed. That is the failure mode this gate exists for, and it is why the gate
re-derives the claims from source rather than trusting the catalogue.

What this checks
----------------
  1. rag_rules.selftest() -- probes run; a false probe and a raising probe both
     surface as BROKEN; the enforcement filter rejects a typo rather than returning
     an empty list.
  2. Every code rule's refusal marker literally appears in the module it names.
  3. Every `enforced_by` reference resolves to a real module AND a real top-level
     name in it, by AST, so a renamed function fails the gate instead of a reader.
  4. Advisory rules carry no `enforced_by` and no marker -- the lie in the other
     direction, and the more damaging one.
  5. Every code rule names a limit. A guard with no stated hole gets trusted past
     what it covers.
  6. Both MCP tools are registered, and `rag_health_check` still carries the
     guardrails block.
  7. The rendered catalogue keeps advisory rules labelled advisory, and still says
     out loud when a rule has no machine-readable code.
  8. verify=False reports nothing as measured.
"""
import ast
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402
import rag_rules  # noqa: E402

ROOT = _workspace.repo()
TOOLS_MODULE = "rag_tools.py"
RULES_TOOLS = ("rag_workspace_rules", "rag_guardrail_notes")


def module_tree(name):
    path = os.path.join(ROOT, name)
    if not os.path.isfile(path):
        return None, "no such file"
    text = open(path, encoding="utf-8", errors="replace").read()
    try:
        return ast.parse(text), text
    except SyntaxError as exc:
        return None, "SyntaxError: %s" % exc


def top_level_names(tree):
    """Every name a module binds at the top level, by AST rather than by grep.

    A grep for "def remote_base" misses a function that is aliased, and matches the
    same string inside a docstring. Both errors point the same way: the gate passes
    and the reference is broken.
    """
    bound = set()
    for node in getattr(tree, "body", []):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bound.add(target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.Try):
            for sub in list(node.body) + list(node.orelse):
                bound |= top_level_names(sub)
    return bound


def parse_enforcers(enforced_by):
    """[(module, attribute)] from "mod.py::fn, ::other, prose".

    The bare "::other" spelling continues the previous module, which is how the
    catalogue reads in practice. Prose fragments ("applied to every registered
    tool") carry no "::" and are dropped rather than guessed at.
    """
    pairs, module = [], ""
    for piece in str(enforced_by or "").split(","):
        piece = piece.strip()
        if "::" not in piece:
            continue
        head, attr = piece.split("::", 1)
        head = head.strip()
        if head.endswith(".py"):
            module = head
        attr = attr.strip().split()[0] if attr.strip() else ""
        attr = attr.rstrip("(),")
        if module and attr:
            pairs.append((module, attr))
    return pairs


def check_rule(rule, cache):
    """Problems with one rule, as strings. Returns [] when it is honest.

    Kept separate from main() so selftest() below can point it at planted faults.
    A gate whose whole job is catching over-claims has to be shown failing, or its
    pass means nothing -- and the only way to show that without editing the real
    catalogue is to be able to run the detectors on a rule that is knowingly wrong.

    `cache` maps module filename -> (ast_or_None, source_or_reason); it is shared
    across rules so the tree is parsed once per run.
    """
    problems = []
    kind, rid = rule["enforcement"], rule["id"]

    # 3. every enforced_by reference resolves to a name that still exists
    for module, attr in parse_enforcers(rule.get("enforced_by")):
        if module not in cache:
            cache[module] = module_tree(module)
        tree, source = cache[module]
        if tree is None:
            problems.append("%s cites %s, which does not resolve (%s)"
                            % (rid, module, source))
            continue
        if attr not in top_level_names(tree):
            problems.append("%s cites %s::%s, which that module does not define at "
                            "the top level -- the guard was renamed or moved and the "
                            "rule still points at the old name"
                            % (rid, module, attr))

    marker = rule.get("refusal_marker") or ""
    source_name = rule.get("marker_source") or ""
    if kind == "code":
        # 5. an enforced rule must state its own hole
        if not rule.get("limits"):
            problems.append("%s is enforced and names no limit" % rid)
        if not rule.get("refusal_channel"):
            problems.append("%s is enforced and never says what a refusal looks "
                            "like to a caller" % rid)
        # 2. the marker is not decoration
        if marker and source_name:
            if source_name not in cache:
                cache[source_name] = module_tree(source_name)
            _tree, source = cache[source_name]
            if source is None or marker not in source:
                problems.append("%s claims refusal marker %r but %s does not "
                                "contain it -- the rule promises a token the code "
                                "never emits" % (rid, marker, source_name))
    elif rule.get("enforced_by") or marker:
        # 4. the advisory lie
        problems.append("advisory rule %s carries enforced_by or a refusal marker, "
                        "which would read as enforcement" % rid)

    for named in str(rule.get("also_checked_by") or "").split(","):
        named = named.strip()
        if named and not os.path.isfile(os.path.join(ROOT, named)):
            problems.append("%s cites %s, which does not exist" % (rid, named))
    return problems


def selftest() -> str:
    """The control: each detector must fire on a rule that is knowingly wrong.

    Every fault here is a real defect this catalogue actually shipped with, or the
    obvious next edit to it. A detector that never fires is how the four invented
    refusal codes (PHI_REFUSED, PATH_DENIED, CONFIG_INVALID, PATH_ESCAPE) survived
    long enough to be printed as verified enforcement.
    """
    import copy

    base = {
        "id": "ctl-rule",
        "statement": "control",
        "why": "control",
        "scope": "control",
        "enforcement": "code",
        "enforced_by": "rag_tools.py::deny_reason",
        "refusal_marker": "REFUSED_BY_DENY_GLOB:",
        "refusal_channel": "message prefix",
        "marker_source": "rag_tools.py",
        "limits": "a stated hole",
    }
    faults = {
        "a marker the code never emits": {"refusal_marker": "PHI_REFUSED"},
        "a guard function that was renamed": {
            "enforced_by": "rag_tools.py::deny_reason_renamed_away"},
        "a module that does not exist": {"marker_source": "no_such_module.py"},
        "an enforced rule with no stated limit": {"limits": ""},
        "an enforced rule with no refusal channel": {"refusal_channel": ""},
        "a dangling also_checked_by": {"also_checked_by": "_nope_gate.py"},
    }
    caught = []
    for label, patch in faults.items():
        rule = copy.deepcopy(base)
        rule.update(patch)
        if not check_rule(rule, {}):
            raise AssertionError("detector missed a fault: %s" % label)
        caught.append(label)

    # The advisory lie is the other direction, and the more damaging one. A clean
    # advisory rule has to have the code-only fields REMOVED, not merely be relabelled
    # -- leaving enforced_by in place under enforcement="advisory" is exactly the fault
    # being tested for, so asserting it is clean here would have been the control
    # disagreeing with the detector for the wrong reason. (It did, first time.)
    clean_advisory = {
        "id": "ctl-advisory",
        "statement": "control",
        "why": "control",
        "scope": "control",
        "enforcement": "advisory",
        "limits": "nothing in code stands in the way",
    }
    if check_rule(copy.deepcopy(clean_advisory), {}):
        raise AssertionError("a clean advisory rule was reported as faulty, so the "
                             "detectors fire on everything and prove nothing")
    lying = copy.deepcopy(clean_advisory)
    lying["refusal_marker"] = "REFUSED_BY_DENY_GLOB:"
    lying["marker_source"] = "rag_tools.py"
    if not check_rule(lying, {}):
        raise AssertionError("an advisory rule claiming a refusal marker slipped "
                             "through, which is how prose starts reading as a "
                             "boundary")
    lying = copy.deepcopy(clean_advisory)
    lying["enforced_by"] = "rag_tools.py::deny_reason"
    if not check_rule(lying, {}):
        raise AssertionError("an advisory rule claiming enforced_by slipped through")

    # And the honest baseline must be clean, or every pass above is meaningless.
    if check_rule(copy.deepcopy(base), {}):
        raise AssertionError("the control rule itself was reported faulty, so the "
                             "detectors fire on everything and prove nothing")

    # rag_rules carries its own controls -- a failing probe and a raising probe must
    # both surface as BROKEN, and the enforcement filter must reject a typo. Run them
    # here so one gate.run_selftest covers "the catalogue does not lie about itself"
    # and "this gate can see a lie" together; a gate that passes while its subject's
    # own detector is broken is reporting on nothing.
    rag_rules.selftest()
    return "%d planted faults all caught, clean rule still clean" % len(caught)


def main() -> int:
    gate = gl.Gate("_check_rag_rules.py")
    gate.run_selftest(selftest)

    counts = rag_rules.counts()
    gate.note("%d rules: %d code, %d gate, %d advisory"
              % (counts["total"], counts["code"], counts["gate"],
                 counts["advisory"]))
    if counts["code_without_probe"]:
        gate.fail("these rules claim code enforcement with no probe behind it: %s"
                  % ", ".join(counts["code_without_probe"]))

    cache = {}
    for rule in rag_rules.RULES:
        for problem in check_rule(rule, cache):
            gate.fail(problem)

    # 6. the tools an agent actually calls
    tree, source = module_tree(TOOLS_MODULE)
    if tree is None:
        gate.fail("cannot read %s: %s" % (TOOLS_MODULE, source))
    else:
        registered = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decs = [ast.unparse(x) for x in node.decorator_list]
                if any(d.startswith("mcp.tool") for d in decs):
                    registered.add(node.name)
        for tool in RULES_TOOLS:
            if tool not in registered:
                gate.fail("%s is not registered as an mcp.tool in %s"
                          % (tool, TOOLS_MODULE))
        if 'report["guardrails"]' not in (source or ""):
            gate.fail("rag_health_check no longer reports a guardrails block, so "
                      "the counts are unreachable from the call agents already "
                      "make")

    # 7. the rendered catalogue must not blur the kinds
    text = rag_rules.rules_as_text(verify=False)
    for rule in rag_rules.RULES:
        if rule["enforcement"] != "advisory":
            continue
        parts = text.split("[ADVISORY] %s\n" % rule["id"])
        if len(parts) < 2:
            gate.fail("advisory rule %s is missing from rules_as_text" % rule["id"])
            continue
        body = parts[1].split("\n\n")[0]
        if "enforced by:" in body:
            gate.fail("advisory rule %s renders an 'enforced by:' line"
                      % rule["id"])
    if "NO machine-readable code" not in text:
        gate.fail("the rule with no refusal code no longer says so in the "
                  "catalogue -- an unenforced claim now reads like an error code")

    # 8. the machine-readable form must not claim a measurement it did not take
    import rag_tools
    payload = json.loads(rag_tools.rag_guardrail_notes(verify=False))
    if payload.get("status") != "OK":
        gate.fail("rag_guardrail_notes returned %r" % payload.get("status"))
    elif len(payload.get("rules") or []) != len(rag_rules.RULES):
        gate.fail("rag_guardrail_notes covered %d of %d rules"
                  % (len(payload.get("rules") or []), len(rag_rules.RULES)))
    else:
        claimed = [n["id"] for n in payload["rules"]
                   if n["status"] == "verified_now"]
        if claimed:
            # The quietest overstatement available here: the call costs nothing,
            # returns a normal-looking payload, and asserts refusals were
            # demonstrated when no probe ran.
            gate.fail("verify=False reported %s as verified_now"
                      % ", ".join(claimed))
    gate.summary("rag_rules: %d rules, %d code-enforced with a live probe, every "
                 "refusal marker and enforced_by reference verified against source"
                 % (counts["total"], counts["code"]))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())
