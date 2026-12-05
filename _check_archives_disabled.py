"""_check_archives_disabled.py -- the XNAT/LONI tools are off unless opted into.

Why a gate for a default
------------------------
"Disabled by default" is a claim about four files and one decorator, and every one
of them can drift without anything failing: someone flips `disabled` in a settings
file, someone adds a thirteenth tool without the decorator, someone regenerates the
Roo file from a stale Cline file, someone re-enables it "temporarily" in March. The
exposure is human-subject imaging reaching a corpus that every machine tails, which
is the one thing this workspace's whole guardrail chain exists to prevent.

What this checks, and why each layer is separate
------------------------------------------------
  1. archive_gate.selftest() -- the switch works, and opens when asked.
  2. Every registered tool carries the decorator, by AST. A grep would accept the
     word "guard" in a comment; a list of twelve names would miss tool thirteen.
  3. A live call to every tool refuses, and no credential vault is opened. This is
     the only check that proves the shipped server refuses, rather than that a
     decorator is present somewhere in a source file.
  4. Every settings file in the repo agrees, including the hand-maintained
     open-webui one that no generator rewrites -- the file a stale default hides in.
  5. The documented block shows the safe default, because that block is copied into
     every new checkout.
  6. The docs name the opt-in, so a refusal is recoverable without archaeology.
"""
import ast
import inspect
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

ROOT = _workspace.repo()
SERVER = "imaging-archives"
MODULE = "imaging_archives.py"
ENV_VAR = "MCP_ENABLE_IMAGING_ARCHIVES"
SETTINGS_FILES = ("cline_mcp_settings.json",
                  os.path.join(".roo", "mcp.json"),
                  "cline_mcp_settings_open-webui.json")
DOC_FILES = ("clinerules.txt", os.path.join(".roo", "rules", "mcp-servers.md"),
             "mcp_setup.txt")


def entry_state(entry):
    """disabled / enabled / contradictory / enabled_unrecorded / missing.

    The two bad states are the ones a human writes by accident. "contradictory" is
    off in the client and on in the server; "enabled_unrecorded" is live archive
    access with nothing in the file saying anyone chose it.
    """
    if not isinstance(entry, dict):
        return "missing"
    disabled = entry.get("disabled")
    opted = bool(str((entry.get("env") or {}).get(ENV_VAR) or "").strip())
    if disabled is True and opted:
        return "contradictory"
    if disabled is True:
        return "disabled"
    if disabled is False:
        return "enabled" if opted else "enabled_unrecorded"
    return "missing"


def tools_without_gate(source: str):
    """(registered, unguarded) names, decided by AST rather than by grep."""
    unguarded, registered = [], []
    for node in ast.parse(source).body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decs = [ast.unparse(d) for d in node.decorator_list]
        if not any(d.startswith("mcp.tool") for d in decs):
            continue
        registered.append(node.name)
        if not any("archive_gate.guard" in d for d in decs):
            unguarded.append(node.name)
    return registered, unguarded


def selftest() -> str:
    """The AST detector must fire on an unguarded tool and spare a guarded one.

    Without this, "no unguarded tools" is indistinguishable from "no tools found",
    and the gate passes on a server whose tools it never recognised.
    """
    guarded = (
        "import archive_gate\n"
        "@mcp.tool()\n@archive_gate.guard('xnat')\n"
        "def xnat_ok(a: str) -> str:\n    return a\n")
    registered, unguarded = tools_without_gate(guarded)
    if registered != ["xnat_ok"] or unguarded:
        raise AssertionError("guarded tool misread: %r %r"
                             % (registered, unguarded))

    bare = "@mcp.tool()\ndef xnat_new(a: str) -> str:\n    return a\n"
    registered, unguarded = tools_without_gate(bare)
    if registered != ["xnat_new"] or unguarded != ["xnat_new"]:
        raise AssertionError("an unguarded tool slipped past: %r %r"
                             % (registered, unguarded))

    # A helper that is not a tool must not be reported, or every private function
    # in the server becomes a false failure.
    if tools_without_gate("def _not_a_tool(a):\n    return a\n")[0]:
        raise AssertionError("a non-tool was treated as a registered tool")

    # The settings invariant must reject the contradictory entry, or layer 4 is a
    # check that only ever agrees.
    if entry_state({"disabled": True, "env": {ENV_VAR: "1"}}) != "contradictory":
        raise AssertionError("an entry that is off and opted-in passed")
    if entry_state({"disabled": False}) != "enabled_unrecorded":
        raise AssertionError("an enabled entry with no opt-in passed")
    if entry_state({"disabled": True}) != "disabled":
        raise AssertionError("the safe default was not recognised")
    if entry_state({"disabled": False, "env": {ENV_VAR: "xnat"}}) != "enabled":
        raise AssertionError("a recorded opt-in was not recognised")
    return ("flagged an unguarded tool, spared a guarded one, ignored a non-tool, "
            "and rejected an entry that is disabled while carrying the opt-in")


def main() -> int:
    gate = gl.Gate("_check_archives_disabled.py")
    gate.run_selftest(selftest)

    import archive_gate

    # 1. The switch itself. Run as a check rather than as a second run_selftest:
    # Gate holds ONE selftest string, so a second call would silently erase the
    # line proving this gate's own detector works.
    try:
        switch_note = archive_gate.selftest()
    except Exception as exc:  # noqa: BLE001 - a broken switch must be loud
        gate.fail("archive_gate's own control failed: %s: %s"
                  % (type(exc).__name__, exc))
        switch_note = ""
    if switch_note:
        gate.note("archive_gate control: %s" % switch_note)

    # 2. Every registered tool carries it.
    path = _workspace.join(MODULE)
    if not os.path.isfile(path):
        gate.abort("%s is missing, so nothing here can be checked" % MODULE)
    source = gl.read_text(path)
    registered, unguarded = tools_without_gate(source)
    if not registered:
        gate.abort("%s registers no tools; the detector found none to check"
                   % MODULE)
    if unguarded:
        gate.fail("%s registers %d tool(s) with no archive_gate guard: %s"
                  % (MODULE, len(unguarded), ", ".join(sorted(unguarded))))

    # An xnat tool guarded as loni is still guarded, and still refuses by default,
    # but enabling "xnat" alone would open it -- which is not what the operator
    # asked for when they set a per-family value.
    wrong_family = []
    for node in ast.parse(source).body:
        if not isinstance(node, ast.FunctionDef):
            continue
        decs = [ast.unparse(d) for d in node.decorator_list]
        guarded = [d for d in decs if "archive_gate.guard" in d]
        if not guarded:
            continue
        family = ("xnat" if node.name.startswith("xnat_")
                  else "loni" if node.name.startswith("loni_") else "")
        quoted = ("'%s'" % family, '"%s"' % family)
        if family and not any(q in guarded[0] for q in quoted):
            wrong_family.append("%s -> %s" % (node.name, guarded[0]))
    if wrong_family:
        gate.fail("guard family does not match the tool prefix: %s"
                  % ", ".join(wrong_family))

    # 3. The shipped server actually refuses. This is the layer that matters: the
    # checks above prove a decorator exists, this one proves it fires.
    saved = dict(os.environ)
    os.environ.pop(ENV_VAR, None)
    try:
        import imaging_archives
        tools = imaging_archives.mcp._tool_manager._tools
        if len(tools) != len(registered):
            gate.fail("%s exposes %d tools but %d are defined; the registry and "
                      "the source disagree"
                      % (MODULE, len(tools), len(registered)))
        answered = []
        for name in sorted(tools):
            fn = tools[name].fn
            params = list(inspect.signature(fn).parameters)
            args = {}
            if "vault_path" in params:
                args = {"vault_path": _workspace.join("_scratch", "absent.enc")}
            elif params:
                args = {params[0]: "GATE_PROBE_NONEXISTENT"}
            try:
                raw = fn(**args)
            except Exception as exc:  # noqa: BLE001 - a body that ran IS the finding
                answered.append("%s raised %s" % (name, type(exc).__name__))
                continue
            try:
                body = json.loads(raw)
            except ValueError:
                answered.append("%s returned something that is not JSON" % name)
                continue
            if body.get("error_code") != "ARCHIVES_DISABLED":
                answered.append("%s returned %s"
                                % (name, body.get("error_code") or "a result"))
        if answered:
            gate.fail("with no opt-in in the environment, %d tool(s) did not "
                      "refuse: %s" % (len(answered), "; ".join(answered[:6])))
        if (imaging_archives._xnat_session is not None
                or imaging_archives._loni_session is not None):
            gate.fail("a refusal opened an archive session, so a tool body ran")
        if "opt_in" not in json.loads(tools["xnat_establish_connection"].fn()):
            gate.fail("the refusal carries no opt-in text, so an agent that hits "
                      "it has nothing to hand the user, and the next move is a "
                      "shell command, which no gate here can stop")
    except ImportError as exc:
        gate.fail("%s does not import, so its guard cannot be exercised: %s"
                  % (MODULE, exc))
    finally:
        os.environ.clear()
        os.environ.update(saved)

    # 4. Every settings file, including the one nothing regenerates. A default that
    # is only correct in the generated file is correct until someone opens the other.
    for rel in SETTINGS_FILES:
        path = _workspace.join(rel)
        if not os.path.isfile(path):
            gate.note("%s is absent on this machine" % rel)
            continue
        try:
            servers = gl.load_json(path).get("mcpServers") or {}
        except (AssertionError, ValueError) as exc:
            gate.fail("%s is not readable JSON: %s" % (rel, exc))
            continue
        if SERVER not in servers:
            continue  # the seventeen-server shape: absent is off
        state = entry_state(servers.get(SERVER))
        if state not in ("disabled", "enabled"):
            gate.fail("%s has %s in state %r; it must be disabled, or enabled with "
                      "%s present so the file records that someone chose live "
                      "archive access" % (rel, SERVER, state, ENV_VAR))

    # 5. The documented block shows the safe default, because that block is copied
    # verbatim into every new checkout.
    #
    # Parsed, not searched. The first attempt here did `doc.find('"imaging-archives"')`
    # and looked for "disabled": true nearby -- and found the opt-in example in the
    # prose above the block, which correctly reads false, so the gate failed a
    # correct file. The doc's own parser is the only thing that can tell the block
    # from a quotation of it.
    import _generate_settings as gs
    try:
        doc_cfg = gs.doc_block(gl.read_text(_workspace.join("mcp_setup.txt")))
        doc_entry = gs.servers_of(doc_cfg, "mcp_setup.txt").get(SERVER)
    except AssertionError as exc:
        gate.abort("mcp_setup.txt's documented block cannot be parsed: %s" % exc)
    if doc_entry is None:
        gate.note("mcp_setup.txt's block omits %s (the seventeen-server shape)"
                  % SERVER)
    else:
        state = entry_state(doc_entry)
        if state != "disabled":
            gate.fail("mcp_setup.txt's block has %s in state %r. That block is "
                      "copied verbatim into every new checkout, so anything but "
                      "the safe default ships subject-data access to every machine "
                      "that follows the doc" % (SERVER, state))

    # 6. The opt-in is findable from the rules an agent actually reads. A refusal
    # nobody can resolve from the docs becomes a shell command instead.
    for rel in DOC_FILES:
        path = _workspace.join(rel)
        if not os.path.isfile(path):
            gate.fail("%s is missing" % rel)
            continue
        if ENV_VAR not in gl.read_text(path):
            gate.fail("%s does not name %s, so the refusal an agent sees cannot be "
                      "resolved without reading the source" % (rel, ENV_VAR))

    gate.summary(
        "%d registered tools all carry the default-off guard and every one refused "
        "with no opt-in present, with no session opened; %s is disabled in every "
        "settings file on this machine and in the documented block; the opt-in "
        "variable is named in the rules an agent reads"
        % (len(registered), SERVER))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())


