"""Fail if the mcpServers block in mcp_setup.txt is wrong in any loadable way.

Three separate claims, all of which have been false at some point:

  1. the block is valid JSON (it is embedded in prose, so a stray comma is invisible
     until Cline refuses to start a server);
  2. it names exactly the servers that exist -- a server missing here is unregistered
     and its tools never appear, which reads as "the server is broken";
  3. every script it points at is actually there -- a renamed module yields a server
     that fails to start with no explanation beyond "Connection closed".

The block is the source of truth and _generate_settings.py renders
cline_mcp_settings.json from it, so a disagreement here is a disagreement about what
gets loaded, not a documentation nit.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402


def extract_block(text: str, marker: str = '"mcpServers"'):
    """Return (obj, index) of the JSON object containing `marker`, or (None, -1).

    raw_decode from the enclosing brace is used rather than a regex over braces,
    because braces appear inside strings and inside the surrounding prose. The
    search walks backwards for the outermost `{` before the marker, which is the
    object that owns it.
    """
    at = text.find(marker)
    if at < 0:
        return None, -1
    start = text.rfind("\n{", 0, at)
    if start < 0:
        return None, -1
    start += 1
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError as exc:
        raise ValueError("mcpServers block is not valid JSON: %s" % exc)
    return obj, start


def main() -> int:
    gate = gl.main_gate("_check_setup_doc.py")

    doc_path = _workspace.setup_doc_path()
    if not os.path.isfile(doc_path):
        gate.abort("setup doc missing: %s" % gl.rel(doc_path))
    text = gl.read_text(doc_path)

    try:
        block, _ = extract_block(text)
    except ValueError as exc:
        gate.abort(str(exc))
    if block is None:
        gate.abort('no "mcpServers" block found in %s; the detector matched '
                   "nothing, so a clean result would be meaningless"
                   % gl.rel(doc_path))

    servers = block.get("mcpServers")
    if not isinstance(servers, dict) or not servers:
        gate.abort("mcpServers is empty or not an object; refusing to certify it")
    gate.note("documented config is valid JSON (%d servers declared)" % len(servers))

    declared = set(servers)
    expected = set(gl.SERVER_NAMES)
    for missing in sorted(expected - declared):
        gate.fail("server %r is implemented but not documented in the mcpServers "
                  "block, so Cline will never load it" % missing)
    for extra in sorted(declared - expected):
        gate.fail("mcpServers documents %r, which has no module in "
                  "_gate_lib.SERVER_MODULES" % extra)

    for name, spec in sorted(servers.items()):
        if not isinstance(spec, dict):
            gate.fail("%s: entry is not an object" % name)
            continue
        args = spec.get("args") or []
        if not args:
            gate.fail("%s: no args, so nothing is launched" % name)
            continue
        script = str(args[0]).replace("/", os.sep)
        if not os.path.isabs(script):
            script = _workspace.join(script)
        if not os.path.isfile(script):
            gate.fail("%s: entry_point %s does not resolve to a file"
                      % (name, args[0]))
        if not spec.get("command"):
            gate.fail("%s: no command" % name)

    registry_path = _workspace.registry_path()
    if os.path.isfile(registry_path):
        registry = gl.load_json(registry_path)
        reg_names = set(registry.get("servers") or {})
        if reg_names and reg_names != declared:
            gate.fail("mcpServers block and master_tool_registry.json disagree: "
                      "doc-only=%s registry-only=%s"
                      % (sorted(declared - reg_names) or "none",
                         sorted(reg_names - declared) or "none"))
        count = len(reg_names)
    else:
        count = len(expected)

    if gate.ok:
        gate.summary("setup doc matches real servers (%d documented == %d "
                     "registered; every entry_point resolves to a file)"
                     % (len(declared), count))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())
