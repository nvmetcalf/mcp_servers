"""Rebuild master_tool_registry.json from the live servers, or check it.

    python _generate_registry.py           rebuild additively and write
    python _generate_registry.py --check   build in memory, write nothing, exit 1 on drift

The registry is the file the rules depend on: clinerules.txt says a tool not listed
here does not exist. That claim is only worth anything if the file is derived from the
servers rather than hand-edited, which is what this gate is.

Every tool is read back over a real stdio `initialize -> initialized -> tools/list`
handshake, in a child process per server, exactly the way the MCP client reaches it.
Nothing is inferred from source: a decorator that failed to register, a renamed tool,
or a parameter whose annotation drifted all show up here and nowhere else.

THREE DECISIONS THAT ARE NOT NEUTRAL:

  * The write is ADDITIVE. Existing entries are copied through, not re-derived. The
    first dry run of this logic rebuilt all 126 tools from live schemas and rewrote
    3,154 of 3,374 lines, because the generator that was lost normalised docstrings
    and key order in ways `tools/list` does not expose. Re-deriving buries the one
    real change under a wall of reformatting nobody can review. A write whose diff
    exceeds MAX_CHANGED_LINES is refused outright for the same reason.

  * `side_effects` is NOT part of MCP tools/list. It came from a heuristic in the lost
    generator. Existing values are carried over untouched; a new tool must be declared
    in NEW_SIDE_EFFECTS from the vocabulary already in the file. This tool refuses to
    write a guessed value, because a field meaning "we guessed" in one row and "the
    generator decided" in another is worse than a missing tool -- both read the same.

  * `--check` compares everything except the timestamp. A regenerated timestamp is
    not drift, and treating it as drift would make the gate cry every run until
    someone started ignoring it.
"""

import datetime
import difflib
import io
import json
import os
import queue
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402
import environment  # noqa: E402  (handshake helpers, not the MCP tool itself)

MAX_CHANGED_LINES = 400
HANDSHAKE_TIMEOUT = 90.0

TYPE_WORDS = ("string", "integer", "number", "boolean", "array", "object")

# Only new tools need an entry here; every existing tool keeps whatever the lost
# generator chose. Name the value from the vocabulary already in the file --
# read | write | network | subprocess | filesystem | none -- and do not invent one.
NEW_SIDE_EFFECTS = {
    "probe_mcp_server_handshakes": "subprocess",
    # Bulk UPDATE against this machine's SQLite index. It reads the shared log but
    # writes only the local store, and dry_run defaults to True so the write is
    # opt-in rather than the default path.
    "rag_backfill_content_type": "write",
}

GENERATED_BY = "_generate_registry.py (live stdio tools/list per server)"


def list_tools(server: str, timeout: float = HANDSHAKE_TIMEOUT):
    """(tools, None) or (None, reason) from one real handshake with one server."""
    path = environment._server_module_path(server)
    if not os.path.isfile(path):
        return None, "MODULE_MISSING: %s" % path
    proc = subprocess.Popen(
        [sys.executable, path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, cwd=_workspace.repo(), shell=False,
        text=True, encoding="utf-8", bufsize=1)

    def pump(pipe, sink):
        for line in iter(pipe.readline, ""):
            sink.put(line)
        sink.put(None)

    out_q, err_q = queue.Queue(), queue.Queue()
    threading.Thread(target=pump, args=(proc.stdout, out_q), daemon=True).start()
    threading.Thread(target=pump, args=(proc.stderr, err_q), daemon=True).start()

    def send(obj):
        try:
            proc.stdin.write(json.dumps(obj) + "\n")
            proc.stdin.flush()
        except (OSError, ValueError):
            pass

    tools, why = None, "UNKNOWN"
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                         "clientInfo": {"name": "registry-generator",
                                        "version": "1"}}})
        init, _ = environment._wait_for_id(out_q, 1, time.time() + timeout)
        if init is None:
            why = ("DIED_BEFORE_INITIALIZE" if proc.poll() is not None
                   else "INITIALIZE_TIMEOUT")
        else:
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            listed, _ = environment._wait_for_id(out_q, 2, time.time() + timeout)
            if listed is None:
                why = "TOOLS_LIST_TIMEOUT"
            else:
                tools = (listed.get("result") or {}).get("tools") or []
                why = "OK"
    finally:
        try:
            proc.stdin.close()
        except (OSError, ValueError):
            pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    if tools is None:
        errs, _ = environment._collect_stderr(err_q)
        return None, "%s: %s" % (why, environment._root_cause(errs) or "no stderr")
    return tools, None


def entry_from(live: dict, prior):
    """One registry entry built from the live schema, keeping the old side_effects."""
    schema = live.get("inputSchema") or {}
    props = schema.get("properties") or {}
    params = {}
    for name in props:
        spec = props[name] or {}
        declared = spec.get("type", "string")
        params[name] = {
            "type": declared if declared in TYPE_WORDS else "string",
            "description": spec.get("description", "") or "",
            "default": spec.get("default", None),
        }
    if prior and "side_effects" in prior:
        side = prior["side_effects"]
    else:
        side = NEW_SIDE_EFFECTS.get(live["name"], "UNDECLARED")
    # The lost generator stored docstrings stripped and parameter and required-name
    # lists sorted, while tools/list returns the raw docstring (leading newline) in
    # signature order. Reproducing that is what keeps a one-tool write from
    # reformatting three thousand lines.
    return {"description": (live.get("description") or "").strip(),
            "required_parameters": sorted(schema.get("required") or []),
            "parameters": {k: params[k] for k in sorted(params)},
            "side_effects": side}


def probe_all(servers):
    """{server: tools} for every server that answered; {server: reason} for the rest."""
    live, failed = {}, {}
    for server in sorted(servers):
        tools, why = list_tools(server)
        if tools is None:
            failed[server] = why
        else:
            live[server] = tools
    return live, failed


def diff_against(registry: dict, live: dict):
    """(added, removed, real, cosmetic) comparing the file against live servers."""
    servers = registry.get("servers") or {}
    added, removed, real, cosmetic = [], [], [], []
    for server, tools in live.items():
        prior = servers.get(server, {}).get("tools") or {}
        live_names = {t["name"] for t in tools}
        for tool in tools:
            name = tool["name"]
            old = prior.get(name)
            if old is None:
                added.append((server, name))
                continue
            new = entry_from(tool, old)
            if new == old:
                continue
            diffs = []
            for key in new:
                if new[key] == old.get(key):
                    continue
                if (key == "required_parameters"
                        and set(new[key]) == set(old.get(key) or [])):
                    continue  # sorted vs signature order, not a real change
                diffs.append(key)
            (real if diffs else cosmetic).append((server, name, diffs))
        for name in prior:
            if name not in live_names:
                removed.append((server, name))
    return added, removed, real, cosmetic


def apply_additions(registry: dict, live: dict):
    """Copy live entries in for tools the file lacks. Returns (changed, undeclared)."""
    servers = registry.get("servers") or {}
    changed, undeclared = False, []
    for server, tools in live.items():
        meta = servers.setdefault(server, {"tools": {}, "tool_count": 0})
        known = meta.get("tools") or {}
        gained = False
        for tool in tools:
            if tool["name"] in known:
                continue
            entry = entry_from(tool, None)
            if entry["side_effects"] == "UNDECLARED":
                # Never write a guessed side_effects into the file.
                undeclared.append((server, tool["name"]))
                continue
            known[tool["name"]] = entry
            gained = True
        if gained:
            meta["tools"] = {k: known[k] for k in sorted(known)}
            meta["tool_count"] = len(known)
            changed = True
    return changed, undeclared


def render(registry: dict) -> bytes:
    registry.setdefault("system_metadata", {})
    registry["system_metadata"]["total_tools"] = sum(
        m.get("tool_count", 0) for m in (registry.get("servers") or {}).values())
    registry["system_metadata"]["total_servers"] = len(registry.get("servers") or {})
    registry["system_metadata"]["generated_utc"] = datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    registry["system_metadata"]["generated_by"] = GENERATED_BY
    text = json.dumps(registry, indent=2, ensure_ascii=False,
                      sort_keys=False).replace("\n", "\r\n") + "\r\n"
    return text.encode("utf-8")


def main() -> int:
    check = "--check" in sys.argv
    gate = gl.main_gate("_generate_registry.py %s" % ("--check" if check else "--write"))
    path = _workspace.registry_path()
    if not os.path.isfile(path):
        gate.abort("registry missing: %s (run without --check to build it)"
                   % gl.rel(path))
    with io.open(path, "rb") as fh:
        original_bytes = fh.read()
    registry = json.loads(original_bytes.decode("utf-8"))
    servers = registry.get("servers") or {}
    if not servers:
        gate.abort("registry has no servers; refusing to probe an empty set")

    live, failed = probe_all(servers)
    for server, why in sorted(failed.items()):
        gate.fail("%s did not complete a handshake, so its %d registry tool(s) "
                  "cannot be confirmed: %s"
                  % (server, servers[server].get("tool_count", 0), why))
    if not live:
        gate.abort("no server answered tools/list; nothing to compare against")

    added, removed, real, _cosmetic = diff_against(registry, live)
    for server, name in added:
        gate.fail("%s registers %s live but the registry file does not list it, and "
                  "the rules treat an unlisted tool as one that does not exist"
                  % (server, name))
    for server, name in removed:
        gate.fail("%s lists %s but the live server does not offer it" % (server, name))
    for server, name, keys in real:
        gate.fail("%s: %s differs from the live schema in %s"
                  % (server, name, ", ".join(keys)))

    declared_total = registry.get("system_metadata", {}).get("total_tools")
    actual_total = sum(m.get("tool_count", 0) for m in servers.values())
    if declared_total != actual_total:
        gate.fail("system_metadata.total_tools says %s but the server blocks sum to %d"
                  % (declared_total, actual_total))

    if check:
        if gate.ok:
            gate.summary("registry matches the live servers (%d tools across %d "
                         "servers, confirmed by a real tools/list each)"
                         % (actual_total, len(live)))
        return gate.emit()

    working = json.loads(original_bytes.decode("utf-8"))
    _changed, undeclared = apply_additions(working, live)
    for server, name in undeclared:
        gate.fail("%s: %s is live but has no side_effects declared. Add it to "
                  "NEW_SIDE_EFFECTS in this file -- a guessed value would make the "
                  "field mean two different things in two different rows"
                  % (server, name))
    if not gate.ok:
        gate.abort("refusing to write the registry while the checks above are open")

    new_bytes = render(working)
    old_lines = original_bytes.decode("utf-8").split("\r\n")
    new_lines = new_bytes.decode("utf-8").split("\r\n")
    diff = [d for d in difflib.unified_diff(old_lines, new_lines, n=0)
            if d.startswith(("+", "-")) and not d.startswith(("+++", "---"))]
    if len(diff) > MAX_CHANGED_LINES:
        gate.fail("write would change %d lines of a %d-line file. Additive rebuilds "
                  "touch a handful; this means the stored style no longer matches "
                  "what this generator produces, and the write would be an "
                  "unreviewable rewrite" % (len(diff), len(old_lines)))
        return gate.emit()

    with io.open(path, "wb") as fh:
        fh.write(new_bytes)
    gate.summary("registry written: %d tools across %d servers (%d diff line(s))"
                 % (working["system_metadata"]["total_tools"],
                    working["system_metadata"]["total_servers"], len(diff)))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())


