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
    # The two read-only guardrail levers. Both read the policy ledger and the
    # in-process coverage table and write nothing -- which is the point: they are
    # the pair exempted from the wrap pass so a ledger that failed its own chain
    # check can still report its diagnosis. On a first boot, loading any policy
    # self-seeds the shipped defaults, so the very first call on a fresh machine
    # creates the directory and appends those records; that is a property of
    # loading policy, not of these two tools, and every other guarded call does
    # it too. Same call the earlier read-only levers (rag_workspace_rules,
    # rag_guardrail_notes) got.
    "rag_guardrail_status": "read",
    "rag_guardrail_audit": "read",
    # Writes one inert proposal file. It enforces nothing anywhere until someone
    # at this machine accepts it, but it is a file write into the proposals
    # directory, and a reader deciding what a call may touch should not have to
    # know that the file is inert to know it is written.
    "rag_guardrail_propose": "write",
    # Appends a signed rule_add record to this machine's hash-chained ledger.
    # From the next cache reload the rule refuses calls on all eighteen servers,
    # so this is the most consequential write in the registry and the only one
    # that changes what other tools are allowed to do.
    "rag_guardrail_add": "write",
    # Appends a rule_revoke record. Removal is a record rather than an erase, so
    # the ledger keeps growing and the revoked rule stays auditable.
    "rag_guardrail_revoke": "write",
    # Appends one rule_add per accepted proposal. Reads the proposals directory,
    # writes the ledger; never reads a proposal into force on its own.
    "rag_guardrail_import": "write",
    # Bulk UPDATE against this machine's SQLite index. It reads the shared log but
    # writes only the local store, and dry_run defaults to True so the write is
    # opt-in rather than the default path.
    "rag_backfill_content_type": "write",
    # Writes one small JSONL into <shared_root>/memories (or spools it locally when
    # the share is dark) and applies it to the local index. Same shape as
    # rag_contribute_note, so the same value: a reader deciding what a tool may
    # touch should not have to learn a new word for "publishes something".
    "rag_memory_put": "write",
    # Appends one memory_vote record to this machine's own shard. It changes a
    # verdict and not anybody's content, but it is still a write to the shared log,
    # and calling a log append "read" would make the field useless for anyone
    # reasoning about what a call does to the corpus.
    "rag_memory_vote": "write",
    "rag_memory_list": "read",
    # Reads this machine's SQLite index AND every memory shard file on the share,
    # and writes nothing at all. "read" and not "read_only_compute": the latter is
    # the vocabulary's word for pure computation over its arguments, and this opens
    # a database and walks a directory tree. Declaring it as compute would tell a
    # reader the tool cannot touch the corpus when the honest statement is that it
    # reads all of it and mutates none of it.
    "rag_scan_store_for_phi": "read",
    # Same reasoning: it inspects a draft string the caller already holds and
    # touches neither the log, the index, nor the network.
    "rag_check_deidentification": "read",
    # Reads rag_config.json, several server source files, and the registered tool
    # table, and writes nothing. "read" rather than "none" on purpose: with
    # verify=True it also EXECUTES in-process guard probes, so a reader weighing
    # what a call costs needs to know it does real work against the tree. It still
    # opens no socket and mutates no file, so it is not network, write, or
    # subprocess -- a probe calling phi_guard.scan_record() is a function call in
    # this process, not a child process.
    "rag_workspace_rules": "read",
    # The machine-readable form of the same catalogue, same probes, same cost, same
    # nothing-written guarantee. Same value for the same reason; giving the two
    # siblings different words would imply a difference that is not there.
    "rag_guardrail_notes": "read",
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


def newline_of(raw: bytes) -> str:
    """The line ending a file actually uses.

    The generator emits CRLF and this registry was stored with LF, so comparing
    the two with a hardcoded split("\\r\\n") measured the entire file as a single
    "line" and reported a rewrite of 3551 lines out of a 1-line file. Two things
    were wrong with that: the guard could not see real drift, and the write it was
    refusing really would have been unreviewable -- because it would have flipped
    every line ending in the file. So the convention is read from the file and
    honoured, which keeps the guard measuring content changes instead of newline
    style.
    """
    return "\r\n" if b"\r\n" in raw[:4096] else "\n"


def render(registry: dict, newline: str = "\r\n") -> bytes:
    registry.setdefault("system_metadata", {})
    registry["system_metadata"]["total_tools"] = sum(
        m.get("tool_count", 0) for m in (registry.get("servers") or {}).values())
    registry["system_metadata"]["total_servers"] = len(registry.get("servers") or {})
    registry["system_metadata"]["generated_utc"] = datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    registry["system_metadata"]["generated_by"] = GENERATED_BY
    text = json.dumps(registry, indent=2, ensure_ascii=False,
                      sort_keys=False).replace("\n", newline) + newline
    return text.encode("utf-8")


def main() -> int:
    check = "--check" in sys.argv
    # See the `real` loop below for what this permits and why it is opt-in.
    accept_desc = "--accept-descriptions" in sys.argv
    refresh = []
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
        # A live tool missing from the file is drift in --check, which is the gate
        # that catches a tool shipping undocumented. In rebuild mode it is the
        # entire job: apply_additions below exists to add exactly these, and
        # NEW_SIDE_EFFECTS exists to describe them. Failing here in both modes made
        # the additive write path unreachable for the one case it was written for --
        # a new tool could never be added, because adding it required it to already
        # be there.
        if check:
            gate.fail("%s registers %s live but the registry file does not list it, "
                      "and the rules treat an unlisted tool as one that does not "
                      "exist" % (server, name))
        else:
            gate.note("%s: %s is live and is being added" % (server, name))
    for server, name in removed:
        gate.fail("%s lists %s but the live server does not offer it" % (server, name))
    for server, name, keys in real:
        # A drifted description means the docstring and the registry disagree, and
        # the docstring wins -- the registry's own note says it is generated and must
        # not be hand-edited. But silently overwriting prose on every write would
        # also mean a docstring typo propagates into the file that rules and skills
        # are checked against, with nobody noticing. So --check always fails, and
        # --write only refreshes when told to, in the direction that was verified.
        #
        # side_effects is never refreshed by the flag. It is not in tools/list, so
        # "live" has no opinion on it; the only source is a human deciding, and
        # letting the flag overwrite it would quietly reset those decisions.
        if not check and accept_desc and "side_effects" not in keys:
            refresh.append((server, name, keys))
            continue
        hint = "" if check else (
            " (if the code is the newer side, re-run with --accept-descriptions; "
            "that refreshes description/parameters from the live server and never "
            "touches side_effects)"
            if "side_effects" not in keys else
            " (side_effects is not in tools/list, so only a human can settle it -- "
            "edit the registry entry by hand)")
        gate.fail("%s: %s differs from the live schema in %s%s"
                  % (server, name, ", ".join(keys), hint))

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

    if refresh:
        # Rebuilt through entry_from rather than patched field by field, so the
        # refreshed row is in the same normalised shape as a freshly added one --
        # stripped docstring, sorted parameters. A half-refreshed row would read as a
        # second formatting convention inside one file.
        by_server = {server: {t["name"]: t for t in tools}
                     for server, tools in live.items()}
        for server, name, keys in refresh:
            meta = working["servers"].setdefault(server, {"tools": {}, "tool_count": 0})
            known = meta.setdefault("tools", {})
            prior = known.get(name)
            tool = by_server.get(server, {}).get(name)
            if prior is None or tool is None:
                continue  # added or removed this run; those paths already handled it
            known[name] = entry_from(tool, prior)
            gate.note("%s: %s refreshed from live in %s"
                      % (server, name, ", ".join(keys)))

    convention = newline_of(original_bytes)
    new_bytes = render(working, convention)
    old_lines = original_bytes.decode("utf-8").split(convention)
    new_lines = new_bytes.decode("utf-8").split(convention)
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


