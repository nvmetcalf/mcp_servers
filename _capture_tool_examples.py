"""Call tools for real and store what they answered, for the README examples.

Why this exists as a program rather than as prose: a reference manual that
contains invented output is worse than one with none, because the reader has no
way to tell which is which. Every example README.md shows for a tool in
`tool_examples.json` is the transcript of a call this script actually made, over
the same stdio MCP handshake the agent uses -- the same argument _generate_registry.py
makes about the schema, applied to behaviour.

    python _capture_tool_examples.py                 # every curated tool
    python _capture_tool_examples.py --server rag-tools
    python _capture_tool_examples.py --list-missing  # what has no example yet

Writes tool_examples_live.json at the repo root. That file is tracked, and
_generate_readme_tools.py renders from it, so README generation stays
deterministic: capture (which may touch the network and varies run to run) is
separate from render (which must not).

Two rules the script enforces rather than assumes:

  * Side effects. A tool whose declared effect is `none` or `read` is safe to
    call. Anything that writes, talks to the network, or spawns a subprocess is
    SKIPPED unless tool_examples.json opts in with `execute: true` and a
    `consent` string saying why. The default posture is that documenting an
    example is never worth mutating the corpus, downloading a paper, or opening
    a socket to a third party.
  * Sanitisation. Real output contains real absolute paths, the real username,
    and the real hostname. All of it is scrubbed before it is stored, because
    this file is committed and read by other people, and a tool that answers a
    question about a machine should not have to disclose the machine.
"""
import argparse
import getpass
import io
import json
import os
import platform
import queue
import re
import subprocess
import sys
import threading
import time
import zipfile

import _workspace
import environment

LIVE = _workspace.join("tool_examples_live.json")
CURATED = _workspace.join("tool_examples.json")
REGISTRY = _workspace.registry_path()

HANDSHAKE_TIMEOUT = 90.0
CALL_TIMEOUT = 120.0
MAX_OUTPUT_CHARS = 2600

# Effects it is safe to trigger just to produce documentation. `read` is
# included because reading a file on this machine is what half these tools do.
SAFE_EFFECTS = ("none", "read", "read_only_compute")

_TOKEN_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "<redacted:pem>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}"), "<redacted:github-token>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<redacted:aws-key-id>"),
    (re.compile(r"\bsk-[0-9A-Za-z]{20,}\b"), "<redacted:api-key>"),
    (re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b"), "<redacted:jwt>"),
    (re.compile(r"(?i)\bBearer\s+[0-9A-Za-z._\-]{12,}"), "Bearer <redacted>"),
    (re.compile(r"(?i)\b[xr]oxa[a-z]?-[0-9A-Fa-f]{32,}\b"), "<redacted:azure-token>"),
]


def sanitize(text):
    """Strip anything that identifies this machine or holds a credential.

    Order matters: tokens first, so a secret sitting inside a path is gone
    before the path itself is generalised.
    """
    for pattern, repl in _TOKEN_PATTERNS:
        text = pattern.sub(repl, text)
    repo_variants = {_workspace.repo(), _workspace.repo().replace("\\", "/"),
                     _workspace.repo().replace("\\", "\\\\")}
    for variant in sorted(repo_variants, key=len, reverse=True):
        text = text.replace(variant, "<repo>")
    home = os.path.expanduser("~")
    if home and len(home) > 3:
        for variant in (home, home.replace("\\", "/"), home.replace("\\", "\\\\")):
            text = text.replace(variant, "<home>")
    for value in (getpass.getuser(), platform.node()):
        if value and len(value) > 2:
            text = text.replace(value, "<user>" if value == getpass.getuser() else "<host>")
    # Any remaining drive-letter or UNC absolute path. The lookbehind is not
    # decoration: without it `[A-Za-z]:[/]` matches the `p://` inside `http://`
    # and rewrites every URL in every example into `htt<path>`. A real drive
    # letter is a single letter that is not itself part of a longer word.
    text = re.sub(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s\"'`,)\]}]*", "<path>", text)
    # A UNC share needs a host AND a following separator. Requiring both is what
    # keeps SymPy's LaTeX (`\\left(`, `\\right)`) out of this rule -- an earlier
    # version that matched two backslashes alone turned every integral in the
    # docs into an "<unc>", and an earlier version that added a "not followed by
    # a letter" guard disabled the rule completely, because a UNC path is always
    # followed by a hostname. Both bugs came from writing the rule without a
    # control that plants a real UNC and a real LaTeX string.
    text = re.sub(r"\\\\[A-Za-z0-9.\-]+\\[^\s\"'`,)\]}]*", "<unc>", text)
    return text


def build_fixtures():
    """Small, disposable inputs for tools that need a file to exist.

    Everything lands under _scratch/smoke per clinerules 4A: this is generated
    output, not a project file, and it must be inside the one directory a
    cleanup may delete without asking.
    """
    root = _workspace.join("_scratch", "smoke", "examples")
    _workspace.ensure()
    if not os.path.isdir(root):
        os.makedirs(root)

    # A BOM on purpose: it silently renames the first column, which is exactly
    # the thing `head` cannot show you. Row 4 has an unescaped comma so the file
    # is genuinely ragged, and 'NA' is a null token rather than a category.
    csv_path = os.path.join(root, "demo_scores.csv")
    with io.open(csv_path, "w", encoding="utf-8-sig", newline="") as fh:
        fh.write("id,score,note\n")
        fh.write("1,10.5,ok\n")
        fh.write("2,NA,missing\n")
        fh.write("3,high,text sitting in a numeric column\n")
        fh.write("4,7.2,has, a comma here\n")
        fh.write("5,8.8,ok\n")

    zip_path = os.path.join(root, "demo_bundle.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme.txt", "a small member\n" * 40)
        zf.writestr("data/table.csv", "a,b\n1,2\n")
        # Never extracted -- this tool opens archives read-only. It is here so
        # the documented example shows the traversal flag actually firing.
        zf.writestr("../escape.txt", "would land outside the destination\n")

    return {"csv": csv_path, "zip": zip_path, "dir": os.path.join(root, "out")}


def expand(value, fixtures):
    """Substitute {{fixture:name}} and {{repo:file}} tokens in curated args."""
    if isinstance(value, dict):
        return {k: expand(v, fixtures) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v, fixtures) for v in value]
    if not isinstance(value, str):
        return value
    for name, path in fixtures.items():
        value = value.replace("{{fixture:%s}}" % name, path)
    value = re.sub(r"\{\{repo:([^}]+)\}\}",
                   lambda m: _workspace.join(*m.group(1).split("/")), value)
    return value


class Server:
    """One child process, many tools/call requests against it.

    Spawned per server rather than per tool: a server takes seconds to import
    numpy or pymupdf, and 141 spawns would make this the slowest thing in the
    repo. The child is terminated in the finally path either way.
    """

    def __init__(self, server_name):
        self.name = server_name
        self.path = environment._server_module_path(server_name)
        self.proc = None
        self.out_q = None
        self.err_q = None
        self.next_id = 10

    def __enter__(self):
        self.proc = subprocess.Popen(
            [sys.executable, self.path], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=_workspace.repo(), shell=False, text=True, encoding="utf-8",
            bufsize=1)

        def pump(pipe, sink):
            for line in iter(pipe.readline, ""):
                sink.put(line)
            sink.put(None)

        self.out_q, self.err_q = queue.Queue(), queue.Queue()
        threading.Thread(target=pump, args=(self.proc.stdout, self.out_q), daemon=True).start()
        threading.Thread(target=pump, args=(self.proc.stderr, self.err_q), daemon=True).start()
        self._send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "example-capture",
                                              "version": "1"}}})
        init, _ = environment._wait_for_id(self.out_q, 1, time.time() + HANDSHAKE_TIMEOUT)
        if init is None:
            raise RuntimeError("server did not answer initialize")
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self

    def __exit__(self, *_exc):
        try:
            self.proc.stdin.close()
        except (OSError, ValueError):
            pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        return False

    def _send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def call(self, tool, arguments, timeout=CALL_TIMEOUT):
        request_id = self.next_id
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                    "params": {"name": tool, "arguments": arguments}})
        reply, timed_out = environment._wait_for_id(
            self.out_q, request_id, time.time() + timeout)
        if timed_out:
            return "timeout", "no answer within %ds" % timeout, False
        if reply is None:
            return "died", "server closed stdout during the call", False
        if "error" in reply:
            return "protocol-error", json.dumps(reply["error"])[:MAX_OUTPUT_CHARS], True
        result = reply.get("result") or {}
        parts = [c.get("text", "") for c in result.get("content") or []
                 if isinstance(c, dict) and c.get("type") == "text"]
        text = "\n".join(p for p in parts if p)
        if not text and result.get("structuredContent") is not None:
            text = json.dumps(result["structuredContent"], indent=2)
        return "ok", text, bool(result.get("isError"))


def sanitize_obj(value):
    """Sanitize every string inside a nested args structure."""
    if isinstance(value, dict):
        return {k: sanitize_obj(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_obj(v) for v in value]
    if isinstance(value, str):
        return sanitize(value)
    return value


def policy(entry, side_effects):
    """(execute, reason). An explicit opt-in beats policy; policy beats silence."""
    if entry.get("execute") is True:
        if not entry.get("consent"):
            return False, ("curated with execute:true but no `consent` string "
                           "saying why, so it stays unrun")
        return True, ""
    if entry.get("execute") is False:
        return False, entry.get("note") or "curated as not-to-run"
    if side_effects in SAFE_EFFECTS:
        return True, ""
    return False, entry.get("note") or (
        "not executed by the capture harness. This tool declares side effects "
        "(%s), and producing a documentation example is not worth mutating the "
        "shared corpus, contacting a third party, or starting a process. The "
        "arguments shown are the ones the harness would pass; the output is "
        "deliberately absent rather than imagined." % side_effects)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--server", action="append",
                    help="restrict to this server; repeatable")
    ap.add_argument("--list-missing", action="store_true",
                    help="report registered tools with no curated example")
    ap.add_argument("--out", default=LIVE)
    ns = ap.parse_args(argv)

    registry = json.load(io.open(REGISTRY, encoding="utf-8"))
    curated = json.load(io.open(CURATED, encoding="utf-8"))
    curated = dict((k, v) for k, v in curated.items() if not k.startswith("_"))

    plan = []
    for server in sorted(registry["servers"]):
        info = registry["servers"][server]
        if ns.server and server not in ns.server:
            continue
        for tool in sorted(info["tools"]):
            plan.append((server, tool,
                         info["tools"][tool].get("side_effects", "UNDECLARED")))

    if ns.list_missing:
        missing = [t for _s, t, _e in plan if t not in curated]
        print("%d registered tools, %d curated, %d with no example yet"
              % (len(plan), len(curated), len(missing)))
        for tool in missing:
            print("  MISSING %s" % tool)
        return 0

    named = set(p[1] for p in plan)
    unknown = sorted(set(curated) - named)
    if unknown:
        print("WARNING: tool_examples.json names %d tool(s) the registry does "
              "not: %s" % (len(unknown), ", ".join(unknown)))

    fixtures = build_fixtures()
    grouped = {}
    for server, tool, side in plan:
        if tool in curated:
            grouped.setdefault(server, []).append((tool, side))

    results = {}
    for server in sorted(grouped):
        print("== %s (%d tool(s))" % (server, len(grouped[server])))
        try:
            session = Server(server).__enter__()
        except Exception as exc:
            for tool, _side in grouped[server]:
                results[tool] = {"server": server,
                                 "status": "server-unavailable",
                                 "reason": sanitize(str(exc)),
                                 "teach": curated[tool].get("teach", ""),
                                 "args": sanitize_obj(curated[tool].get("args") or {})}
            print("   server would not start: %s" % exc)
            continue
        try:
            for tool, side in grouped[server]:
                entry = curated[tool]
                args = expand(entry.get("args") or {}, fixtures)
                record = {"server": server,
                          "teach": entry.get("teach", ""),
                          "args": sanitize_obj(args),
                          "side_effects": side}
                run, why = policy(entry, side)
                if not run:
                    record.update(status="not-executed", reason=why)
                    results[tool] = record
                    print("   skip  %-40s %s" % (tool, why[:56]))
                    continue
                status, text, is_error = session.call(tool, args)
                full = sanitize(text)
                record["status"] = "error" if is_error else status
                record["output"] = full[:MAX_OUTPUT_CHARS]
                record["output_chars"] = len(full)
                record["output_truncated"] = len(full) > MAX_OUTPUT_CHARS
                if record["output_truncated"]:
                    record["output_note"] = (
                        "truncated by the doc generator at %d of %d characters"
                        % (MAX_OUTPUT_CHARS, len(full)))
                results[tool] = record
                print("   %-9s %-40s %d chars"
                      % (record["status"], tool, record["output_chars"]))
        finally:
            session.__exit__()

    payload = {
        "system_metadata": {
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "generated_by": "_capture_tool_examples.py (live stdio tools/call)",
            "note": ("Every `output` here is the answer a running server gave to "
                     "the `args` shown, captured over stdio and scrubbed of "
                     "absolute paths, username, hostname and credential shapes. "
                     "Regenerate with `python _capture_tool_examples.py`. Do not "
                     "hand-write an output into this file or into README.md."),
            "tool_count": len(results),
        },
        "tools": dict((k, results[k]) for k in sorted(results)),
    }
    with io.open(ns.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    ran = sum(1 for r in results.values() if r["status"] != "not-executed")
    print("wrote %s: %d tools (%d executed, %d documented-but-unrun)"
          % (os.path.basename(ns.out), len(results), ran, len(results) - ran))
    return 0


if __name__ == "__main__":
    sys.exit(main())

