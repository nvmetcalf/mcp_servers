"""Import every MCP server in a child process and report what will not come up.

This is the check that would have caught the outage that started the current repair:
`rag_tools.py` imports `_rag_config` at module scope, `_rag_config.py` had been
deleted, and the server died before it could answer `initialize`. The client reported
"Connection closed" with no cause, and `report_environment_capabilities` still said
`all_tools_reachable: true`, because it checks declared packages and binaries and
never imports the server's own module.

Each server is imported in a CHILD process, deliberately. Importing these modules
executes module scope, and at least one reassigns `sys.stdout` there. An in-process
import check would let the thing under test corrupt the process reporting on it, and
one crash would take the remaining seventeen servers with it.

What this does NOT claim: it does not complete the MCP handshake, and it does not
count tools. A module can import cleanly and still fail to answer `initialize`, and
the tool list is only what the client sees, which is what the handshake in
_generate_registry.py --check establishes. This gate answers one narrower question --
does the module import at all -- and says so.

rag-tools is the one server whose import may start its configured llama-server. That
is a real side effect of running this gate and it is named here rather than hidden.
"""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

CHILD = (
    "import importlib, json, sys, traceback\n"
    "name = sys.argv[1]\n"
    "try:\n"
    "    module = importlib.import_module(name)\n"
    "except BaseException:\n"
    "    print(json.dumps({'ok': False, 'error': traceback.format_exc(limit=8)}))\n"
    "    raise SystemExit(0)\n"
    "print(json.dumps({'ok': True, 'file': getattr(module, '__file__', '') or ''}))\n"
)

# rag-tools imports a config module that can launch the inference daemon, and the
# heavy servers import numpy, sympy and pymupdf. Generous, because a timeout here is
# reported as a failure and a slow import is not a failure.
TIMEOUT_SECONDS = 180


def import_one(module: str):
    """(ok, detail) for importing one server module in a fresh interpreter."""
    env = dict(os.environ)
    env.setdefault("RAG_CONFIG", _workspace.join("rag_config.json"))
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        proc = subprocess.run(
            [sys.executable, "-c", CHILD, module],
            cwd=_workspace.repo(), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return False, ("import did not return within %ds (a module that blocks at "
                       "import wedges the MCP client the same way)"
                       % TIMEOUT_SECONDS)
    except OSError as exc:
        return False, "could not spawn interpreter: %s" % exc

    out = proc.stdout.decode("utf-8", errors="replace").strip()
    payload = None
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except ValueError:
                continue
            break
    if payload is None:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return False, ("no result line from the child (exit %d); stderr tail: %s"
                       % (proc.returncode, err[-400:] or "empty"))
    if payload.get("ok"):
        return True, payload.get("file", "")
    return False, payload.get("error", "unknown import error")


def main() -> int:
    gate = gl.main_gate("_validate_servers.py")

    servers = gl.server_sources()
    if len(servers) != len(gl.SERVER_MODULES):
        missing = sorted(set(gl.SERVER_MODULES) - set(servers))
        gate.abort("%d of %d declared server modules are missing on disk: %s"
                   % (len(missing), len(gl.SERVER_MODULES),
                      ", ".join(m[1] for m in missing)))

    failed = []
    for name, path in servers:
        module = os.path.splitext(os.path.basename(path))[0]
        ok, detail = import_one(module)
        if not ok:
            failed.append(name)
            tail = " | ".join(line.strip() for line in
                              str(detail).strip().splitlines()[-4:] if line.strip())
            gate.fail("%s does not import: %s" % (name, tail[-500:]))

    if failed:
        gate.note("%d of %d servers failed to import: %s"
                  % (len(failed), len(servers), ", ".join(failed)))
    if gate.ok:
        gate.summary("all %d servers import cleanly in child processes" % len(servers))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())
