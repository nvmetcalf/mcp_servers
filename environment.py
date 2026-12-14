"""
environment.py -- what this machine can actually do, and a server that outlives
the next shell command.

report_environment_capabilities exists because the most expensive failure mode
for an agent is discovering a dependency is missing by trying to use it. Half the
tools in this suite degrade to a documented fallback when glslangValidator,
pdflatex, nibabel or a credential vault is absent; one call here tells you which
world you are in before you spend a turn finding out.

toggle_local_development_server is kept because a static file server launched
from a shell tool dies as soon as the next foreground command runs. Servers
started here live inside the MCP process and stay reachable for the whole
session, which is what makes browser preview and DOM smoke tests possible at all.

Everything else that used to live in system_tools.py -- file reading, regex
search, directory listing, script execution, pytest, git, pip, process and port
inspection, disk space, Docker, AST linting -- was deleted: Cline already does all
of it natively, usually without the timeouts and result caps those wrappers
imposed.

probe_mcp_server_handshakes exists because report_environment_capabilities cannot
answer the one question that matters when a server will not start. That report is
built from shutil.which and importlib.util.find_spec over two declarative tables of
pip packages and binaries; it never imports a server's own entry module. A missing
project-local module -- the actual cause of a real "Connection closed" outage here,
where rag_tools.py imported _rag_config at module scope and _rag_config.py had been
deleted -- leaves it reporting all_tools_reachable:true and
servers_blocked_from_importing:NONE for a server that is dying on import. This probe
spawns each server exactly the way the client does and completes the handshake, so
the answer is what the client would see, and the traceback is the real one. Each
server runs in a child process on purpose: importing these modules executes module
scope, and at least one of them reassigns sys.stdout there, which must not happen
inside the process that is meant to be reporting on it.
"""

import os
import re
import sys
import json
import time
import queue
import shutil
import socket
import threading
import functools
import subprocess
import importlib.util
import http.server
import socketserver

from concurrent.futures import ThreadPoolExecutor
# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import _mcp_config  # noqa: E402
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("environment")


# port -> {"httpd": server, "thread": thread, "directory": path}
# Guarded by a lock: mcp 2.x runs synchronous handlers on worker threads.
_dev_servers = {}


_dev_servers_lock = threading.Lock()


class _QuietRequestHandler(http.server.SimpleHTTPRequestHandler):
    """Static file handler that never writes to stdout.

    stdout is the MCP JSON-RPC channel; one stray access-log line written
    there desynchronises the protocol and kills the server. Logs go to stderr,
    which MCP clients treat as diagnostic noise.
    """

    def log_message(self, fmt, *args):
        sys.stderr.write(
            "[dev-server %s] %s\n" % (self.address_string(), fmt % args)
        )


class _ReusableTCPServer(socketserver.ThreadingTCPServer):
    # Set per-class instead of patching socketserver.TCPServer globally, which
    # would silently enable SO_REUSEADDR for every other socket in the
    # interpreter and let another process steal an already-bound port.
    allow_reuse_address = True
    daemon_threads = True


def _error(message, code: str = "INVALID_REQUEST") -> str:
    """The one failure envelope this server emits.

    Refusals used to come back as a bare "Error: ..." string on a result whose
    isError flag was never set, so a client rendered the failure as though it were
    the answer, and a client that json.loads the content got a parse error instead of
    an error object. Every outcome this server models is already JSON, which makes the
    plain-text refusal the inconsistency rather than a design.

    ok:false and status:"ERROR" are both set because this fleet has no single
    convention -- some servers mark failure with ok, others with status -- and a
    caller written against either must not read a refusal as a result. error_code
    names the failure so branching does not require matching English.

    Two normalisations, because this is called both on a fresh message and on one a
    helper already formatted:

    A leading "Error: " is dropped. Internal helpers use a (value, error) tuple
    convention and hand up a sentence carrying that prefix; without the drop the
    caller reads {"error": "Error: ..."}, doubling the marker the envelope replaces.

    An argument that is already an envelope is returned untouched. A helper here may
    produce the refusal and a boundary may wrap it on the way out; without this the
    client gets an error object whose "error" field is a JSON string holding a second
    error object, which parses fine and means nothing.
    """
    if isinstance(message, str):
        if message.startswith("Error: "):
            message = message[len("Error: "):]
        if message.lstrip()[:1] == "{":
            try:
                prior = json.loads(message)
            except ValueError:
                prior = None
            if (isinstance(prior, dict) and prior.get("status") == "ERROR"
                    and "error" in prior):
                return message
    return json.dumps({
        "ok": False,
        "status": "ERROR",
        "error": message,
        "error_code": code,
    }, indent=2)


@mcp.tool()
def toggle_local_development_server(
    action: str, directory_path: str = ".", port: int = 8000
) -> str:
    """
    Start, stop, or list a background static HTTP server for a folder.

    The server runs inside this MCP process, so it stays reachable at
    http://localhost:<port> across later tool calls for the whole session.
    Use it to preview or DOM-test generated HTML/CSS/JS, then stop it.

    Actions: 'start', 'stop', 'list'. With action='stop', port<=0 stops all.
    """
    action_lower = action.lower().strip()
    expanded_path = os.path.abspath(os.path.expanduser(directory_path))

    if action_lower == "list":
        with _dev_servers_lock:
            live = {
                str(p): s["directory"] for p, s in _dev_servers.items()
            }
        return json.dumps({"active_servers": live}, indent=2)

    if action_lower == "start":
        if not os.path.isdir(expanded_path):
            return (
                _error(f"'{directory_path}' is not an existing directory "
                f"(resolved to '{expanded_path}').")
            )

        with _dev_servers_lock:
            if port in _dev_servers:
                return json.dumps({
                    "status": "ALREADY_RUNNING",
                    "port": port,
                    "serving_directory": _dev_servers[port]["directory"],
                    "message": (
                        "Port already served in this session. Call with "
                        "action='stop' first, or pick another port."
                    ),
                }, indent=2)

            # Fail clearly instead of raising a bare OSError deep in the
            # stdlib when another process already owns the port.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.5)
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    return (
                        _error(f"port {port} is already in use by another "
                        f"process. Choose a different port.")
                    )

            try:
                handler = functools.partial(
                    _QuietRequestHandler, directory=expanded_path
                )
                httpd = _ReusableTCPServer(("127.0.0.1", port), handler)
            except OSError as exc:
                return _error(f"could not bind port {port}: {exc}")

            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            _dev_servers[port] = {
                "httpd": httpd,
                "thread": thread,
                "directory": expanded_path,
            }

        return json.dumps({
            "status": "SERVER_STARTED",
            "local_url": f"http://localhost:{port}",
            "serving_directory": expanded_path,
            "message": (
                "Server is live and will persist across later tool calls. "
                "Stop it with action='stop' when finished."
            ),
        }, indent=2)

    if action_lower == "stop":
        with _dev_servers_lock:
            targets = (
                list(_dev_servers.keys())
                if not port or port <= 0
                else [port]
            )
            stopped = []
            for p in targets:
                entry = _dev_servers.pop(p, None)
                if entry is None:
                    continue
                try:
                    entry["httpd"].shutdown()
                    entry["httpd"].server_close()
                    stopped.append(p)
                except Exception as exc:
                    return f"Error while stopping server on port {p}: {exc}"

        if not stopped:
            return (
                "Notice: no development server was running on "
                + (f"port {port}." if port and port > 0 else "any port.")
            )
        return json.dumps({
            "status": "SERVERS_STOPPED",
            "stopped_ports": stopped,
            "message": "Ports released.",
        }, indent=2)

    return _error(f"invalid action '{action}'. Use 'start', 'stop' or 'list'.")


SERVER_NAMES = (
    "research-tools", "latex-tools", "symbolic-math", "data-analysis",
    "spatial-math", "graphics-assets", "xr-tools", "neuroimaging",
    "imaging-archives", "environment", "verification", "code-insight",
    "structured-data", "paper-ingest", "math-bridge", "game-physics",
    "content-safety", "rag-tools",
)

# shutil.which lookups. Nothing here is required for a server to import; a
# missing binary only downgrades the specific tool that shells out to it.
OPTIONAL_BINARIES = {
    "pdflatex": ("latex-tools", "validate_and_compile_latex"),
    "xelatex": ("latex-tools",
                "validate_and_compile_latex (Unicode / OpenType documents)"),
    "lualatex": ("latex-tools", "validate_and_compile_latex"),
    "glslangValidator": ("graphics-assets", "compile_shader_with_glslang"),
    "glslang": ("graphics-assets",
                "compile_shader_with_glslang (newer upstream binary name)"),
    "spirv-val": ("(none)", "not called here; run it with run_commands"),
    # The embedding daemon. Absent reads as degraded, not broken: keyword search,
    # chunking, indexing, the shared log and every collaboration tool still
    # answer, and only vector search loses. The GGUF it loads is named in
    # mcp_config.json, and rag_health_check reports MODEL_MISSING when that path
    # does not resolve -- which is why the binary is optional here and the model
    # path is not a capability this report has to duplicate.
    "llama-server": ("rag-tools",
                     "local embedding daemon for every vector-backed rag-* "
                     "tool; without it rag_search_keyword still works and "
                     "rag_search reports SERVER_NOT_RUNNING rather than "
                     "returning an empty result set"),
    "basissu": ("(none)", "KTX2/Basis conversion; run it with run_commands"),
    "npx": ("(none)", "runs `npx bids-validator`, the real BIDS checker"),
    "git": ("(none)", "use Cline's native run_commands, not an MCP tool"),
}

# importlib.util.find_spec lookups. "required" means the server cannot answer
# its own tools without it; "optional" means one tool degrades or is unavailable.
PYTHON_LIBRARIES = {
    "mcp": ("required", ("ALL",)),
    "numpy": ("required", ("spatial-math", "data-analysis", "xr-tools",
                            "neuroimaging", "rag-tools")),
    "scipy": ("required", ("data-analysis",)),
    "sympy": ("required", ("symbolic-math", "math-bridge")),
    "nibabel": ("required", ("neuroimaging",)),
    "pymupdf": ("required", ("research-tools", "paper-ingest")),
    "bs4": ("required", ("research-tools",)),
    "requests": ("required", ("research-tools", "latex-tools",
                               "imaging-archives", "rag-tools")),
    "cryptography": ("required", ("imaging-archives",)),
    "arxiv": ("optional", ("research-tools: fetch_from_arxiv",)),
    "Bio": ("optional", ("research-tools: fetch_from_pubmed",)),
    "ddgs": ("optional", ("research-tools: search_the_web (falls back to "
                          "OpenAlex + Wikipedia)",)),
    "duckduckgo_search": ("optional", ("research-tools: search_the_web "
                                       "(older package name for ddgs)",)),
    "matplotlib": ("optional", ("latex-tools: render_latex_equation_to_png",)),
    "PIL": ("optional", ("graphics-assets: synthesize_procedural_noise_texture "
                         "(a stdlib zlib PNG writer is used when absent)",)),
    # Windows ships no IANA tz database, so zoneinfo cannot resolve
    # 'Europe/London' without this. convert_datetime_between_formats names it in
    # its error rather than silently falling back to UTC, which would be worse
    # than failing: a wrong offset looks like a right answer.
    "tzdata": ("optional", ("structured-data: convert_datetime_between_formats "
                            "(IANA zone names; without it only UTC and fixed "
                            "offsets like '+05:30' resolve)",)),
}

# The three archive credential locations imaging-archives actually opens. The
# dict key is the built-in default AND the report label; the effective path is
# resolved through the same security.archive_credentials keys that
# imaging_archives._credential_path reads, so this report cannot drift from
# what that server will open. With no rag config the default is reported --
# which is exactly what imaging_archives itself falls back to.
CREDENTIAL_FILES = {
    "~/.xnat_key.key": ("key_path",
                        "Fernet key that decrypts both archive vaults"),
    "~/.mcp_xnat_vault.enc": ("xnat_vault",
                              "XNAT credentials (xnat_establish_connection)"),
    "~/.mcp_loni_vault.enc": ("loni_vault",
                              "LONI credentials (loni_establish_portal_session)"),
}


def _archive_credential_path(which, default_path):
    """Resolve one imaging-archives credential path the way that server does.

    Same dotted keys and same fallbacks as imaging_archives._credential_path,
    so report_environment_capabilities describes the files the server will
    actually open rather than the files someone remembered to update here.
    Guarded import: this reporter must answer on a box with no rag config, and
    must never die because a sibling module or its dependencies are missing.
    """
    try:
        import _rag_config
        return _rag_config.configured_path(
            "security.archive_credentials." + which, default_path)
    except Exception:  # noqa: BLE001 - the default is the honest fallback
        return os.path.abspath(os.path.expanduser(default_path))

# Presence only -- the values are never read into the response. The same is true
# of a key listed here: this table records that a variable is set, and the report
# says so as a boolean.
#
# Most of these now have an equivalent in mcp_config.json. The variable wins,
# which is the workspace precedence rule, and both routes are named in each
# description because someone reading a report that says "SUBJECTS_DIR: not set"
# needs to know the config key is the other way to satisfy it.
ENVIRONMENT_VARIABLES = {
    "SUBJECTS_DIR": ("neuroimaging", "FreeSurfer subjects directory, needed "
                     "by convert_mni152_to_surface_fsaverage; overrides "
                     "servers.neuroimaging.subjects_dir in mcp_config.json"),
    "NCBI_EMAIL": ("research-tools", "contact address sent to NCBI Entrez; "
                   "NCBI asks for one and throttles callers who omit it. "
                   "Overrides servers.research_tools.ncbi_email"),
    "OPENALEX_MAILTO": ("research-tools", "an email address sent as mailto= on "
                        "OpenAlex requests. It marks the request as coming from "
                        "a known contact and earns a modest allowance on the "
                        "anonymous queue -- it is NOT a separate faster queue, "
                        "and it does not prevent HTTP 429 under load, which a "
                        "key does. Overrides credentials.openalex.mailto"),
    "OPENALEX_API_KEY": ("research-tools", "OpenAlex API key, the authenticated "
                         "path. Anonymous searches are rate-limited hard and "
                         "return 429 often enough to look like an empty index. "
                         "Overrides credentials.openalex.api_key and "
                         "api_key_file in mcp_config.json"),
    "PAPER_LIBRARY_DIR": ("paper-ingest", "extra read-only directories that "
                          "find_local_paper searches before anything is "
                          "downloaded; path-separator separated, and it replaces "
                          "servers.paper_ingest.paper_library_dir rather than "
                          "adding to it"),
    "MCP_CONFIG": ("all servers", "path to mcp_config.json, the workspace-wide "
                   "config holding every server's paths, addresses and "
                   "credentials. Unset means the file beside the servers, which "
                   "is the normal case; it is an override for running against an "
                   "isolated config, not something that needs setting to work"),
    "RAG_CONFIG": ("rag-tools", "DEPRECATED name for MCP_CONFIG, still honoured. "
                   "The file it pointed at was rag_config.json and is now "
                   "mcp_config.json; setting both makes MCP_CONFIG win"),
    "LONI_LOGIN_URL": ("imaging-archives", "LONI IDA login endpoint; must be "
                       "https, and the tools refuse to guess it"),
    "LONI_DOWNLOAD_URL_TEMPLATE": ("imaging-archives", "download URL template "
                                   "for loni_download_volume_package"),
    "LONI_VERIFY_URL": ("imaging-archives", "a page that only resolves when "
                        "authenticated; without it a session is reported "
                        "unverified"),
    "LONI_SESSION_COOKIE": ("imaging-archives", "browser-exported cookie, for "
                            "when institutional SSO rejects a headless login"),
}


@mcp.tool()
def report_environment_capabilities() -> str:
    """
    Report which optional binaries, libraries, vaults and variables are present.

    Call it once near the start of a session, or just before relying on a tool
    that has a documented fallback. Several of these tools degrade on purpose --
    the shader compiler falls back to structural checks without glslangValidator,
    web search falls back to OpenAlex plus Wikipedia without ddgs, the noise
    texture falls back to a stdlib PNG writer without Pillow, and the LaTeX tool
    refuses to run without an engine. Knowing which world you are in saves the
    turn you would otherwise spend discovering it from an error message.

    Presence only. It never returns the value of an environment variable and
    never opens a credential vault, so the output is safe to log or paste.
    """
    binaries = {}
    for name, (owner, purpose) in OPTIONAL_BINARIES.items():
        found = shutil.which(name)
        binaries[name] = {"present": bool(found), "path": found,
                          "used_by": owner, "purpose": purpose}

    libraries = {}
    for name, (tier, users) in PYTHON_LIBRARIES.items():
        try:
            present = importlib.util.find_spec(name) is not None
        except (ImportError, ValueError):
            present = False
        libraries[name] = {"present": present, "tier": tier,
                           "needed_by": list(users)}

    server_status = {
        server: {"missing_required": [], "missing_optional": []}
        for server in SERVER_NAMES
    }
    for name, (tier, users) in PYTHON_LIBRARIES.items():
        if libraries[name]["present"]:
            continue
        targets = list(users)
        if targets == ["ALL"]:
            targets = list(SERVER_NAMES)
        for target in targets:
            server = target.split(":")[0].strip()
            bucket = ("missing_required" if tier == "required"
                      else "missing_optional")
            server_status.setdefault(
                server, {"missing_required": [], "missing_optional": []}
            )[bucket].append(name)

    for name, (owner, _) in OPTIONAL_BINARIES.items():
        if owner == "(none)" or binaries[name]["present"]:
            continue
        server_status.get(owner, {}).setdefault(
            "missing_optional", []).append(f"binary:{name}")

    for server, status in server_status.items():
        status["all_tools_reachable"] = not status["missing_required"]

    credentials = {}
    for default_path, (which, purpose) in CREDENTIAL_FILES.items():
        expanded = _archive_credential_path(which, default_path)
        credentials[default_path] = {"path": expanded,
                                     "present": os.path.isfile(expanded),
                                     "purpose": purpose}

    variables = {}
    for name, (owner, purpose) in ENVIRONMENT_VARIABLES.items():
        value = os.environ.get(name)
        variables[name] = {"set": bool(value and value.strip()),
                           "server": owner, "purpose": purpose}

    blocked = sorted(s for s, v in server_status.items()
                     if not v["all_tools_reachable"])
    offline = sorted(k for k, v in credentials.items()
                     if k.endswith(".enc") and not v["present"])

    # Which config file this workspace is really reading, and what is wrong with
    # it. Worth reporting now that the answer is not just the filename: a leftover
    # rag_config.json still loads, a deprecated RAG_CONFIG still beats the default,
    # and either route means an edit to mcp_config.json silently does nothing.
    config_path, config_source, config_route_note = _mcp_config.config_path()
    config_cfg, _config_src, config_error = _mcp_config.load()
    if config_error:
        config_errors, config_warnings = [config_error], []
    else:
        config_errors, config_warnings = _mcp_config.problems(config_cfg)
    config_report = {
        "path": config_path,
        "exists": os.path.isfile(config_path),
        "source": config_source,
        "route_note": config_route_note,
        "loaded": config_error is None,
        "errors": config_errors,
        "warnings": config_warnings,
        # Status, never the value -- the same rule the vault entries above follow.
        # A key that is configured but unreadable is reported as unreadable rather
        # than as absent, because those two need opposite fixes.
        "credentials": [
            _mcp_config.credential_report(name, cfg=config_cfg)
            for name in sorted(_mcp_config.section(config_cfg, "credentials"))
            if not name.startswith("_")
        ],
    }

    return json.dumps({
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "server_module_directory": os.path.dirname(os.path.abspath(__file__)),
        "config": config_report,
        "servers_blocked_from_importing": blocked or "NONE",
        "server_status": server_status,
        "binaries": binaries,
        "python_libraries": libraries,
        "credential_files": credentials,
        "archive_vaults_missing": offline or "NONE",
        "environment_variables": variables,
        "note": (
            "servers_blocked_from_importing lists servers whose REQUIRED library "
            "is absent -- those entry points will fail at startup, not just at "
            "call time. Everything under missing_optional has a working fallback "
            "or disables a single tool. Credential vaults are created by you, not "
            "by these tools; see mcp_setup.txt. config.credentials reports "
            "whether each key in mcp_config.json resolves, never what it is."
        ),
    }, indent=2)


# ---------------------------------------------------------------------------
# Live MCP handshake probe
# ---------------------------------------------------------------------------

_HANDSHAKE_PROTOCOL_VERSION = "2024-11-05"
_STDERR_TAIL_LINES = 15
_STDERR_COLLECT_CAP = 400
_MAX_DETAIL_CHARS = 400

# A line that names an exception, e.g. "ModuleNotFoundError: No module named
# '_rag_config'". Anchored and dotted-segment aware, so it does not match prose
# that merely contains the word Error -- which is most of a traceback's context.
_EXCEPTION_LINE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*"
    r"(Error|Exception|Warning|Interrupt|Exit)\b")


def _server_module_path(server: str) -> str:
    """research-tools -> .../research_tools.py, beside this file.

    Derived from SERVER_NAMES rather than a second table because the value has to
    agree with the launch commands in cline_mcp_settings.json: a probe that
    resolved a different path than the client launches would cheerfully report
    health for a module the client never runs.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, server.replace("-", "_") + ".py")


def _reader(pipe, out):
    """Pump a child pipe into a queue, then signal EOF with None.

    Reading has to happen off the calling thread. A server that starts and then
    blocks forever on stdin is indistinguishable from one that never started
    unless somebody is waiting on its output with a deadline.
    """
    for line in iter(pipe.readline, ""):
        out.put(line)
    out.put(None)


def _collect_stderr(err_queue):
    """(tail, total, capped) from a stderr queue.

    The cap is reported rather than applied silently. A traceback that got cut is
    a different claim from a traceback that fit, and the whole reason this probe
    exists is that a failure used to be reported as an absence.
    """
    kept, total, capped = [], 0, False
    while True:
        try:
            line = err_queue.get(timeout=0.4)
        except queue.Empty:
            break
        if line is None:
            break
        total += 1
        if len(kept) < _STDERR_COLLECT_CAP:
            kept.append(line.rstrip("\r\n"))
        else:
            capped = True
    return kept[-_STDERR_TAIL_LINES:], total, capped


def _root_cause(lines):
    """The exception line if there is one, else the last non-empty line.

    Tracebacks read bottom-up for the actual cause, so the tail is the useful
    end. Preferring a line that matches an exception is what stops the probe
    returning the "During handling of the above exception..." separator that
    sits below the real one.
    """
    stripped = [line.strip() for line in lines]
    for line in reversed(stripped):
        if line and _EXCEPTION_LINE.match(line):
            return line[:_MAX_DETAIL_CHARS]
    for line in reversed(stripped):
        if line:
            return line[:_MAX_DETAIL_CHARS]
    return None


def _wait_for_id(out_queue, want_id, deadline):
    """First response carrying want_id -> (message, timed_out).

    Notifications and other ids are skipped rather than treated as a mismatch:
    servers may emit log notifications, and a probe that stopped at the first
    line it saw would call a chatty-but-healthy server dead.
    """
    while True:
        remaining = deadline - time.time()
        if remaining <= 0:
            return None, True
        try:
            line = out_queue.get(timeout=remaining)
        except queue.Empty:
            return None, True
        if line is None:
            return None, False              # child closed stdout -> it exited
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict) and msg.get("id") == want_id:
            return msg, False


def _probe_one(server, timeout_seconds, include_tool_names):
    """Complete initialize -> initialized -> tools/list against one server."""
    path = _server_module_path(server)
    res = {"server": server, "module": path}

    if not os.path.isfile(path):
        res.update(status="MODULE_MISSING",
                   detail="no module beside environment.py for this server name",
                   handshake_completed=False, elapsed_ms=0)
        return res

    parent = os.path.dirname(path)
    env = dict(os.environ)
    existing = [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p]
    env["PYTHONPATH"] = os.pathsep.join([parent] + existing)

    started = time.time()
    try:
        proc = subprocess.Popen(
            [sys.executable, path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=parent, env=env,
            shell=False, text=True, encoding="utf-8", bufsize=1)
    except OSError as exc:
        res.update(status="SPAWN_FAILED", detail=str(exc)[:_MAX_DETAIL_CHARS],
                   handshake_completed=False, elapsed_ms=0)
        return res

    out_q, err_q = queue.Queue(), queue.Queue()
    threading.Thread(target=_reader, args=(proc.stdout, out_q),
                     daemon=True).start()
    threading.Thread(target=_reader, args=(proc.stderr, err_q),
                     daemon=True).start()

    def send(payload):
        try:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()
            return True
        except (OSError, ValueError):
            return False                    # child already gone; caller reports it

    deadline = started + timeout_seconds
    try:
        if not send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                     "params": {"protocolVersion": _HANDSHAKE_PROTOCOL_VERSION,
                                "capabilities": {},
                                "clientInfo": {
                                    "name": "environment-handshake-probe",
                                    "version": "1"}}}):
            res["status"] = "STDIN_CLOSED_BEFORE_INITIALIZE"
        else:
            init, timed_out = _wait_for_id(out_q, 1, deadline)
            if init is None:
                res["status"] = ("INITIALIZE_TIMEOUT" if timed_out
                                 else "DIED_BEFORE_INITIALIZE")
            elif "error" in init:
                res["status"] = "INITIALIZE_REJECTED"
                res["detail"] = json.dumps(init["error"])[:_MAX_DETAIL_CHARS]
            else:
                info = (init.get("result") or {}).get("serverInfo") or {}
                res["server_info"] = {"name": info.get("name"),
                                      "version": info.get("version")}
                send({"jsonrpc": "2.0",
                      "method": "notifications/initialized"})
                if not send({"jsonrpc": "2.0", "id": 2,
                             "method": "tools/list", "params": {}}):
                    res["status"] = "STDIN_CLOSED_BEFORE_TOOLS_LIST"
                else:
                    listed, timed_out = _wait_for_id(out_q, 2, deadline)
                    if listed is None:
                        res["status"] = ("TOOLS_LIST_TIMEOUT" if timed_out
                                         else "DIED_AFTER_INITIALIZE")
                    elif "error" in listed:
                        res["status"] = "TOOLS_LIST_REJECTED"
                        res["detail"] = json.dumps(
                            listed["error"])[:_MAX_DETAIL_CHARS]
                    else:
                        names = sorted(t.get("name", "")
                                       for t in (listed.get("result") or {})
                                       .get("tools") or [])
                        res["status"] = "OK"
                        res["tool_count"] = len(names)
                        res["tool_names"] = (
                            names if include_tool_names
                            else "not returned; pass include_tool_names=true")
    except Exception as exc:
        res.setdefault("status", "PROBE_ERROR")
        res["detail"] = repr(exc)[:_MAX_DETAIL_CHARS]
    finally:
        tail, total, capped = _collect_stderr(err_q)
        res["stderr_tail"] = tail
        res["stderr_lines_total"] = total
        res["stderr_truncated"] = bool(capped or total > len(tail))
        res["root_cause"] = _root_cause(tail) if tail else None
        res["stderr_redacted"] = False
        try:
            proc.stdin.close()
        except OSError:
            pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            res["child_had_to_be_killed"] = True
        res["child_exit_code"] = proc.returncode

    res["elapsed_ms"] = int((time.time() - started) * 1000)
    res["handshake_completed"] = res.get("status") == "OK"
    return res


@mcp.tool()
def probe_mcp_server_handshakes(servers_json: str = "",
                                per_server_timeout_seconds: int = 30,
                                include_tool_names: bool = False) -> str:
    """Spawn every MCP server and complete a real stdio handshake with each.

    This is the tool for "a server shows as failed to start / Connection closed
    and I cannot see why". report_environment_capabilities cannot answer that: it
    checks pip packages and binaries via find_spec and shutil.which, and never
    imports a server's own module, so a server dying on a project-local import is
    reported there as all_tools_reachable:true. Here each server is launched the
    way the client launches it and driven through initialize -> initialized ->
    tools/list, so the verdict is what the client would observe and root_cause is
    the child's real traceback.

    Every server runs in a child process deliberately. Importing these modules
    executes module scope, and at least one reassigns sys.stdout there, so an
    in-process probe would let the thing under test mutate the process reporting
    on it. Children are terminated and reaped either way.

    status per server: OK, or why it failed -- MODULE_MISSING, SPAWN_FAILED,
    DIED_BEFORE_INITIALIZE (the classic: it crashed on import and closed stdout),
    INITIALIZE_TIMEOUT, INITIALIZE_REJECTED, STDIN_CLOSED_BEFORE_INITIALIZE,
    DIED_AFTER_INITIALIZE, TOOLS_LIST_TIMEOUT, TOOLS_LIST_REJECTED, PROBE_ERROR.
    Distinguishing a timeout from a closed stdout matters: one is a slow server,
    the other is a dead one, and they need different fixes.

    Costs one Python process per server, run 6 at a time; a full sweep of 18
    servers takes roughly 15-40 seconds, dominated by the ones importing numpy,
    sympy or pymupdf. Pass servers_json to probe a subset.

    Two limits worth knowing. Probing rag-tools may auto-start its configured
    llama-server, so this is not a purely read-only act on that one server. And a
    server that answers here is not the same as your editor session working: an
    MCP client caches a dead connection until it reloads, so OK here plus missing
    tools in the editor means reload the client, not re-fix the file.

    servers_json: JSON array of server names, e.g. '["rag-tools", "latex-tools"]'.
    Empty means all 18. Unknown names are reported, never silently dropped.
    include_tool_names returns every tool name; off by default because 18 servers
    x their full tool lists is a lot of context for a yes/no question.
    """
    targets = list(SERVER_NAMES)
    unknown = []
    if servers_json and servers_json.strip():
        try:
            requested = json.loads(servers_json)
        except ValueError as exc:
            return _error("servers_json is not valid JSON: %s" % exc)
        if (not isinstance(requested, list)
                or not all(isinstance(name, str) for name in requested)):
            return _error('servers_json must be a JSON array of names, '
                          'e.g. ["rag-tools"].')
        unknown = sorted(set(name for name in requested
                             if name not in SERVER_NAMES))
        wanted = set(requested)
        targets = [name for name in SERVER_NAMES if name in wanted]
        if not targets:
            return _error("no known server matched servers_json; known names: "
                          + ", ".join(SERVER_NAMES))

    try:
        timeout = int(per_server_timeout_seconds)
    except (TypeError, ValueError):
        timeout = 30
    timeout = max(2, min(timeout, 180))
    workers = min(6, len(targets))

    started = time.time()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(
            lambda name: _probe_one(name, timeout, include_tool_names),
            targets))

    dead = sorted(r["server"] for r in results if not r.get("handshake_completed"))
    by_status = {}
    for r in results:
        key = r.get("status", "UNKNOWN")
        by_status[key] = by_status.get(key, 0) + 1

    return json.dumps({
        # ok:true means the probe ran. A server being down is a finding, not a
        # failed call, so it must not arrive in the same envelope shape as a
        # refusal -- all_servers_answering carries the bad news instead.
        "ok": True,
        "all_servers_answering": not dead,
        "transport": "stdio",
        "protocol_version": _HANDSHAKE_PROTOCOL_VERSION,
        "probed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "per_server_timeout_seconds": timeout,
        "concurrency": workers,
        "elapsed_ms": int((time.time() - started) * 1000),
        "summary": {"probed": len(results),
                    "answering": len(results) - len(dead),
                    "not_answering": len(dead),
                    "by_status": by_status,
                    "total_tools_answered": sum(r.get("tool_count", 0)
                                                for r in results)},
        "servers_not_answering": dead or "NONE",
        "unknown_servers": unknown or "NONE",
        "servers": results,
        "note": (
            "OK here means the module starts and answers MCP on its own. It does "
            "not mean an already-open client connection recovered: clients cache "
            "the failed connection and need a reload. stderr is returned verbatim "
            "and is not redacted."
        ),
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "environment")
if __name__ == "__main__":
    mcp.run(transport="stdio")
