"""Shared contract for the verification gates.

Every gate is a standalone script: it prints its findings, prints one summary line
last, and exits 0 or 1. _verify_all.py runs them as child processes and takes the
last line as the verdict text, so a gate that crashes (exit != 0, no summary) reads
as a failure rather than as a pass with an empty message.

Two properties are deliberate:

  * A gate must be able to fail. Each scanner runs a detector self-test on synthetic
    source first and refuses to report on the real tree if its own detector did not
    fire, because a scan that matches nothing also prints a clean sheet.
  * Absence is reported, never treated as success. A missing input file is a failure
    naming the path, not an empty collection that trivially satisfies the check.
"""

import ast
import difflib
import io
import json
import os
import sys
import threading
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _workspace  # noqa: E402

# The authoritative server name -> module map. Three documents claim to agree with
# it (mcp_setup.txt's mcpServers block, master_tool_registry.json, and this list),
# and _check_setup_doc.py fails when any two disagree. Names use the hyphenated
# spelling the client sees; modules use the underscored spelling Python needs.
SERVER_MODULES = (
    ("research-tools", "research_tools.py"),
    ("latex-tools", "latex_tools.py"),
    ("symbolic-math", "symbolic_math.py"),
    ("data-analysis", "data_analysis.py"),
    ("spatial-math", "spatial_math.py"),
    ("graphics-assets", "graphics_assets.py"),
    ("xr-tools", "xr_tools.py"),
    ("neuroimaging", "neuroimaging.py"),
    ("imaging-archives", "imaging_archives.py"),
    ("environment", "environment.py"),
    ("verification", "verification.py"),
    ("code-insight", "code_insight.py"),
    ("structured-data", "structured_data.py"),
    ("paper-ingest", "paper_ingest.py"),
    ("math-bridge", "math_bridge.py"),
    ("game-physics", "game_physics.py"),
    ("content-safety", "content_safety.py"),
    ("rag-tools", "rag_tools.py"),
)

# Directories that are never project source: vendored, generated, or someone
# else's workspace. A scanner that walks these reports on things this project
# does not control, and a gate that reports on what it cannot fix is noise.
SKIP_DIRS = frozenset((
    ".git", "__pycache__", ".venv", "venv", "node_modules", "build", "dist",
    ".tox", ".pytest_cache", ".mypy_cache", "_scratch", "processed_research",
    "extracted_figures", "extracted_tables", "xnat_downloads", "loni_downloads",
    "latex_build", "rag_inbox", "rag_share",
))

SERVER_NAMES = tuple(name for name, _ in SERVER_MODULES)


def read_text(path: str) -> str:
    """Read a source or doc file as text, tolerating a UTF-8 BOM.

    utf-8-sig rather than utf-8 because Windows PowerShell's Set-Content -Encoding
    UTF8 writes a BOM, and a BOM at the head of a file makes ast.parse raise
    even though plain import accepts the same bytes. A gate that dies on a BOM
    reports a syntax error that is not there.
    """
    with io.open(path, "r", encoding="utf-8-sig", newline="") as fh:
        return fh.read()


def read_bytes(path: str) -> bytes:
    with io.open(path, "rb") as fh:
        return fh.read()


def load_json(path: str):
    return json.loads(read_text(path))


def server_sources():
    """(server, path) for every declared server module that exists on disk."""
    out = []
    for name, module in SERVER_MODULES:
        path = _workspace.join(module)
        if os.path.isfile(path):
            out.append((name, path))
    return out


# The guardrail layer registers its own levers with mcp.add_tool inside
# install(), so they are advertised by one server and defined in another module.
# Two gates need that fact: _check_registration_order.py must not read them as
# invented tools, and _check_no_silent_stubs.py must still resolve each one to a
# body rather than wave it through. One reader is shared on purpose, for the same
# reason near_miss is -- two implementations of "which tools does the guard
# register" drift apart, and then one gate forgives what the other reports.
GUARD_MODULE = "policy_guard.py"


def guard_names_from_source(source):
    """The META_TOOLS labels in a policy_guard source. Parsed, never imported.

    Returns [] for an unrecognised shape rather than guessing, so a reader that
    cannot parse reports the tools as unexplained instead of quietly allowing
    whatever the registry happens to claim.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    names = []
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "META_TOOLS"
                   for t in node.targets):
            continue
        for element in getattr(node.value, "elts", []):
            if isinstance(element, ast.Tuple) and len(element.elts) >= 2:
                label = element.elts[-1]
                if isinstance(label, ast.Constant) and isinstance(label.value,
                                                                  str):
                    names.append(label.value)
    return names


def guard_tool_names():
    """The tool names policy_guard registers itself, read from its source."""
    path = _workspace.join(GUARD_MODULE)
    if not os.path.isfile(path):
        return []
    with io.open(path, encoding="utf-8-sig", errors="replace") as handle:
        return guard_names_from_source(handle.read())


def python_files(root: str = None, skip_project_test: bool = False):
    """Every project .py file, skipping vendored and generated trees.

    _scratch/ is excluded by design: it holds throwaway repros whose hygiene is not
    a claim about the shipped servers. mcp_project_test/ is included by default,
    because it calls these servers and rots the same way the servers do.
    """
    root = root or _workspace.repo()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not d.startswith("."))
        if skip_project_test and os.path.basename(dirpath) == "mcp_project_test":
            continue
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def rel(path: str) -> str:
    try:
        return os.path.relpath(path, _workspace.repo())
    except ValueError:
        return path


def near_miss(token: str, known, cutoff: float = 0.86):
    """The best near-match of `token` among `known`, or None.

    One detector is shared by _check_rules.py and _check_skills.py on purpose. Two
    implementations of "is this a real tool name" drift apart, and then a document
    passes one gate and fails the other for a reason nobody can explain.
    """
    token_l = token.lower()
    if token_l in known:
        return None
    if len(token_l) < 12:
        # Short identifiers collide with ordinary prose. Real tool names here are
        # long and distinctive; anything under 12 characters that is not an exact
        # match is far likelier to be a response field in a sample payload than a
        # typo of a tool, and flagging it trains readers to ignore this gate.
        return None
    best = difflib.get_close_matches(token_l, list(known), n=1, cutoff=cutoff)
    return best[0] if best else None


def selftest_near_miss() -> str:
    """Prove the detector fires, before trusting it on the real documents.

    A detector that silently matches nothing makes every document look correct.
    This is the smallest control that separates "no typos" from "no detector".
    """
    known = {"build_stereoscopic_eye_projection_matrices",
             "calculate_functional_connectome_topology",
             "extract_paper_text_anchored"}
    typo = "build_stereoscopic_eye_projection_matricex"
    caught = near_miss(typo, known)
    if caught != "build_stereoscopic_eye_projection_matrices":
        raise AssertionError("detector failed to flag %r (got %r)"
                             % (typo, caught))
    if near_miss("quayshoemdoij", known) is not None:
        raise AssertionError("detector flagged an unrelated token")
    if near_miss("extract_paper_text_anchored", known) is not None:
        raise AssertionError("detector flagged an exact match")
    return ("flagged synthetic typo %r as near %r; ignored unrelated token"
            % (typo, caught))


class Gate:
    """Collects findings and renders the one-line verdict _verify_all.py records."""

    def __init__(self, name: str):
        self.name = name
        self.failures = []
        self.notes = []
        self.selftest = ""
        self._summary = None

    def run_selftest(self, fn) -> str:
        """Run a detector control and stop the gate if it does not fire.

        Reporting a clean tree on the strength of a detector that matches nothing is
        the worst outcome available: a pass that means the opposite of what it says.
        Refusing to report is the honest failure, so that is what happens here.

        Stopping means STOPPING. This used to print the failure and return, and the
        caller -- having been told its detector is broken -- carried on and scanned the
        real tree with that broken detector, then printed its own verdict after the
        failure line. A gate that cannot fail cannot be trusted to pass.
        """
        try:
            self.selftest = fn()
        except Exception as exc:  # noqa: BLE001 - a broken control must be loud
            self.fail("detector self-test failed: %s: %s"
                      % (type(exc).__name__, exc))
            raise SystemExit(self.emit())
        return self.selftest

    def abort(self, msg: str) -> None:
        """Fail and stop. Used when continuing would report on nothing.

        Raises SystemExit rather than returning, so "abort" means the caller does not
        continue with the half-populated state that motivated aborting in the first
        place. SystemExit derives from BaseException, so a gate that wraps its body in
        `except Exception` cannot swallow it back into a printed-and-continued.
        """
        self.fail(msg)
        raise SystemExit(self.emit())

    def fail(self, msg: str) -> None:
        self.failures.append(msg)

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    def summary(self, text: str) -> None:
        self._summary = text

    @property
    def ok(self) -> bool:
        return not self.failures

    def emit(self) -> int:
        """Print findings then summary; return the process exit code.

        The summary goes last: _verify_all.py reads the final line as the verdict,
        so anything printed after it would be mistaken for the summary.
        """
        if self.selftest:
            print("detector self-test passed: %s" % self.selftest)
        for note in self.notes:
            print("note: %s" % note)
        for failure in self.failures[:40]:
            print("FAIL: %s" % failure)
        if len(self.failures) > 40:
            print("FAIL: ... and %d more" % (len(self.failures) - 40))
        if self.ok:
            print(self._summary or "passed")
            return 0
        print("%d check(s) failed" % len(self.failures))
        return 1


def main_gate(name: str) -> Gate:
    return Gate(name)


class TornRecordError(Exception):
    """A COMPLETE JSONL line that will not parse.

    Distinct from a line that has not finished being written. The first is damage
    and must stop the gate; the second is normal and must be waited out. Treating
    them alike is how a gate loses the one measurement it exists to take and then
    reports a pass.
    """


_LOG_LOCKS = {}
_LOG_LOCKS_GUARD = threading.Lock()

# Four hex, drawn once per process. rag_tools.py already records why pid alone is
# not a uniqueness claim: pids get reused. It is drawn once rather than per call
# so the mapping stays a function -- asking for the same log name twice must return
# the same path, or a caller would write to one file and read another.
_RUN_NONCE = uuid.uuid4().hex[:4]


def _log_lock(path: str) -> threading.Lock:
    """One lock per resolved path, shared by every thread in this process."""
    key = os.path.normcase(os.path.abspath(path))
    with _LOG_LOCKS_GUARD:
        lock = _LOG_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _LOG_LOCKS[key] = lock
        return lock


def scratch_log_path(name: str) -> str:
    """A scratch JSONL path scoped to this process run.

    _workspace.report_path() hands out a FIXED path, and two processes running the
    same gate -- the suite plus a standalone run of one gate, which is exactly what
    a debugging session does -- appended to one file and deleted each other's
    records mid-read. That is how _cap_test.py came to report a JSON error naming a
    byte count from a body another run had asked for.

    Pid plus four hex, not pid alone, and the reason is rag_tools.py's own comment
    on shard names: pids get reused. A recycled pid finding a log a crashed run left
    behind would have _wait_for match a record this run never produced -- a false
    pass on a stale measurement, which is worse than the crash this replaced.
    """
    if os.sep in name or (os.altsep and os.altsep in name):
        raise ValueError("scratch_log_path takes a bare file name, got %r" % name)
    _workspace.ensure(_workspace.scratch_dir())
    base, ext = os.path.splitext(name)
    return _workspace.report_path("%s.%d-%s%s"
                                  % (base, os.getpid(), _RUN_NONCE,
                                     ext or ".jsonl"))


def append_record(path: str, record) -> None:
    """Append one record as one whole line, serialised against every other writer.

    Three stand-in HTTP servers record what they sent by appending from handler
    threads to a file the test reads back. The original did
    `open(path, "a", encoding="utf-8").write(json.dumps(...) + "\\n")` with no
    lock, so two handler threads finishing at the same moment could interleave and
    leave a line beginning mid-record. The reader then raised, the traceback
    escaped the gate, and the suite reported a failure with no finding in it.

    Binary mode matters as much as the lock: text mode translates \\n to \\r\\n on
    Windows, putting a second transformation between the bytes written and the
    bytes parsed -- a translation the reader survived by accident, not by design.
    """
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    with _log_lock(path):
        with open(path, "ab") as handle:
            handle.write(line)


def read_records(path: str) -> list:
    """Every COMPLETE record in a scratch log.

    A trailing fragment with no newline is a write still in flight: it is left
    alone, and the caller's poll loop sees it on the next pass. A complete line
    that will not parse raises TornRecordError instead of being skipped. Skipping
    is right for content_safety.py's ledger lookup, where a torn line costs one
    lookup; it is wrong here, where a torn line silently deletes the measurement
    and the gate prints a clean sheet over the gap.
    """
    if not os.path.isfile(path):
        return []
    with _log_lock(path):
        with open(path, "rb") as handle:
            blob = handle.read()
    complete, _sep, trailing = blob.rpartition(b"\n")
    out = []
    for index, raw in enumerate(complete.split(b"\n"), start=1):
        if not raw.strip():
            continue
        try:
            out.append(json.loads(raw.decode("utf-8")))
        except (UnicodeDecodeError, ValueError) as exc:
            raise TornRecordError(
                "record %d of %s is not valid JSON: %s; raw=%r; the unterminated "
                "tail at end-of-file was %r"
                % (index, os.path.basename(path), exc, raw[:160],
                   trailing[:80])) from exc
    return out


def pending_tail(path: str) -> bytes:
    """The unterminated fragment at end-of-file, if any. For diagnostics only."""
    if not os.path.isfile(path):
        return b""
    with _log_lock(path):
        with open(path, "rb") as handle:
            blob = handle.read()
    return blob[blob.rfind(b"\n") + 1:]


def wait_for_record(path: str, needle: str, timeout: float = 10.0,
                    key: str = "path"):
    """The first record whose `key` equals `needle`, or None.

    Servers record on their way out of do_GET, which can lag the client's return,
    so polling is the contract. TornRecordError propagates: a corrupt record is
    not a reason to keep polling for ten more seconds.
    """
    deadline = time.time() + timeout
    while True:
        for record in read_records(path):
            if record.get(key) == needle:
                return record
        if time.time() >= deadline:
            return None
        time.sleep(0.05)


def remove_log(path: str, timeout: float = 2.0):
    """Delete a scratch log, waiting out a writer that still holds it.

    Returns None on success, or the reason it could not be removed. Windows
    refuses to remove a file another thread has open for append, and these handler
    threads are daemon threads that outlive srv.shutdown(). The old code called a
    bare os.remove, which raised, or wrapped it in `except OSError: pass`, which
    hid it -- both worse than returning the reason and letting the gate say so.
    """
    deadline = time.time() + timeout
    reason = None
    while True:
        if not os.path.isfile(path):
            return None
        try:
            os.remove(path)
            return None
        except OSError as exc:
            reason = "%s: %s" % (type(exc).__name__, exc)
        if time.time() >= deadline:
            return reason
        time.sleep(0.05)


def selftest_jsonl_log() -> str:
    """Prove the side-channel contract before any gate trusts a record it reads.

    Four claims, each checked rather than assumed: records round-trip; an
    unterminated tail is tolerated rather than fatal; a COMPLETE line that will not
    parse is fatal rather than skipped; and concurrent writers do not interleave.
    The middle two are the pair that matters -- a reader that survives both by the
    same code path is not being tolerant, it is swallowing damage.
    """
    path = scratch_log_path("_gate_lib_jsonl_selftest")
    remove_log(path)
    threads = []
    try:
        append_record(path, {"path": "/one", "sent": 1})
        append_record(path, {"path": "/two", "sent": 2})
        got = read_records(path)
        if [r["path"] for r in got] != ["/one", "/two"]:
            raise AssertionError("round-trip lost or reordered records: %r" % got)

        # A write caught mid-flight must not parse, and must not raise either.
        # The fragment has to be a valid record once finished, or "it did not
        # parse" would be about the fixture rather than about the framing.
        with _log_lock(path):
            with open(path, "ab") as handle:
                handle.write(b'{"path": "/unfinished", "sent": 7')
        if len(read_records(path)) != 2:
            raise AssertionError("the unterminated tail was read as a record")
        if b"/unfinished" not in pending_tail(path):
            raise AssertionError("pending_tail did not report the in-flight "
                                 "fragment, so a timeout could not name it")

        # The same bytes, once terminated, are a record like any other.
        with _log_lock(path):
            with open(path, "ab") as handle:
                handle.write(b"}\n")
        if len(read_records(path)) != 3:
            raise AssertionError("the completed line was never read")
        with _log_lock(path):
            with open(path, "ab") as handle:
                handle.write(b'{"path": 8388608, "sent"\n')
        try:
            read_records(path)
        except TornRecordError:
            pass
        else:
            raise AssertionError("a complete but corrupt line was accepted; a "
                                 "reader that skips it reports a pass over a "
                                 "missing measurement")

        # And the property the lock exists for: many writers, no interleaving.
        remove_log(path)
        workers, per_worker = 6, 60

        def writer(worker_id):
            for n in range(per_worker):
                append_record(path, {"path": "/w%d/%d" % (worker_id, n),
                                     "sent": n, "total": per_worker,
                                     "pad": "x" * 96})

        threads = [threading.Thread(target=writer, args=(i,))
                   for i in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        threads = []
        got = read_records(path)
        if len(got) != workers * per_worker:
            raise AssertionError("%d of %d concurrent records survived; a short "
                                 "count here means writers interleaved, which is "
                                 "the exact defect this module exists to remove"
                                 % (len(got), workers * per_worker))
        if scratch_log_path("x.jsonl") == _workspace.report_path("x.jsonl"):
            raise AssertionError("scratch_log_path is not process-scoped, so two "
                                 "concurrent runs still share one log")
        if scratch_log_path("x.jsonl") != scratch_log_path("x.jsonl"):
            raise AssertionError("scratch_log_path is not a function: asking twice "
                                 "for one log name returned two different files, "
                                 "so a writer and its reader would never meet")
        return ("%d records round-tripped; an in-flight tail was ignored while a "
                "complete corrupt line raised TornRecordError; %d threads x %d "
                "appends came back with no interleaving; logs are scoped to "
                "pid %d nonce %s"
                % (2, workers, per_worker, os.getpid(), _RUN_NONCE))
    finally:
        for thread in threads:
            thread.join()
        remove_log(path)


def comments_in(source: str) -> dict:
    """line number -> comment text.

    Comments are invisible to ast.parse, and several gates need them: an exemption
    or a justification lives in a comment, so a scanner that reads only syntax
    cannot see the reason it is meant to require. tokenize is the only reliable way
    to get them with their positions.
    """
    import io
    import tokenize
    out = {}
    try:
        reader = io.StringIO(source).readline
        for tok in tokenize.generate_tokens(reader):
            if tok.type == tokenize.COMMENT:
                out[tok.start[0]] = tok.string
    except (tokenize.TokenError, IndentationError, SyntaxError):
        # A file that will not tokenize is reported by the parse-based gates;
        # returning what was collected so far keeps this from being a second,
        # louder copy of the same syntax error.
        pass
    return out

