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

import difflib
import io
import json
import os
import sys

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

