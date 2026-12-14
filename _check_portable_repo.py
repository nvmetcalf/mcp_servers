r"""Fail if anything published by this repo names a particular machine.

Why this is a gate and not a habit
----------------------------------
Every absolute path in a tracked file was once someone's correct path. The
registration block held one checkout's drive letter for months while a script
existed to paper over it, and the cost landed on the next machine: eighteen servers
"failed to start", with nothing in the client saying the path was the problem. A
rule that lives only in prose gets re-broken by the next person who does the
obvious thing, so the obvious thing is what this checks.

What counts as naming a machine
-------------------------------
  * this checkout's directory, in either slash style;
  * this account's home directory or user name;
  * this host's name;
  * a UNC path whose first component is not a documented placeholder
    (`\\server\share` describes a shape; a named host names somebody's box);
  * in a tracked JSON config only: a private IPv4 literal, which is one LAN.

What it reads
-------------
The content at HEAD, not the working copy. The claim is about what is PUBLISHED,
and a live rag_config.json legitimately holds this machine's endpoints -- failing
the suite for a local config edit would train everyone to ignore the gate. Files
whose working copy differs from HEAD are read from HEAD and named in a note, so a
local edit that would leak stays visible without being punished.

The index is read as well. HEAD is one commit too late to be the only check: the
push does not run the suite, so a locator that reaches the index has to be refused
there. Staged blobs are scanned from the index rather than the working file, so an
edit made after `git add` is not mistaken for what is staged.

Without git it falls back to the working tree and says so in the summary, because
"clean" and "clean, but only the working tree could be read" are different claims.
"""
import getpass
import os
import re
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

ROOT = _workspace.repo()

# First component of a UNC path that describes a shape rather than a box. A doc
# that writes ``\\server\share`` is explaining a redirect; one that names a host is
# naming somebody's machine, and that is what must not ship.
PLACEHOLDER_HOSTS = {"server", "fileserver", "files", "filesrv", "host", "share",
                     "shared", "nas", "box", "example", "example.com",
                     "example.test", "localhost", "smb", "net"}

# A UNC path, and only one. Three structural requirements keep maths and escaped
# separators from being read as shares, because every one of these has produced a
# false positive on this repo's own files:
#   * the two leading separators must START a token. Inside "C:\\_scratch" or
#     "<repo>\\_scratch" they are one escaped separator, not a share root;
#   * the host starts with a letter and is at least two characters, so Python's
#     "\\r\\n", the device root "\\." and phone-shaped "123\\45" are not hosts;
#   * a separator after the host is required and must be followed by a share name,
#     so "\\frac{a}{b}" and an escaped "\ufeffid" are not paths.
# Forward slashes are deliberately absent: "//" is what every URL contains.
UNC = re.compile(r"(?:^|(?<=[\"'`(=])|(?<=\s))"
                 r"\\\\(?P<host>[A-Za-z][A-Za-z0-9._-]{1,62})"
                 r"\\(?P<share>[A-Za-z0-9_$][A-Za-z0-9_$ .\-]*)")

# ``\\frac`` and a named share are the same shape: two separators, a word, a
# separator. Nothing lexical tells them apart, so the TeX command names this tree
# actually contains are listed here. The failure mode is a NEW macro reading as a
# share and getting added -- a false positive someone sees, not a locator that
# hides.
TEX_MACROS = {
    "alpha", "approx", "arcsin", "arctan", "bar", "begin", "beta", "binom",
    "bmatrix",
    "boldsymbol", "brace", "brack", "cap", "cdot", "cdots", "chi", "circ",
    "cline", "cos", "cosh", "cot", "cup", "dfrac", "deg", "delta", "det", "dim",
    "div", "dot", "ddot", "ell", "end", "epsilon", "equiv", "eta", "exists",
    "exp", "forall", "frac", "gamma", "gcd", "ge", "geq", "hat", "hline", "iff",
    "in", "infty", "int", "iota", "kappa", "lambda", "land", "langle", "le",
    "leq", "left", "lim", "ll", "ln", "log", "lor", "mathbb", "mathbf",
    "mathcal", "mathit", "mathrm", "matrix", "max", "middle", "min", "mp",
    "mu", "nabla", "ne", "neg", "neq", "notin", "nu", "odot", "oint", "omega",
    "operatorname", "oplus", "otimes", "overset", "overline", "partial", "phi",
    "pi", "pm", "pmatrix", "prod", "propto", "psi", "quad", "qquad", "rangle",
    "rho", "right", "rightarrow", "rm", "sec", "sigma", "sim", "sin", "sinh",
    "sqrt", "stackrel", "substack", "sum", "supset", "tan", "tanh", "tau",
    "text", "textrm", "tfrac", "theta", "tilde", "times", "to", "underline",
    "underset", "upsilon", "varepsilon", "varphi", "vartheta", "vec", "vdash",
    "xi", "zeta",
}
PRIVATE_V4 = re.compile(
    r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")

SKIP_DIRS = {".git", "_scratch", "venv", ".venv", "env", "__pycache__",
             "node_modules", "rag_store", "rag_inbox", "research_pdfs",
             "processed_research", "extracted_figures", "extracted_tables",
             "sentence_transform_model", "models", ".idea", ".vscode", ".tox"}
SKIP_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".pdf",
               ".gguf", ".sqlite3", ".zip", ".gz", ".tar", ".exe", ".dll", ".pyc")

def machine_facts():
    """(root, home, user, host), lower-cased, forward-slashed where relevant.

    These are compared, never printed: the report says how many facts it checked
    against, not what they are.
    """
    root = ROOT.replace("\\", "/").rstrip("/").lower()
    home = os.path.expanduser("~").replace("\\", "/").rstrip("/").lower()
    try:
        user = getpass.getuser()
    except OSError as exc:  # no pwd database in some images; the env is the fallback
        print("getpass.getuser failed (%s); using the environment" % exc)
        user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    return root, home, user.strip().lower(), (socket.gethostname() or "").lower()


def _word(fact):
    """A fact as a boundary-matched pattern, so 'mark' cannot hide in 'markdown'."""
    return r"(?<![a-z0-9_.-])%s(?![a-z0-9_.-])" % re.escape(fact)


def scan_text(text, path, facts):
    """[(lineno, kind, detail)] for one file's content."""
    root, home, user, host = facts
    is_json = path.lower().endswith(".json")
    user_re = re.compile(_word(user)) if len(user) >= 3 else None
    host_re = re.compile(_word(host)) if len(host) >= 4 else None
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        # Both slash styles, and the doubled backslashes of raw JSON, collapse to
        # one spelling here -- otherwise the backslash and forward-slash spellings
        # of one path are two different strings to the scanner, and one of them
        # walks past the check.
        flat = line.lower().replace("\\\\", "/").replace("\\", "/")
        if root and root in flat:
            found.append((number, "repo root", "names this checkout's directory"))
        if home and len(home) > 4 and home in flat:
            found.append((number, "home directory", "names this account's home"))
        if user_re and user_re.search(flat):
            found.append((number, "user name", "names this account"))
        if host_re and host_re.search(flat):
            found.append((number, "host name", "names this machine"))
        for match in UNC.finditer(line):
            host = match.group("host").lower()
            if host in PLACEHOLDER_HOSTS or host in TEX_MACROS:
                continue
            found.append((number, "UNC share",
                          "names a host (%s\\...), not a placeholder share" % host))
        if is_json and PRIVATE_V4.search(line):
            found.append((number, "LAN address",
                          "a private IPv4 literal in a shipped config"))
    return found


def selftest() -> str:
    """Each rule must fire on a planted locator and spare the lookalikes."""
    root, _home, _user, _host = machine_facts()
    slash = chr(92)
    # Built rather than written out: a literal UNC in this file's own source would
    # be flagged by the rule it demonstrates, and a gate that fails on itself gets
    # switched off rather than fixed.
    planted_unc = 'share = "%s%s%sPublic"' % (slash * 2, "plantedhost", slash)
    planted_share = 'share = "%s%s%sPublic"' % (slash * 2, "blackbox", slash)
    # Assembled rather than written out, for the reason above and one reason more.
    # The private-IPv4 rule fires only on .json (see is_json in scan_text), so a
    # literal IPv4 in THIS .py is exempt from the very rule it demonstrates -- and
    # that exemption is how a real host on the author's own LAN got published in a
    # gate fixture, in a file whose whole job is to stop exactly that. Any RFC1918
    # address keeps the self-test valid, because PRIVATE_V4 matches
    # 192.168/10.x/172.16-31; this one is documentation space and belongs to
    # nobody. Do not replace it with the address of a machine you are using.
    planted_ip = '{"base_url": "http://%s.%s.%s.%s:8081"}' % (
        "192", "168", "122", "1")
    planted = [
        ("backslash root", 'x = r"%s%s_scratch"'
         % (root.replace("/", slash), slash), "repo root"),
        ("forward root", '"args": ["%s/research_tools.py"]' % root, "repo root"),
        ("json-escaped root", '"root": "%s%s_scratch"'
         % (root.replace("/", slash * 2), slash), "repo root"),
        ("named UNC host", planted_unc, "UNC share"),
        ("second named host", planted_share, "UNC share"),
        ("private IPv4 in config", planted_ip, "LAN address"),
    ]
    for label, text, want in planted:
        name = "probe.json" if want == "LAN address" else "probe.py"
        kinds = [kind for _n, kind, _d in scan_text(text, name, machine_facts())]
        if want not in kinds:
            raise AssertionError("the %s locator went undetected (got %r)"
                                 % (label, kinds))

    spared = [
        ("URL scheme", 'url = "https://example.com/a/b"'),
        ("LaTeX macro", r"\begin{pmatrix} \left( x \right) \end{pmatrix}"),
        ("double-backslash LaTeX", r"y = \\frac{dy}{dx} \\sum_i x_i \\sin t"),
        ("LaTeX before an escape", "convert \\frac\\ncannot be recovered"),
        ("escaped newline", 'text = "line one\\nline two"'),
        ("device root", 'if text.startswith("%s%s?%s"):' % (slash, slash, slash)),
        ("spaced phone digits", '"123%s45%s6789 copied out"' % (slash, slash)),
        ("escaped drive separator", '"path": "C:%s_scratch%ssmoke"'
         % (slash * 2, slash * 2)),
        ("escaped repo placeholder", '"archive_path": "<repo>%s_scratch%sdemo.zip"'
         % (slash * 2, slash * 2)),
        ("escaped join", '"path": "<repo>%s_workspace.py"' % (slash * 2,)),
        ("BOM in a column name", 'turns it into \\"\\ufeffid\\"'),
        ("placeholder share", r'share = "%sserver%sshare%sprojects"'
         % (slash * 2, slash, slash)),
        ("generic example path", r'"command": "C:/Users/<you>/python.exe"'),
        ("relative entry point", '"args": ["research_tools.py"]'),
        ("RFC1918 in a test", 'BLOCKED = ["127.0.0.1", "10.0.0.1"]'),
    ]
    for label, text in spared:
        hits = scan_text(text, "probe.py", machine_facts())
        if hits:
            raise AssertionError("clean content was flagged (%s): %r"
                                 % (label, hits))
    # The LAN rule is scoped to configs on purpose: the security tests legitimately
    # carry RFC1918 literals as the addresses they expect a guard to refuse.
    if scan_text('note = "10.0.0.1 is private"', "probe.py", machine_facts()):
        raise AssertionError("the LAN rule escaped JSON configs")
    return ("flagged this checkout's root in three slash spellings, a named UNC "
            "host and a private IPv4 in a config; spared a URL, a LaTeX macro, a "
            "placeholder share, a generic example path, a relative entry point and "
            "the RFC1918 literals a security test has to contain")


def _git(*args):
    """git output as text, or None when git cannot answer (not a repo, no git)."""
    proc = subprocess.run(["git", "-C", ROOT] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=180)
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", "replace")


def tracked_files():
    """(mode, [relpath], {relpath locally modified}) -- git when it is available."""
    listing = _git("ls-files", "-z")
    if listing is None:
        return "working tree; git unavailable", _walk(), set()
    changed = _git("diff", "--name-only", "HEAD") or ""
    modified = {p for p in changed.splitlines() if p}
    # `git diff` cannot see a skip-worktree or assume-unchanged file: git has been
    # told to believe the worktree matches the index, so a live config carrying a
    # real LAN address reports as UNMODIFIED. This function is what decides whether
    # a file is judged from HEAD or from disk, so such a file fell through to disk
    # and got flagged for locators that exist only on this machine and nothing
    # publishes. They are precisely "tracked but locally edited", which is the case
    # `modified` already exists to handle, so they join it and are judged from HEAD.
    # Published content stays covered either way: HEAD is still scanned, and the
    # index is checked separately by staged_changes(), which skip-worktree does not
    # blind, because `git diff --cached` compares blobs, not the worktree.
    verbose = _git("ls-files", "-v")
    if verbose:
        for line in verbose.splitlines():
            if len(line) < 3 or line[1] != " ":
                continue
            flag, path = line[0], line[2:]
            # 'S' is skip-worktree; a lowercase letter is assume-unchanged. 'H' is
            # an ordinary tracked file and must stay out of this set, or every file
            # would be read from HEAD and a staged edit would go unjudged.
            if flag == "S" or flag.islower():
                modified.add(path)
    return "HEAD at commit time", [p for p in listing.split("\0") if p], modified


def _walk():
    """Fallback when there is no git: everything in the tree but the ignored dirs."""
    out = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            out.append(os.path.relpath(full, ROOT).replace("\\", "/"))
    return out


def staged_changes():
    """Paths whose INDEX content differs from HEAD -- what a commit would publish.

    HEAD alone is one commit too late: a locator staged five minutes ago is not in
    HEAD yet, and the push that carries it does not run the suite. Reading the index
    moves the refusal to before the commit, which is the only point where it is
    cheap. A path listed here is scanned from the index blob, not the working file,
    so an edit made after `git add` cannot be mistaken for what is staged.
    """
    listing = _git("diff", "--cached", "--name-only", "-z", "HEAD")
    if listing is None:
        return set()
    return {p for p in listing.split("\0") if p}


def staged_content(relpath):
    """The bytes a commit would write for one path, or None if it stages a delete."""
    if relpath.lower().endswith(SKIP_SUFFIX):
        return None
    return _git("show", ":%s" % relpath)


def content_of(relpath, mode, modified):
    """The published content of one tracked file, or None if it is not text."""
    if relpath.lower().endswith(SKIP_SUFFIX):
        return None
    if mode.startswith("HEAD") and relpath in modified:
        return _git("show", "HEAD:%s" % relpath)
    path = os.path.join(ROOT, relpath.replace("/", os.sep))
    if not os.path.isfile(path):
        return None
    try:
        return gl.read_text(path)
    except (OSError, UnicodeDecodeError):
        # Binary, or a file git lists but does not hold as text. Counted as
        # skipped rather than silently clean, and the count is in the summary.
        return None


def main() -> int:
    gate = gl.Gate("_check_portable_repo.py")
    gate.run_selftest(selftest)

    facts = machine_facts()
    mode, paths, modified = tracked_files()
    if not paths:
        gate.abort("no files listed; refusing to certify an empty listing as clean")
    if "--working-tree" in sys.argv:
        # For checking a fix before committing it: the default reads HEAD, which by
        # definition still holds the locator you are trying to remove. Say which
        # content was judged, because "clean" means different things in each mode.
        mode, modified = "working tree, as asked", set()

    scanned = unreadable = flagged = 0
    for relpath in paths:
        text = content_of(relpath, mode, modified)
        if text is None:
            unreadable += 1
            continue
        scanned += 1
        for number, kind, detail in scan_text(text, relpath, facts):
            flagged += 1
            gate.fail("%s:%d %s -- %s. Nothing published may name a machine: hold "
                      "the path relative to the repo root and let the generator "
                      "render the absolute one, or move the value into a "
                      "per-machine file that is not tracked"
                      % (relpath, number, kind, detail))

    if modified:
        names = sorted(modified)
        gate.note("%d tracked file(s) carry uncommitted local edits; their content "
                  "was read from HEAD, so a locator that exists only in a local "
                  "edit is deliberately not reported here: %s"
                  % (len(names), ", ".join(names[:6])
                     + (" ..." if len(names) > 6 else "")))

    # Staged content is the one thing between here and published. A locator in the
    # index is reported even though HEAD is clean, because the commit has not
    # happened yet and this is the last cheap place to stop it.
    staged_hits = 0
    for relpath in sorted(staged_changes()):
        text = staged_content(relpath)
        if text is None:
            continue
        for number, kind, detail in scan_text(text, relpath, facts):
            staged_hits += 1
            gate.fail("STAGED %s:%d %s -- %s. A commit from this index would publish "
                      "it. Unstage the file (git restore --staged %s) or move the "
                      "value into a per-machine file that is not tracked"
                      % (relpath, number, kind, detail, relpath))
    if staged_hits:
        return gate.emit()

    if flagged:
        return gate.emit()
    gate.summary("%d tracked files scanned (%s content): no machine locator. "
                 "Compared against 4 machine facts (root, home, user, host), which "
                 "are not printed here; %d file(s) skipped as binary or generated "
                 "payload; the index was checked too, so nothing is staged for commit "
                 "that HEAD does not already carry"
                 % (scanned, mode, unreadable))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

