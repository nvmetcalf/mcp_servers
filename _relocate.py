"""Repoint the registration block and rag config at THIS checkout.

The MCP settings block stores absolute paths, because that is what a client
needs in order to launch a server. That makes the repo non-portable by
construction: clone it somewhere else and every server entry points at a
directory that does not exist, which the client reports as a server that
"failed to start" with no hint that the path is the whole problem.

    python _relocate.py            rewrite in place, then regenerate settings
    python _relocate.py --check    report what is wrong, write nothing

The old root is *discovered*, not assumed: it is the directory the block's own
entry points currently claim. So this is idempotent, and it works no matter how
many times the repo has moved.

It replaces a path segment, never a bare token. "cline_mcp" appears as a FILE
NAME (cline_mcp_settings.json) in several modules, and rewriting that would
rename the artifact the gates read.
"""
import io
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DOC = os.path.join(HERE, "mcp_setup.txt")
SETTINGS = os.path.join(HERE, "cline_mcp_settings.json")
GENERATOR = os.path.join(HERE, "_generate_settings.py")

# Files that hold a location. Note what is absent: the *.py modules, which
# derive their own paths from __file__ and must not be touched, and the
# open-webui shell script, whose /mnt/... WSL mount prefix cannot be derived
# from a Windows drive letter and is edited by hand.
TARGETS = ["mcp_setup.txt", "rag_config.json", "cline_mcp_settings.json",
           "cline_mcp_settings_open-webui.json"]

# A quoted absolute path to one of the server modules, in either slash style.
ENTRY = re.compile(r'"([A-Za-z]:[\\/][^"]+?\.py)"')

# Broader, for the portability check only: any quoted path to a .py, including
# POSIX mount forms such as /mnt/Public/Projects/.../research_tools.py.
ANY_ENTRY = re.compile(r'"([^"]+?\.py)"')


def normalise(path):
    return path.replace("\\\\", "\\").replace("\\", "/")


def outside_entries(text, want):
    """How many quoted server paths are NOT under this checkout.

    A nonzero answer means the file still points somewhere this script cannot
    reach. The open-webui variant spells the same drive as a WSL mount point,
    and no drive letter maps to that reliably, so it has to be edited by hand.
    """
    target = want.rstrip("/").lower()
    count = 0
    for raw in ANY_ENTRY.findall(text):
        parent = normalise(raw).rstrip("/").lower().rsplit("/", 1)[0]
        if parent and parent != target:
            count += 1
    return count


def discover_root():
    """The directory the settings block currently claims its servers live in."""
    if not os.path.isfile(DOC):
        return None
    text = io.open(DOC, encoding="utf-8").read()
    counts = {}
    for raw in ENTRY.findall(text):
        norm = raw.replace("\\\\", "\\").replace("\\", "/")
        parent = norm.rsplit("/", 1)[0]
        counts[parent] = counts.get(parent, 0) + 1
    if not counts:
        return None
    return max(counts.items(), key=lambda kv: kv[1])[0]


def as_spelling(path, style):
    """Render `path` in the slash style one of the config files uses."""
    forward = path.replace("\\", "/")
    if style == "forward":
        return forward
    if style == "json":
        # JSON string values escape the separator.
        return forward.replace("/", "\\\\")
    return forward.replace("/", "\\")


def relocate(check_only):
    old = discover_root()
    want = HERE.replace("\\", "/")
    print("this checkout : %s" % want)
    print("block claims  : %s" % (old or "<no server paths found>"))
    if old is None:
        print("cannot relocate: mcp_setup.txt has no absolute entry points")
        return 1
    if old.rstrip("/").lower() == want.rstrip("/").lower():
        print("already pointing here; nothing to do")
        return 0

    total = 0
    warnings = []
    for name in TARGETS:
        path = os.path.join(HERE, name)
        if not os.path.isfile(path):
            print("  skip (absent)  %s" % name)
            continue
        text = io.open(path, encoding="utf-8").read()
        hits = 0
        for style in ("forward", "json", "back"):
            src = as_spelling(old, style)
            dst = as_spelling(want, style)
            if src and src != dst and src in text:
                hits += text.count(src)
                text = text.replace(src, dst)
        # Anything still naming a server outside this checkout is a reference
        # this script cannot fix. Reporting "unchanged" would read as "already
        # portable" when the file in fact still points somewhere else.
        outside = outside_entries(text, want)
        if outside:
            warnings.append(name)
            print("  HAND-EDIT      %-40s (%d server path(s) outside this "
                  "checkout)" % (name, outside))
        if not hits:
            if not outside:
                print("  unchanged      %s" % name)
            continue
        total += hits
        if check_only:
            print("  STALE          %-40s (%d path(s))" % (name, hits))
            continue
        io.open(path, "w", encoding="utf-8", newline="").write(text)
        print("  rewritten      %-40s (%d path(s))" % (name, hits))

    if check_only:
        if total:
            print("DRIFT: %d path(s) point elsewhere. Run python _relocate.py"
                  % total)
            return 1
        return 0

    if total:
        proc = subprocess.run([sys.executable, GENERATOR], cwd=HERE,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=120)
        print(proc.stdout.decode("utf-8", "replace").rstrip())
        if proc.returncode != 0:
            print("_generate_settings.py failed; the block may be malformed")
            return 1
    if warnings:
        print("\nStill not portable: %s reference server paths outside this "
              "checkout, spelled with a prefix that cannot be derived from a "
              "Windows drive letter (for example a WSL /mnt/... mount). Edit "
              "those by hand." % ", ".join(warnings))
    print("\nDone. Install the settings file and reload the client -- a correct "
          "artifact that was never copied changes nothing.")
    return 0


def main():
    if not os.path.isfile(GENERATOR):
        print("missing generator: %s" % GENERATOR)
        return 1
    try:
        json.load(io.open(os.path.join(HERE, "rag_config.json"), encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("rag_config.json is not readable JSON: %s" % exc)
    return relocate("--check" in sys.argv)


if __name__ == "__main__":
    sys.exit(main())
