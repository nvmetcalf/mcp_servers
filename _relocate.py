"""Make this checkout's registration paths right, and keep the repo portable.

Two directions get conflated, and the conflation is what put a machine path into
a shared repo in the first place:

  * the DOCUMENTED block in mcp_setup.txt is the source of truth and is copied
    verbatim into every clone, so its entry points are RELATIVE to the repo root;
  * a CLIENT needs an absolute path to launch a server, so the generators render
    one for THIS checkout into cline_mcp_settings.json and .roo/mcp.json. Those
    are per-machine artifacts and are not tracked.

    python _relocate.py          normalise the doc, then regenerate the artifacts
    python _relocate.py --check  report what is wrong, write nothing

An absolute entry point in the doc is one person's path published to everyone who
reads it, and on the next clone it launches nothing: the client says "server
failed to start" and never says the path was the whole problem.

rag_config.json is deliberately NOT a target. It ships portable defaults -- an
empty paths.workspace_root means the directory holding the file -- so there is
nothing here to rewrite, and rewriting a config whose absolute paths someone chose
on purpose would destroy the one thing they decided.
"""
import io
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DOC = os.path.join(HERE, "mcp_setup.txt")
ANCHOR = "The block below is the source of truth"

# Rendered from the doc, in this order: Roo's file is generated FROM the Cline one.
GENERATORS = ("_generate_settings.py", "_generate_roo_mcp.py")

# Files that hold a server path and that no generator rewrites. These can only be
# fixed by hand: the open-webui variant spells the same directory as a WSL mount
# (/mnt/...), and no drive letter maps to that reliably.
HAND_EDITED = ("cline_mcp_settings_open-webui.json",)

# A quoted path to a .py, in either slash style, including POSIX mount forms such
# as /mnt/Public/Projects/.../research_tools.py.
ENTRY = re.compile(r'"([^"\n]+?\.py)"')
ABSOLUTE = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/])")



def is_absolute(text: str) -> bool:
    """Does this quoted path start somewhere other than the repo?"""
    return bool(ABSOLUTE.match(text.strip()))


def basename(text: str) -> str:
    """The file name of a path written in any slash style."""
    return text.replace("\\\\", "\\").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def block_span(lines):
    """(first, last) line index of the documented JSON block, or AssertionError."""
    start = None
    for index, line in enumerate(lines):
        if ANCHOR in line:
            start = index
            break
    if start is None:
        raise AssertionError("no %r line in mcp_setup.txt; the layout changed, and "
                             "rewriting it blind would corrupt the doc" % ANCHOR)
    begin = None
    for index in range(start, len(lines)):
        if lines[index].rstrip() == "{":
            begin = index
            break
    if begin is None:
        raise AssertionError("no JSON block after the anchor line")
    depth = 0
    for index in range(begin, len(lines)):
        depth += lines[index].count("{") - lines[index].count("}")
        if depth == 0:
            return begin, index
    raise AssertionError("the documented JSON block never closes")


def portableise(text):
    """(new_text, [absolute entry points replaced]) inside the documented block.

    Only the block is touched. The prose around it quotes paths on purpose: an
    example of what a generated artifact looks like is not itself an artifact, and
    rewriting the example would destroy the thing it exists to show.
    """
    lines = text.split("\n")
    begin, end = block_span(lines)
    found = []

    def replace(match):
        raw = match.group(1)
        if not is_absolute(raw):
            return match.group(0)
        found.append(raw)
        return '"%s"' % basename(raw)

    for index in range(begin, end + 1):
        lines[index] = ENTRY.sub(replace, lines[index])
    return "\n".join(lines), found


def run_generator(script, check):
    """Render (or verify) one artifact. Its own output is the explanation."""
    argv = [sys.executable, os.path.join(HERE, script)]
    if check:
        argv.append("--check")
    proc = subprocess.run(argv, cwd=HERE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=600)
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        if line.strip():
            print("    %s" % line)
    return proc.returncode


def hand_edited_leftovers():
    """[(file, count)] of absolute server paths no generator can rewrite."""
    out = []
    for name in HAND_EDITED:
        path = os.path.join(HERE, name)
        if not os.path.isfile(path):
            continue
        text = io.open(path, encoding="utf-8").read()
        hits = [raw for raw in ENTRY.findall(text) if is_absolute(raw)]
        if hits:
            out.append((name, len(hits)))
    return out


def relocate(check_only):
    if not os.path.isfile(DOC):
        print("missing %s" % DOC)
        return 1
    text = io.open(DOC, encoding="utf-8").read()
    try:
        new_text, found = portableise(text)
    except AssertionError as exc:
        print("mcp_setup.txt: %s" % exc)
        return 1

    if found:
        print("%s: %d absolute entry point(s) in the documented block"
              % ("DOC NOT PORTABLE" if check_only else "doc normalised", len(found)))
        for raw in found[:20]:
            print("    %s -> %s" % (raw, basename(raw)))
        if check_only:
            print("DRIFT: the documented block names a machine. That block is "
                  "copied into every clone. Run python _relocate.py to make its "
                  "entry points relative to the repo root.")
            return 1
        io.open(DOC, "w", encoding="utf-8", newline="").write(new_text)
    else:
        print("doc portable   mcp_setup.txt entry points are relative to the root")

    failed = []
    for script in GENERATORS:
        print("  %-24s %s" % (script, "--check" if check_only else "(write)"))
        if run_generator(script, check_only) != 0:
            failed.append(script)

    for name, count in hand_edited_leftovers():
        print("  HAND-EDIT      %s (%d absolute server path(s) no generator "
              "rewrites -- edit by hand if you use that client)" % (name, count))

    if failed:
        print("\nDRIFT in: %s. %s"
              % (", ".join(failed),
                 "Run python _relocate.py" if check_only else "See above"))
        return 1
    if check_only:
        print("\nPortable doc, current artifacts.")
        return 0
    print("\nDone. Install the settings file and reload the client -- a correct "
          "artifact that was never copied changes nothing.")
    return 0


def main():
    return relocate("--check" in sys.argv)


if __name__ == "__main__":
    sys.exit(main())
