"""Fill the tool-reference section of README.md from master_tool_registry.json.

Hand-writing a table of 128 tools is how documentation goes stale, and this repo
already has the rule that generated artifacts beat hand-maintained twins: the
settings file is generated from mcp_setup.txt the same way. The registry is
built by completing a real tools/list handshake with every server, so anything
described here was answered by a running server rather than copied from a
docstring that might have drifted.

  --check   build the section, compare, write nothing, exit non-zero on drift
  (default) rewrite README.md in place

Only the text between the two markers is touched, so the prose around it stays
hand-editable.
"""
import io
import json
import os
import re
import sys

import _workspace

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTRY = os.path.join(HERE, "master_tool_registry.json")
README = os.path.join(HERE, "README.md")

BEGIN = "<!-- BEGIN GENERATED TOOL REFERENCE -->"
END = "<!-- END GENERATED TOOL REFERENCE -->"

# Order the servers appear in, so the README reads by workflow rather than
# alphabetically. A server the registry holds but this list does not is appended
# under "Other servers", so a new server cannot silently go undocumented.
ORDER = [
    "research-tools", "paper-ingest", "math-bridge", "latex-tools",
    "symbolic-math", "data-analysis", "rag-tools", "neuroimaging",
    "imaging-archives", "spatial-math", "graphics-assets", "game-physics",
    "xr-tools", "content-safety", "structured-data", "code-insight",
    "verification", "environment",
]

GROUPS = [
    ("Research and documents",
     ["research-tools", "paper-ingest", "math-bridge", "latex-tools",
      "symbolic-math", "data-analysis"]),
    ("Shared memory and retrieval", ["rag-tools"]),
    ("Imaging and archives", ["neuroimaging", "imaging-archives"]),
    ("3D, graphics and physics",
     ["spatial-math", "graphics-assets", "game-physics", "xr-tools"]),
    ("Safety and data hygiene",
     ["content-safety", "structured-data", "code-insight", "verification",
      "environment"]),
]


def one_line(text, limit=190):
    """First paragraph of a description, flattened for a table cell."""
    text = (text or "").replace("\r", " ")
    # A description is usually "summary line\n\nlonger body". The body belongs in
    # the tool schema, not in an index row.
    head = re.split(r"\n\s*\n", text.strip())[0]
    head = " ".join(head.split()).replace("|", "\\|")
    if len(head) > limit:
        head = head[:limit].rsplit(" ", 1)[0] + "…"
    return head or "*(no description)*"


# Captured transcripts, written by _capture_tool_examples.py. Populated in main().
EXAMPLES = {}
EXAMPLES_META = {}


def load_examples():
    """Read the captured transcripts. Absent is normal, not an error.

    A fresh clone has no captures until someone runs the harness, and the tool
    reference must still generate. What must never happen is the generator
    inventing an output to fill the gap, so a missing file means no example
    blocks and one line saying why.
    """
    global EXAMPLES, EXAMPLES_META
    path = _workspace.join("tool_examples_live.json")
    if not os.path.isfile(path):
        return
    try:
        data = json.load(io.open(path, encoding="utf-8"))
    except (ValueError, OSError) as exc:
        print("WARNING: tool_examples_live.json unreadable (%s); "
              "rendering the tool reference without examples" % exc)
        return
    EXAMPLES = data.get("tools") or {}
    EXAMPLES_META = data.get("system_metadata") or {}


def fence_for(body):
    """A code fence longer than anything inside it.

    A captured output that happens to contain ``` would otherwise close the
    block early and dump the remainder of the transcript as prose.
    """
    longest = 0
    run = 0
    for char in body:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    return "`" * max(3, longest + 1)


def render_example(tool):
    """The worked-example block for one tool, or [] if it has none."""
    record = EXAMPLES.get(tool)
    if not record:
        return []

    lines = ["", "#### `%s`" % tool, ""]
    teach = (record.get("teach") or "").strip()
    if teach:
        lines.append(teach)
        lines.append("")

    args = json.dumps(record.get("args") or {}, indent=2, ensure_ascii=False)
    lines.append("**Call it with**")
    lines.append("")
    lines.append("%sjson" % fence_for(args))
    lines.append(args)
    lines.append("```")
    lines.append("")

    status = record.get("status")
    if status == "not-executed":
        lines.append("**Output: none, deliberately.** " + record.get("reason", ""))
        return lines
    if status in ("server-unavailable", "timeout", "died", "protocol-error"):
        lines.append("**Captured attempt did not produce an answer** (`%s`): %s"
                     % (status, (record.get("reason") or "").strip()))
        return lines

    output = record.get("output") or ""
    stamp = (EXAMPLES_META.get("generated_utc") or "unknown time").split("T")[0]
    label = "answered by the running server" if status == "ok" else \
        "the server returned an error result"
    lines.append("**What came back** — %s, captured %s over stdio, %d characters%s:"
                 % (label, stamp, record.get("output_chars", len(output)),
                    "" if not record.get("output_truncated") else ", truncated"))
    lines.append("")
    lines.append("%stext" % fence_for(output))
    lines.append(output)
    lines.append("```")
    if record.get("output_truncated"):
        lines.append("")
        lines.append("*%s.*" % record.get("output_note", "truncated"))
    return lines


def render_server(name, info):
    lines = ["", "### `%s` — %d tools" % (name, info["tool_count"]),
             "", "Entry point: `%s`" % info["entry_point"], "",
             "| Tool | What it does | Required | Effects |",
             "| --- | --- | --- | --- |"]
    for tool in sorted(info["tools"]):
        spec = info["tools"][tool]
        req = ", ".join("`%s`" % p for p in spec.get("required_parameters", []))
        lines.append("| `%s` | %s | %s | %s |"
                     % (tool, one_line(spec.get("description", "")),
                        req or "—", spec.get("side_effects", "none")))
    # Worked examples follow the index row, never replace it: the table is the
    # thing you scan to decide WHICH tool, the transcript is what you read once
    # you have decided.
    for tool in sorted(info["tools"]):
        lines.extend(render_example(tool))
    return lines


def render(registry):
    servers = registry["servers"]
    meta = registry.get("system_metadata", {})
    total_tools = sum(s["tool_count"] for s in servers.values())
    ordered = [s for s in ORDER if s in servers]
    ordered += [s for s in sorted(servers) if s not in ORDER]

    captured = sum(1 for s in servers.values() for t in s["tools"] if t in EXAMPLES)
    out = ["Total: **%s tools across %s servers**, read back from a live "
           "`tools/list` handshake with each server (registry generated %s). "
           "Regenerate with `python _generate_readme_tools.py`; never hand-edit "
           "these tables."
           % (meta.get("total_tools", total_tools),
              meta.get("total_servers", len(servers)),
              meta.get("generated_utc", "unknown")),
           "",
           "Required arguments are listed; every other parameter is optional and "
           "self-describing in the tool schema. `Effects` marks a tool that "
           "touches the network, the disk, or a subprocess, so you can tell what "
           "a call will do before you make it.",
           "",
           "**Worked examples.** %d of the %d tools below carry a transcript: the "
           "arguments, and the answer a running server actually gave to them, "
           "captured over the same stdio handshake your agent uses and scrubbed "
           "of absolute paths, username, hostname and credential shapes. Nothing "
           "in a transcript was written by hand. The rest have no example because "
           "no transcript has been captured for them yet -- run "
           "`python _capture_tool_examples.py` and then this generator. A tool "
           "with no example says so rather than showing an imagined answer."
           % (captured, total_tools),
           "",
           "**Treat `Effects` as a hint, not a guarantee.** It is not part of MCP "
           "`tools/list`; `_generate_registry.py` records that the values "
           "\"came from a heuristic in the lost generator\" and carries them "
           "forward untouched. Measured spot-checks contradict it in both "
           "directions -- `solve_symbolic_equation` is labelled "
           "`filesystem_write` and does no I/O at all, while `rag_vote_note` is "
           "labelled `read_only_compute` and appends to the shared log. Read the "
           "tool's own description for what a call really does."]

    for title, members in GROUPS:
        members = [m for m in members if m in servers]
        if not members:
            continue
        out.append("")
        out.append("## %s" % title)
        for name in members:
            out.extend(render_server(name, servers[name]))

    listed = {m for _, ms in GROUPS for m in ms}
    leftovers = [s for s in ordered if s not in listed]
    if leftovers:
        out.append("")
        out.append("## Other servers")
        for name in leftovers:
            out.extend(render_server(name, servers[name]))
    return "\n".join(out)


def main():
    check = "--check" in sys.argv
    if not os.path.isfile(REGISTRY):
        print("registry missing: %s" % REGISTRY)
        return 1
    registry = json.load(io.open(REGISTRY, encoding="utf-8"))
    load_examples()
    section = render(registry)

    if not os.path.isfile(README):
        print("README.md missing: %s" % README)
        return 1
    text = io.open(README, encoding="utf-8").read()
    if BEGIN not in text or END not in text:
        print("README.md is missing the generated-section markers")
        return 1
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    new = head + BEGIN + "\n" + section + "\n" + END + tail

    n_tools = sum(len(s["tools"]) for s in registry["servers"].values())
    if new == text:
        print("README tool reference is up to date (%d tools)" % n_tools)
        return 0
    if check:
        print("DRIFT: README tool reference does not match the registry "
              "(%d tools). Run python _generate_readme_tools.py" % n_tools)
        return 1
    io.open(README, "w", encoding="utf-8", newline="\n").write(new)
    print("wrote README tool reference (%d tools, %d servers)"
          % (n_tools, len(registry["servers"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
