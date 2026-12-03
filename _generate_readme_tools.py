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
    return lines


def render(registry):
    servers = registry["servers"]
    meta = registry.get("system_metadata", {})
    total_tools = sum(s["tool_count"] for s in servers.values())
    ordered = [s for s in ORDER if s in servers]
    ordered += [s for s in sorted(servers) if s not in ORDER]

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
           "a call will do before you make it."]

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
