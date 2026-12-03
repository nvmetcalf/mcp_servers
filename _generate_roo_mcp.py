"""Render .roo/mcp.json from cline_mcp_settings.json.

Roo Code and Cline take the same `mcpServers` object, so the only honest way to
ship both is to generate one from the other. A hand-copied second file is a
second answer, and the first thing people edit is the one they just opened.

  --check   compare, write nothing, exit non-zero on drift

Roo has no per-server `timeout` key in every version, so it is dropped rather
than carried over as a key Roo would ignore while the user believed it applied.
The value is not lost: it stays in cline_mcp_settings.json, and the README says
where to set it in Roo's UI.
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "cline_mcp_settings.json")
OUT = os.path.join(HERE, ".roo", "mcp.json")

DROPPED = ("timeout",)


def build():
    src = json.load(io.open(SRC, encoding="utf-8"))
    servers = {}
    for name, spec in (src.get("mcpServers") or {}).items():
        servers[name] = {k: v for k, v in spec.items() if k not in DROPPED}
    return {"$schema_note": ("Generated from cline_mcp_settings.json by "
                             "_generate_roo_mcp.py. Do not hand-edit; run "
                             "python _generate_roo_mcp.py instead."),
            "mcpServers": servers}


def main():
    check = "--check" in sys.argv
    if not os.path.isfile(SRC):
        print("source missing: %s" % SRC)
        return 1
    rendered = json.dumps(build(), indent=2) + "\n"
    current = None
    if os.path.isfile(OUT):
        current = io.open(OUT, encoding="utf-8").read()
    if current == rendered:
        n = len(json.loads(rendered)["mcpServers"])
        print(".roo/mcp.json is up to date (%d servers)" % n)
        return 0
    if check:
        print("DRIFT: .roo/mcp.json does not match cline_mcp_settings.json. "
              "Run python _generate_roo_mcp.py")
        return 1
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    io.open(OUT, "w", encoding="utf-8", newline="\n").write(rendered)
    print("wrote .roo/mcp.json (%d servers)"
          % len(json.loads(rendered)["mcpServers"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
