"""Generate or check cline_mcp_settings.json from the block in mcp_setup.txt.

    python _generate_settings.py            write the file from the doc
    python _generate_settings.py --check    compare, write nothing, exit 1 on drift

The doc's mcpServers block is the source of truth, so the generated file must never be
hand-edited -- and the only way that warning stays true rather than aspirational is a
gate that compares the two. A server added to the doc and not to the settings file is
invisible until someone restarts Cline and wonders why its tools never appear; the
server is registered in the project, the client was simply never told.

Two shapes are accepted, per section 4 of the doc: all servers, or the same list with
imaging-archives left out while the archive vaults do not exist. Both are legitimate
and the gate says which one it saw. Anything else -- a hand-edited command, a path
pointing at a file that is not there, a server invented in the settings file -- fails.

Env VALUES are never written or printed. The generator reports which variable names are
present but empty, because a blank value and an absent one are different things to the
code that reads them, and neither is any of a log file's business.
"""

import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

ROOT = _workspace.repo()
DOC = "mcp_setup.txt"
OUT = "cline_mcp_settings.json"
ANCHOR = "The block below is the source of truth"
OPTIONAL_SERVER = "imaging-archives"


def doc_block(text: str):
    """The first balanced {...} JSON object at column 0 after the anchor line."""
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if ANCHOR in line:
            start = index
            break
    if start is None:
        raise AssertionError("doc has no %r line" % ANCHOR)

    begin = None
    for index in range(start, len(lines)):
        if lines[index].rstrip() == "{":
            begin = index
            break
    if begin is None:
        raise AssertionError("no JSON block found after %r" % ANCHOR)

    depth, end = 0, None
    for index in range(begin, len(lines)):
        depth += lines[index].count("{") - lines[index].count("}")
        if depth == 0:
            end = index
            break
    if end is None:
        raise AssertionError("the JSON block never closes")
    raw = "\n".join(lines[begin:end + 1])
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise AssertionError("the documented block is not valid JSON: %s" % exc)


def servers_of(config, where):
    if not isinstance(config, dict) or "mcpServers" not in config:
        raise AssertionError("%s has no mcpServers key" % where)
    servers = config["mcpServers"]
    if not isinstance(servers, dict) or not servers:
        raise AssertionError("%s has an empty mcpServers map" % where)
    return servers


def shape_of(names):
    """'full' or 'no-archives', or None when the set is neither."""
    names = set(names)
    if OPTIONAL_SERVER in names:
        return "full"
    return "no-archives"


def compare(want, have):
    """[(what, detail)] of every difference a client would actually obey."""
    problems = []
    for name in sorted(set(want) - set(have)):
        problems.append(("server missing from %s" % OUT, name))
    for name in sorted(set(have) - set(want)):
        problems.append(("server not in the documented block", name))
    for name in sorted(set(want) & set(have)):
        left, right = want[name], have[name]
        if not isinstance(left, dict) or not isinstance(right, dict):
            problems.append(("entry is not an object", name))
            continue
        for field in sorted(set(left) | set(right)):
            if field == "env":
                problems.extend(compare_env(name, left.get("env"),
                                            right.get("env")))
                continue
            if left.get(field) != right.get(field):
                problems.append(("%s.%s" % (name, field),
                                 "doc=%r file=%r"
                                 % (left.get(field), right.get(field))))
    return problems


def compare_env(name, want, have):
    """Names only. A value never appears in this gate's output."""
    want, have = want or {}, have or {}
    out = []
    for key in sorted(set(want) - set(have)):
        out.append(("%s.env.%s" % (name, key), "declared in the doc, absent"))
    for key in sorted(set(have) - set(want)):
        out.append(("%s.env.%s" % (name, key), "in the file, not documented"))
    for key in sorted(set(want) & set(have)):
        if (not want[key]) != (not have[key]):
            out.append(("%s.env.%s" % (name, key),
                        "doc=%s file=%s"
                        % ("set" if want[key] else "empty",
                           "set" if have[key] else "empty")))
    return out




def unset_env(servers):
    """[(server, variable)] declared but blank -- names, never values."""
    out = []
    for name in sorted(servers):
        env = (servers[name] or {}).get("env") or {}
        for key in sorted(env):
            if not env[key]:
                out.append((name, key))
    return out


def selftest() -> str:
    """Every difference class must fire, and a secret must never be echoed."""
    doc = ("The block below is the source of truth.\n"
           "\n"
           "{\n"
           '  "mcpServers": {\n'
           '    "alpha-tools": {\n'
           '      "command": "python",\n'
           '      "args": ["Z:/p/alpha_tools.py"],\n'
           '      "disabled": false,\n'
           '      "env": {"API_KEY": "hunter2hunter2", "BLANK": ""}\n'
           "    }\n"
           "  }\n"
           "}\n")
    cfg = doc_block(doc)
    want = servers_of(cfg, "<doc>")
    if list(want) != ["alpha-tools"]:
        raise AssertionError("block parse wrong: %r" % sorted(want))

    same = compare(want, json.loads(json.dumps(want)))
    if same:
        raise AssertionError("reported differences for identical configs: %r" % same)

    moved = json.loads(json.dumps(want))
    moved["alpha-tools"]["args"] = ["Z:/p/elsewhere.py"]
    kinds = [k for k, _d in compare(want, moved)]
    if kinds != ["alpha-tools.args"]:
        raise AssertionError("a changed args path went unnoticed: %r" % kinds)

    dropped = {k: v for k, v in want.items() if k != "alpha-tools"}
    found = compare(want, dropped)
    if found != [("server missing from %s" % OUT, "alpha-tools")]:
        raise AssertionError("a removed server went unnoticed: %r" % (found,))

    invented = json.loads(json.dumps(want))
    invented["beta-tools"] = {"command": "python", "args": ["x.py"]}
    found = compare(want, invented)
    if found != [("server not in the documented block", "beta-tools")]:
        raise AssertionError("an invented server went unnoticed: %r" % (found,))

    blanked = json.loads(json.dumps(want))
    blanked["alpha-tools"]["env"]["API_KEY"] = ""
    found = compare(want, blanked)
    if [k for k, _d in found] != ["alpha-tools.env.API_KEY"]:
        raise AssertionError("an emptied env variable went unnoticed: %r" % found)
    rendered = json.dumps(found)
    if "hunter2hunter2" in rendered:
        raise AssertionError("the gate echoed an env VALUE in its own output")

    if unset_env(want) != [("alpha-tools", "BLANK")]:
        raise AssertionError("unset reporting wrong: %r" % unset_env(want))
    if shape_of(["alpha-tools", OPTIONAL_SERVER]) != "full":
        raise AssertionError("full shape misread")
    if shape_of(["alpha-tools"]) != "no-archives":
        raise AssertionError("no-archives shape misread")
    return ("parsed the documented block; caught a moved path, a removed server, an "
            "invented server and an emptied env variable; kept the planted secret out "
            "of its own output")


def main() -> int:
    argv = sys.argv[1:]
    check_only = "--check" in argv
    no_archives = "--no-archives" in argv
    gate = gl.Gate("_generate_settings.py")
    gate.run_selftest(selftest)

    doc_path = _workspace.join(DOC)
    out_path = _workspace.join(OUT)
    if not os.path.isfile(doc_path):
        gate.abort("missing %s" % gl.rel(doc_path))
    try:
        cfg = doc_block(gl.read_text(doc_path))
        want = servers_of(cfg, gl.rel(doc_path))
    except AssertionError as exc:
        gate.abort("%s: %s" % (gl.rel(doc_path), exc))

    declared = set(gl.SERVER_NAMES)
    for name in sorted(declared - set(want)):
        gate.fail("%s's documented block omits %s, so the client is never told "
                  "about a server the project registers" % (DOC, name))
    for name in sorted(set(want) - declared):
        gate.fail("%s's documented block names %s, which no server list defines"
                  % (DOC, name))

    if no_archives:
        want = {k: v for k, v in want.items() if k != OPTIONAL_SERVER}
    shape = shape_of(want)
    if shape is None:
        gate.abort("refusing to write a server set that is neither full nor "
                   "no-archives")

    for name, entry in sorted(want.items()):
        args = (entry or {}).get("args") or []
        if not args:
            gate.fail("%s: %s declares no script path" % (gl.rel(doc_path), name))
            continue
        if not os.path.isfile(args[0]):
            gate.fail("%s: %s points at %s, which is not a file"
                      % (gl.rel(doc_path), name, args[0]))

    blank = unset_env(want)
    if blank:
        gate.note("%d env variable(s) are declared with an empty value: %s"
                  % (len(blank), ", ".join("%s/%s" % pair for pair in blank)))

    payload = json.dumps({"mcpServers": want}, indent=2) + "\n"

    if not check_only:
        with io.open(out_path, "w", encoding="utf-8", newline="\r\n") as handle:
            handle.write(payload)
        gate.summary("wrote %s (%d servers, shape=%s)"
                     % (OUT, len(want), shape))
        return gate.emit()

    if not os.path.isfile(out_path):
        gate.abort("%s does not exist; run python _generate_settings.py to create it"
                   % OUT)
    try:
        have = servers_of(gl.load_json(out_path), OUT)
    except (AssertionError, ValueError) as exc:
        gate.abort("%s: %s" % (OUT, exc))

    if shape_of(have) != shape:
        gate.fail("%s has shape %s (%d servers) while the doc describes %s. The doc "
                  "allows either shape; it does not allow the two files to disagree "
                  "about which one is in use"
                  % (OUT, shape_of(have), len(have), shape))

    problems = compare(want, have)
    for what, detail in problems[:40]:
        gate.fail("%s: %s" % (what, detail))
    if len(problems) > 40:
        gate.fail("... and %d more field differences" % (len(problems) - 40))

    if gate.ok:
        gate.summary("%s matches the documented block (%d servers, shape=%s)"
                     % (OUT, len(have), shape))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

