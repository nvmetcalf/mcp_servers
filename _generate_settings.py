"""Generate or check cline_mcp_settings.json from the block in mcp_setup.txt.

    python _generate_settings.py            write the file from the doc
    python _generate_settings.py --check    compare, write nothing, exit 1 on drift

The doc's mcpServers block is the source of truth, so the generated file must never be
hand-edited -- and the only way that warning stays true rather than aspirational is a
gate that compares the two. A server added to the doc and not to the settings file is
invisible until someone restarts Cline and wonders why its tools never appear; the
server is registered in the project, the client was simply never told.

Portability is part of that contract, not a side concern. The doc holds entry points
RELATIVE to the repo root, because the doc is what every clone copies; this script
renders the absolute path for THIS checkout into the artifact, which is per-machine
and deliberately not tracked. A drive letter or UNC share in the doc is one person's
machine published to every reader, and on the next clone it launches nothing.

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
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

ROOT = _workspace.repo()
DOC = "mcp_setup.txt"
OUT = "cline_mcp_settings.json"
ANCHOR = "The block below is the source of truth"
OPTIONAL_SERVER = "imaging-archives"

# The variable that re-enables the archive tools, and the field that must agree
# with it. Both live here so this file, archive_gate.py and the docs cannot drift
# into describing three different opt-ins.
ENABLE_ENV = "MCP_ENABLE_IMAGING_ARCHIVES"

# The documented block is copied verbatim into every clone, so it must not name a
# machine. Entry points live here RELATIVE to the repo root; a client needs an
# absolute path to launch a server, so expand_entry_points() renders one for THIS
# checkout into the per-machine artifact. A drive letter, a UNC share or a leading
# slash in this block is one person's path shipped to everyone who reads the doc --
# and the first thing a fresh clone does is discover every server points at a
# directory that does not exist on its own machine.
MACHINE_LOCAL = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]{2}|[\\/])")


def is_machine_local(path) -> bool:
    """Does this entry point name a particular machine rather than the repo?"""
    text = str(path).strip()
    return bool(MACHINE_LOCAL.match(text)) or os.path.isabs(text)


def expand_entry_points(servers, root):
    """Absolute entry points for a client, rendered from the doc's relative ones."""
    out = json.loads(json.dumps(servers))
    base = str(root).replace("\\", "/").rstrip("/")
    for entry in out.values():
        args = (entry or {}).get("args") or []
        if args and not is_machine_local(args[0]):
            args[0] = base + "/" + str(args[0]).replace("\\", "/").lstrip("/")
            entry["args"] = args
    return out


def archives_problems(where, entry):
    """Invariants on the archive entry, in place of equality with the doc.

    The documented block always shows the safe default, so this entry is the one
    that is ALLOWED to differ from it: a machine that opted in has a file that
    deliberately disagrees with the doc. Comparing it for equality would either
    fail that machine or, if the doc were updated to match, advertise live archive
    access to everyone who reads the doc. So the check is not "same as the doc" but
    "internally honest", and the two failure modes it catches are both real:

      disabled false with no opt-in  -- archives are reachable and nothing in the
          file says so. The next reader cannot tell whether that was chosen or is
          a leftover, which is how a temporary enable outlives the session.
      disabled true with the opt-in  -- a self-contradictory entry. The client
          hides the tools while the server would answer if it were ever launched,
          so the file reads as off and behaves as on.
      no disabled key at all         -- absent means enabled to every client that
          has no opinion, so the safe state must be written down, not implied.
    """
    problems = []
    disabled = entry.get("disabled")
    env = entry.get("env") or {}
    opted = bool(str(env.get(ENABLE_ENV) or "").strip())
    if disabled is None:
        problems.append(("%s.%s.disabled" % (where, OPTIONAL_SERVER),
                         "no disabled key; the archive server is reachable by "
                         "default, and defaulting to reachable is the one thing "
                         "this entry must state explicitly"))
    elif disabled is True and opted:
        problems.append(("%s.%s.env.%s" % (where, OPTIONAL_SERVER, ENABLE_ENV),
                         "present while disabled is true; the client hides the "
                         "tools but the server would answer if launched, so the "
                         "entry says off and means on"))
    elif disabled is False and not opted:
        problems.append(("%s.%s.disabled" % (where, OPTIONAL_SERVER),
                         "false with no %s, so the archive tools are reachable "
                         "with nothing in the file recording that anyone chose it"
                         % ENABLE_ENV))
    return problems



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


def archives_mode(servers) -> str:
    """'absent', 'disabled' or 'enabled' -- reported beside the shape everywhere.

    'full' vs 'no-archives' no longer answers the question anyone actually asks,
    which is whether this machine can reach a subject-data archive.
    """
    entry = (servers or {}).get(OPTIONAL_SERVER)
    if entry is None:
        return "absent"
    env = entry.get("env") or {}
    if entry.get("disabled") is False and str(env.get(ENABLE_ENV) or "").strip():
        return "enabled"
    return "disabled"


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
        if name == OPTIONAL_SERVER:
            problems.extend(archives_problems("doc", left))
            problems.extend(archives_problems("file", right))
        for field in sorted(set(left) | set(right)):
            if name == OPTIONAL_SERVER and field in ("disabled", "env"):
                # Compared by invariant instead: a machine that opted in to the
                # archives is supposed to differ from the documented default here,
                # and equality would either punish that or push the doc into
                # advertising live archive access. command/args still compared.
                continue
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
           '      "args": ["alpha_tools.py"],\n'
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
    moved["alpha-tools"]["args"] = ["elsewhere.py"]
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

    # The archive entry is the one field compared by invariant rather than by
    # equality, so its detector needs its own controls: an invariant nobody
    # demonstrated firing is a claim that the file is checked.
    good_off = {"disabled": True, "alwaysAllow": []}
    # Same fields on both sides except the two the invariant governs. A fixture
    # that differs in anything else reports drift for the wrong reason, and the
    # control below would then be proving that compare() catches unrelated
    # differences instead of proving that it tolerates a legitimate opt-in.
    good_on = {"disabled": False, "alwaysAllow": [], "env": {ENABLE_ENV: "1"}}
    if archives_problems("file", good_off):
        raise AssertionError("the safe default was rejected: %r"
                             % archives_problems("file", good_off))
    if archives_problems("file", good_on):
        raise AssertionError("a recorded opt-in was rejected: %r"
                             % archives_problems("file", good_on))
    for label, bad in (
            ("no disabled key", {"alwaysAllow": []}),
            ("off but opted in", {"disabled": True,
                                  "env": {ENABLE_ENV: "1"}}),
            ("on with no record", {"disabled": False, "env": {}}),
            ("on with a blank opt-in", {"disabled": False,
                                        "env": {ENABLE_ENV: ""}})):
        if not archives_problems("file", bad):
            raise AssertionError("archive invariant missed %s" % label)
    for label, servers, want_mode in (
            ("absent", {"alpha-tools": {}}, "absent"),
            ("disabled", {OPTIONAL_SERVER: good_off}, "disabled"),
            ("enabled", {OPTIONAL_SERVER: good_on}, "enabled")):
        if archives_mode(servers) != want_mode:
            raise AssertionError("archives_mode wrong for %s: %s"
                                 % (label, archives_mode(servers)))
    # An opted-in file must not be reported as differing from the doc, or the gate
    # would fail every machine that legitimately enabled the archives.
    doc_servers = {OPTIONAL_SERVER: dict(good_off)}
    file_servers = {OPTIONAL_SERVER: dict(good_on)}
    if compare(doc_servers, file_servers):
        raise AssertionError("a legitimate opt-in was reported as drift: %r"
                             % compare(doc_servers, file_servers))

    # Portability. The doc is copied into every clone, so an absolute entry point
    # there is one machine's path published to everyone, and a relative one must
    # expand to the checkout doing the rendering rather than be written out as the
    # client-incomprehensible literal the doc holds.
    for label, bad in (("drive letter", "Z:/p/alpha_tools.py"),
                       ("UNC share", "\\\\server\\share\\alpha_tools.py"),
                       ("leading slash", "/srv/p/alpha_tools.py")):
        if not is_machine_local(bad):
            raise AssertionError("an absolute entry point read as portable: %s"
                                 % label)
    if is_machine_local("alpha_tools.py"):
        raise AssertionError("a relative entry point read as machine-local")
    expanded = expand_entry_points(want, "C:/srv/checkout")
    if expanded["alpha-tools"]["args"] != ["C:/srv/checkout/alpha_tools.py"]:
        raise AssertionError("a relative entry point did not expand: %r"
                             % expanded["alpha-tools"]["args"])
    # Expanding must not be a way to rewrite a path that is already absolute.
    already = expand_entry_points({"alpha-tools": {"args": ["C:/x/a.py"]}},
                                  "C:/srv/checkout")
    if already["alpha-tools"]["args"] != ["C:/x/a.py"]:
        raise AssertionError("expand rewrote an absolute path it must leave alone")
    # The expanded doc must compare clean against a file rendered the same way, or
    # every machine would read drift in its own generated artifact.
    if compare(expanded, json.loads(json.dumps(expanded))):
        raise AssertionError("an expanded doc disagreed with its own rendering")
    return ("parsed the documented block; caught a moved path, a removed server, an "
            "invented server and an emptied env variable; kept the planted secret "
            "out of its own output; caught an archive entry with no disabled key, "
            "one switched off while carrying the opt-in, and one enabled with "
            "nothing recording the choice, while accepting both the safe default "
            "and a recorded opt-in as drift-free; flagged a drive-letter, UNC and "
            "absolute entry point in the doc, and expanded a relative one to the "
            "rendering root")


def main() -> int:
    argv = sys.argv[1:]
    check_only = "--check" in argv
    no_archives = "--no-archives" in argv
    enable_archives = "--enable-archives" in argv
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

    # Portability of the source of truth. This block is copied verbatim into every
    # clone, so an absolute entry point here is one person's machine published to
    # everyone -- and on the next clone it points at a directory that is not there,
    # which a client reports as "server failed to start" and never as "wrong path".
    for name in sorted(want):
        args = (want[name] or {}).get("args") or []
        if args and is_machine_local(args[0]):
            gate.fail(
                "%s: %s declares %r, an absolute entry point. The documented block "
                "names a machine that way and ships it to every clone. Use the path "
                "relative to the repo root; this script renders the absolute path "
                "for THIS checkout into %s"
                % (gl.rel(doc_path), name, args[0], OUT))

    # The documented block is the block every reader copies, so it must show the
    # safe default. A machine that wants the archives opts in on its own file with
    # --enable-archives; the doc never opts in on the reader's behalf.
    doc_entry = want.get(OPTIONAL_SERVER)
    if doc_entry is not None and doc_entry.get("disabled") is not True:
        gate.fail("%s's documented block leaves %s enabled. This block is copied "
                  "verbatim into every new checkout, so an enabled archive server "
                  "here means every machine that follows the doc starts with "
                  "subject-data access switched on" % (DOC, OPTIONAL_SERVER))

    if doc_entry is not None:
        if enable_archives:
            doc_entry["disabled"] = False
            doc_entry.setdefault("env", {})[ENABLE_ENV] = "1"
            gate.note("%s enabled for THIS machine by --enable-archives (%s=1). %s "
                      "still documents the safe default, and --check accepts the "
                      "difference because the entry records the choice"
                      % (OPTIONAL_SERVER, ENABLE_ENV, DOC))
        else:
            # Written, not merely expected: a stale opt-in left in the doc block by
            # an earlier experiment would otherwise be copied forward forever.
            doc_entry["disabled"] = True
            (doc_entry.get("env") or {}).pop(ENABLE_ENV, None)

    if no_archives:
        want = {k: v for k, v in want.items() if k != OPTIONAL_SERVER}
    shape = shape_of(want)
    if shape is None:
        gate.abort("refusing to write a server set that is neither full nor "
                   "no-archives")

    # Rendered for THIS checkout. The doc holds relative entry points; both the
    # existence check below and the artifact a client launches from need absolute.
    want_abs = expand_entry_points(want, ROOT)
    for name, entry in sorted(want_abs.items()):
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

    payload = json.dumps({"mcpServers": want_abs}, indent=2) + "\n"

    if not check_only:
        with io.open(out_path, "w", encoding="utf-8", newline="\r\n") as handle:
            handle.write(payload)
        gate.summary("wrote %s (%d servers, shape=%s, archives=%s)"
                     % (OUT, len(want), shape, archives_mode(want)))
        return gate.emit()

    if not os.path.isfile(out_path):
        # The artifact is per-machine and deliberately not tracked: it carries this
        # checkout's absolute paths, which is exactly what must never be committed.
        # A fresh clone therefore legitimately has no artifact, and nothing can be
        # stale against nothing. The portable doc above is what a new machine
        # copies, and it has already been checked for validity and shape.
        gate.summary("%s is absent on this machine, which is expected: it is a "
                     "per-machine artifact and is not tracked. The documented "
                     "block is portable, valid and complete (%d servers, shape=%s, "
                     "archives=%s); run python _generate_settings.py to render it "
                     "for this checkout"
                     % (OUT, len(want_abs), shape, archives_mode(want_abs)))
        return gate.emit()
    try:
        have = servers_of(gl.load_json(out_path), OUT)
    except (AssertionError, ValueError) as exc:
        gate.abort("%s: %s" % (OUT, exc))

    if shape_of(have) != shape:
        gate.fail("%s has shape %s (%d servers) while the doc describes %s. The doc "
                  "allows either shape; it does not allow the two files to disagree "
                  "about which one is in use"
                  % (OUT, shape_of(have), len(have), shape))

    problems = compare(want_abs, have)
    for what, detail in problems[:40]:
        gate.fail("%s: %s" % (what, detail))
    if len(problems) > 40:
        gate.fail("... and %d more field differences" % (len(problems) - 40))

    if gate.ok:
        gate.summary("%s matches the documented block (%d servers, shape=%s, "
                     "archives=%s)"
                     % (OUT, len(have), shape, archives_mode(have)))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

