"""archive_gate.py -- the default-off switch for the XNAT and LONI tools.

Why this exists as code rather than as a settings flag
------------------------------------------------------
`cline_mcp_settings.json` carries a `disabled` flag, and that flag is set for
imaging-archives. It is not sufficient on its own, for three reasons, and each
one is a way an archive tool answers anyway:

  * The flag is per-client. This repo generates a second settings file for another
    client, and any third-party client that reads the server directly never sees
    the first file. A guard that lives in one client's config guards one client.
  * The flag is per-launch. A server started by hand, by a test harness, or by a
    leftover process from before the flag was set is running with whatever the
    flag said at the time, and nothing re-checks afterwards.
  * The flag says nothing about the *tool*. A new tool added to this server is
    reachable the moment the server is reachable, whoever the client is.

So the check runs inside the server, on every call, at the tool boundary. The
settings flag is the polite layer that keeps the tools out of the model's context
in the first place; this module is the layer that refuses if they get there.

Why the default is off
----------------------
XNAT and LONI hold human-subject imaging. The rest of this workspace is built
around the rule that subject-level data cannot enter a share that every machine
tails (see phi_guard.py and clinerules.txt section 8). A tool that can pull a
volume onto local disk, whose identifiers can then be quoted into a note, is the
widest opening in that posture -- and it was open by default on a machine that
had no reason to reach an archive during a coding session.

Default-deny is the same reasoning that made the PHI guard refuse rather than
warn: a warning puts the decision on the person under the most time pressure to
ignore it, and a download cannot be un-sent.

Turning it back on is one documented edit, not a code change. See OPT_IN.
"""

import functools
import json
import os

# The single variable an operator sets. Kept to one name so there is one thing to
# audit in a settings file, with per-family granularity in its VALUE rather than in
# a second variable -- two variables is two chances to enable the wrong one.
ENV_VAR = "MCP_ENABLE_IMAGING_ARCHIVES"

FAMILIES = ("xnat", "loni")

# Values that mean "yes, really". Accepting any non-empty string would let "0" or
# "false" from a shell that expands an unset variable open the archive access.
TRUE_VALUES = frozenset(("1", "true", "yes", "on", "all", "both"))

# The exact text an operator pastes. It lives here, and nowhere else, so the
# refusal a model sees, the docs, and the gate all quote one source. A blurb
# duplicated in four files is four chances for three of them to be stale.
OPT_IN = (
    'Add this to the "imaging-archives" entry in cline_mcp_settings.json '
    "(or run: python _generate_settings.py --enable-archives):\n"
    "\n"
    '    "imaging-archives": {\n'
    '      "command": "python",\n'
    '      "args": ["<absolute path of this checkout>/imaging_archives.py"],\n'
    '      "disabled": false,\n'
    '      "alwaysAllow": [],\n'
    '      "env": {"' + ENV_VAR + '": "1"}\n'
    "    }\n"
    "\n"
    'Set the value to "xnat" or "loni" to enable only one archive. Restart the '
    "client afterwards: the env block is read when the server is spawned, so an "
    "edit changes nothing until a new process inherits it."
)

def _raw_setting():
    return (os.environ.get(ENV_VAR) or "").strip().lower()


def opt_in_present() -> bool:
    """Whether the operator asked for the archives, in any recognised form.

    An unrecognised value is NOT treated as enabled. A typo such as "ture" reads
    as an attempt to enable, and the honest response to that is the refusal, which
    names the variable and its accepted values, rather than a silent either-way.
    """
    value = _raw_setting()
    return value in TRUE_VALUES or value in FAMILIES


def family_enabled(family: str) -> bool:
    """Whether one archive family may be used right now.

    An unknown family returns False rather than raising: this is called on the
    tool boundary, and a refusal is a better outcome there than a traceback.
    """
    family = (family or "").strip().lower()
    if family not in FAMILIES:
        return False
    value = _raw_setting()
    return value in TRUE_VALUES or value == family


def enabled() -> bool:
    """Whether ANY archive work is permitted. Used by health and reporting."""
    return any(family_enabled(f) for f in FAMILIES)


def refusal(family: str, tool: str = "") -> str:
    """The refusal envelope every archive tool returns while disabled.

    Returned as a tool result rather than raised, because the point is that the
    model reads the reason and stops. An exception surfaces as an opaque tool
    error, which invites a retry with different arguments -- and the retry is the
    behaviour this exists to prevent.

    The message carries the opt-in text deliberately. A refusal that says only
    "disabled" produces a session where the agent hunts for a workaround, and the
    workaround for a network tool is a shell command, which has no gate at all.
    """
    return json.dumps({
        "ok": False,
        "status": "ERROR",
        "error_code": "ARCHIVES_DISABLED",
        "error": ("The %s archive tools are disabled by default on this "
                  "workspace." % (family or "archive")),
        "reason": ("XNAT and LONI hold human-subject imaging. Keeping subject "
                   "data out of a corpus that every machine tails is the default "
                   "posture here, so archive access is opt-in per machine."),
        "tool": tool or "",
        "enforced_by": "archive_gate.py, checked on every tool call",
        "not_a_failure_to_retry": True,
        "opt_in": OPT_IN,
    }, sort_keys=True)


def status() -> dict:
    """A JSON-safe report for health checks. Never echoes a value it did not need.

    The variable's VALUE is reported only as booleans, because an operator could
    put something secret in it and this dict reaches logs and model context.
    """
    raw = _raw_setting()
    return {
        "enabled": enabled(),
        "env_var": ENV_VAR,
        "env_var_set": bool(raw),
        "recognised_value": opt_in_present(),
        "families": {f: family_enabled(f) for f in FAMILIES},
        "default": "disabled",
    }


def guard(family: str):
    """Decorator: refuse a tool call unless this family was opted into.

    Applied at registration so the check cannot be forgotten by a future tool, and
    so it runs before the body touches a vault, a session, or the network.
    functools.wraps keeps the original signature and docstring, which is what the
    MCP layer publishes as the tool schema -- an un-wrapped wrapper would register
    a tool whose parameters are (*args, **kwargs), which is how a guarded server
    ends up with a registry full of tools nobody can call.
    """
    def decorate(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            if not family_enabled(family):
                return refusal(family, getattr(fn, "__name__", ""))
            return fn(*args, **kwargs)
        wrapper.__archive_gate__ = family
        return wrapper
    return decorate


def selftest() -> str:
    """Prove the gate fires on a call, and that the opt-in actually opens it.

    Without the enabled-side control, a gate that always refuses looks identical
    to a gate that works -- both print "disabled" -- and the bug that ships is the
    one where nobody can ever turn the tools back on.
    """
    import re

    saved = dict(os.environ)
    try:
        os.environ.pop(ENV_VAR, None)
        if enabled() or family_enabled("xnat") or family_enabled("loni"):
            raise AssertionError("archives reported enabled with no opt-in")
        body = json.loads(refusal("xnat", "xnat_list_projects"))
        if body.get("error_code") != "ARCHIVES_DISABLED":
            raise AssertionError("refusal lost its code: %r" % body)
        if "opt_in" not in body:
            raise AssertionError("refusal did not carry the opt-in text")

        # A typo or a shell-expanded falsy must not open the gate.
        for bad in ("ture", "0", "false", "nope", ""):
            os.environ[ENV_VAR] = bad
            if enabled():
                raise AssertionError("value %r enabled the archives" % bad)

        # Per-family granularity.
        os.environ[ENV_VAR] = "xnat"
        if not family_enabled("xnat") or family_enabled("loni"):
            raise AssertionError("family granularity broken for value 'xnat'")

        os.environ[ENV_VAR] = "1"
        if not (family_enabled("xnat") and family_enabled("loni")):
            raise AssertionError("the opt-in did not open the gate")
        report = status()
        if report["enabled"] is not True or report["families"]["loni"] is not True:
            raise AssertionError("status wrong while enabled: %r" % report)

        # The decorator must refuse without ever calling the wrapped tool. This is
        # the control that matters: it proves the body is unreachable, not merely
        # that a message was printed.
        calls = []

        @guard(family="xnat")
        def fake_tool(experiment_id: str) -> str:
            calls.append(experiment_id)
            return json.dumps({"ok": True, "downloaded": experiment_id})

        if fake_tool.__name__ != "fake_tool":
            raise AssertionError("guard destroyed the tool signature")
        os.environ.pop(ENV_VAR, None)
        out = fake_tool("X:123")
        if calls:
            raise AssertionError("the tool body ran while disabled")
        if json.loads(out).get("error_code") != "ARCHIVES_DISABLED":
            raise AssertionError("decorated tool did not refuse")
        os.environ[ENV_VAR] = "1"
        if json.loads(fake_tool("X:123")).get("ok") is not True or not calls:
            raise AssertionError("decorated tool refused while enabled")

        # The opt-in text must stay a valid settings fragment.
        if not re.search(r"\{.*\}", OPT_IN, re.S):
            raise AssertionError("OPT_IN no longer contains a JSON fragment")
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return ("refused with no opt-in and proved the tool body never ran; kept "
            "'ture', '0', 'false' and '' from opening it; opened on '1' and per "
            "family on 'xnat'; kept the wrapped signature; opt-in text still "
            "parses as a settings fragment")


if __name__ == "__main__":
    print(selftest())
    print(json.dumps(status(), indent=2))

