"""Fail if a skill names a tool that does not exist, or will not load at all.

Skills are loaded on demand, so a renamed tool ages here and not in the rules file,
and nothing executes a SKILL.md to find out. Worse, several frontmatter mistakes make
Cline silently refuse to load a skill: no error appears, the skill is simply never
offered, and the author concludes the instructions were followed.

Uses the same near-miss detector as _check_rules.py rather than a second one, so the
two cannot disagree about what counts as a real tool name.

STATED LIMIT: like _check_rules.py this cannot catch a wholly invented name, because
response fields are backticked too. The body-length ceiling is a character proxy for
the ~5k-token guidance, not a token count; it is deliberately generous so it fires on
a runaway file rather than on ordinary prose.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

TOKEN = re.compile(r"`([a-z][a-z0-9_]{2,})`")
FRONT = re.compile(r"\A---\r?\n(.*?)\r?\n---[ \t]*\r?\n", re.DOTALL)
MAX_DESCRIPTION = 1024
MAX_BODY_CHARS = 24000


def frontmatter(text: str):
    match = FRONT.match(text)
    if not match:
        return None, text
    fields = {}
    for line in match.group(1).splitlines():
        if ":" in line and not line.startswith((" ", "\t", "#")):
            key, _, value = line.partition(":")
            fields[key.strip()] = value.strip().strip("\"'")
    return fields, text[match.end():]


def main() -> int:
    gate = gl.main_gate("_check_skills.py")
    gate.run_selftest(gl.selftest_near_miss)

    registry_path = _workspace.registry_path()
    if not os.path.isfile(registry_path):
        gate.abort("registry missing: %s" % gl.rel(registry_path))
    registry = gl.load_json(registry_path)
    tools = set()
    for server in (registry.get("servers") or {}).values():
        tools.update((server.get("tools") or {}).keys())
    if not tools:
        gate.abort("registry declares zero tools; refusing to certify the skills")
    allowed = _check_rules_sanctioned(registry)

    root = _workspace.skills_root()
    if not os.path.isdir(root):
        gate.abort("skills root missing: %s" % gl.rel(root))
    skill_dirs = sorted(d for d in os.listdir(root)
                        if os.path.isfile(os.path.join(root, d, "SKILL.md")))
    if not skill_dirs:
        gate.abort("no SKILL.md found under %s; the detector matched nothing"
                   % gl.rel(root))

    checked = 0
    for name in skill_dirs:
        path = os.path.join(root, name, "SKILL.md")
        text = gl.read_text(path)
        fields, body = frontmatter(text)
        if fields is None:
            gate.fail("%s: no frontmatter block, so Cline will not load it" % name)
            continue
        if fields.get("name") != name:
            gate.fail("%s: frontmatter name %r does not match its directory; Cline "
                      "refuses to load a skill whose name disagrees" %
                      (name, fields.get("name")))
        description = fields.get("description") or ""
        if not description:
            gate.fail("%s: no description; Cline cannot decide when to load it"
                      % name)
        elif len(description) > MAX_DESCRIPTION:
            gate.fail("%s: description is %d characters, over the %d limit"
                      % (name, len(description), MAX_DESCRIPTION))
        if len(body) > MAX_BODY_CHARS:
            gate.fail("%s: body is %d characters, past the ~5k-token guidance"
                      % (name, len(body)))

        for token in sorted(set(TOKEN.findall(body))):
            if token in tools or token in allowed:
                continue
            suggestion = gl.near_miss(token, tools)
            if suggestion:
                gate.fail("%s names `%s`, which is not registered; closest real "
                          "tool is `%s`" % (name, token, suggestion))
        checked += 1

    if gate.ok:
        gate.summary("every tool named in the skills exists (%d skills checked, "
                     "%d tool names in the registry)" % (checked, len(tools)))
    return gate.emit()


def _check_rules_sanctioned(registry) -> set:
    """The same sanctioned-name set _check_rules.py uses, imported not duplicated."""
    import _check_rules
    return _check_rules.sanctioned(registry)


if __name__ == "__main__":
    sys.exit(main())
