"""Gate: the gate list in _verify_all.py, the list in mcp_setup.txt, and every
count claim in the prose all describe the same suite.

WHY THIS EXISTS. _verify_all.py carries a comment saying this script is
"intentionally absent", and the consequence is documented twice over in this
repo's own history: the suite grew while the documents did not. mcp_setup.txt
said "twenty-two checks", the README trailer said gates=21, the skills printed a
sample trailer with missing=8, and corpus notes recorded those numbers as
current fact. One such note told the next agent the verification gates did not
exist and not to run them. Nothing failed, because nothing compared the table to
the prose. The absence of this gate is the root cause of that drift; correcting
the notes alone would only reset the clock.

The version this replaces also resolved mcp_project_test/, which is not part of
the server surface, and that dependency is why it was removed. This one has no
such dependency: it reads _verify_all.py, mcp_setup.txt, README.md,
clinerules.txt and every skill file, and nothing else.

WHAT IT CHECKS
  1. every script named in GATES exists on disk, and none is listed twice;
  2. the "checks it wraps" block in mcp_setup.txt lists exactly the GATES
     scripts, in both directions;
  3. every spelled-out count qualifying a gate/check noun ("twenty-four checks")
     and every `gates=N` on a verdict=PASS line equals len(GATES), in the prose
     docs AND in the skill files. The skills were the blind spot that let the
     drift outlive the first correction: the suite moved to 26 gates, the three
     prose documents were fixed, and both copies of verify-mcp-suite/SKILL.md
     went on telling agents the suite runs twenty-one. A claim checked in three
     of the four places that make it is not checked.
  4. a script the docs call "intentionally absent" really is absent;
  5. every gate-shaped script at the repo root is either in GATES or named in
     _verify_all.py's STANDALONE table, so an orphaned gate is a decision someone
     made rather than something that happened to them.

WHAT IT DOES NOT CHECK
  Per-tool contract coverage. That belonged to _smoke_run.py and to
  mcp_project_test/project_plan.py, which are not shipped here, and this gate
  deliberately does not reach for them.
"""
import ast
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _gate_lib as gl  # noqa: E402

VERIFY_ALL = os.path.join(HERE, "_verify_all.py")
DOC = os.path.join(HERE, "mcp_setup.txt")
COUNT_DOCS = ("mcp_setup.txt", "README.md", "clinerules.txt")
# Skill directories are scanned too, recursively, because a SKILL.md states the
# same count to the agent that actually acts on it. Adding them is what caught
# "twenty-one gates" still sitting in verify-mcp-suite after the prose was
# corrected -- the gate was passing while the most-read document was wrong.
SKILL_DIRS = (".roo/skills", ".cline/skills")

# Scripts that look like gates by naming but are not run by the suite, read out
# of _verify_all.py so the reason lives beside the table it explains.
STANDALONE_RE = re.compile(r"^STANDALONE\s*=\s*(\[.*?\]|\{.*?\})", re.M | re.S)
GATE_SHAPED = re.compile(r"^_(?:check_.*|.*_test|validate_.*|domain_invariants)\.py$")

# A spelled count only counts when it directly qualifies a gate/check noun.
# Matching every number near the word "gate" would flag prose such as "do not
# read nineteen green lines as twenty-four green ones", where nineteen is no
# claim about the suite at all, and a gate with false positives gets ignored.
_ONES = ("zero one two three four five six seven eight nine ten eleven twelve "
         "thirteen fourteen fifteen sixteen seventeen eighteen nineteen").split()
_TENS = ["", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy",
         "eighty", "ninety"]


def spelled(n):
    if n < 20:
        return _ONES[n]
    tens, unit = divmod(n, 10)
    return _TENS[tens] + ("-" + _ONES[unit] if unit else "")


WORD_TO_NUM = {}
# Only tens and compounds (twenty, twenty-one, thirty...) are treated as count
# claims. The bare words for 1-19 are ordinary English in these documents -- "Run
# the one gate", "Two gates from the parent project are absent" -- and reading
# those as suite counts produced ten false failures on the first run. A suite of
# this size is always counted in the twenties or above, so the ambiguous range is
# the range that cannot contain a real claim. That is a deliberate limit, and
# _verify_all.py growing below twenty gates would silently widen the blind spot;
# the summary line prints the count it checked against, so it is visible.
for _i in range(20, 100):
    WORD_TO_NUM[spelled(_i)] = _i
    WORD_TO_NUM[spelled(_i).replace("-", " ")] = _i
# Longest first, so "twenty-four" wins over the "twenty" inside it.
_SPELL_ALT = "|".join(sorted(WORD_TO_NUM, key=len, reverse=True))
COUNT_IN_PROSE = re.compile(
    r"\b(%s)\s+(?:gates?\b|checks\b|gate scripts\b|check scripts\b)" % _SPELL_ALT,
    re.I)
COUNT_IN_TRAILER = re.compile(r"gates=(\d+)[^\n]*verdict=pass", re.I)
ABSENT_CLAIM = re.compile(r"(_[\w-]+\.py)[^\n]{0,120}?intentionally absent")


def count_doc_paths():
    """[(label, path)] for every document allowed to state a gate count.

    Skills are discovered rather than listed. A hand-maintained list of skill
    files rots the moment a seventh skill is added, and it rots silently: the
    new file's claims simply never get compared, which is the same failure that
    left the skills out in the first place.
    """
    paths = [(name, os.path.join(HERE, name)) for name in COUNT_DOCS]
    for rel in SKILL_DIRS:
        root = os.path.join(HERE, rel)
        if not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root):
            for filename in sorted(filenames):
                if not filename.endswith(".md"):
                    continue
                full = os.path.join(dirpath, filename)
                paths.append((os.path.relpath(full, HERE), full))
    return paths


def gates_from_source(text, label="<source>"):
    """[(label, script)] from the GATES literal, parsed rather than grepped.

    ast and not regex because most GATES entries span two lines, and a regex
    that reads a two-line tuple is a regex that silently reads zero entries when
    someone reformats the file. Zero entries parsed means zero differences
    reported means a clean sheet produced by a dead detector.
    """
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "GATES"
                   for t in node.targets):
            continue
        if not isinstance(node.value, ast.List):
            raise AssertionError("GATES in %s is not a list literal" % label)
        out = []
        for elt in node.value.elts:
            if not isinstance(elt, ast.Tuple) or len(elt.elts) < 2:
                raise AssertionError("a GATES entry in %s is not a "
                                     "(label, script, ...) tuple" % label)
            first, second = elt.elts[0], elt.elts[1]
            if not isinstance(first, ast.Constant) or \
                    not isinstance(second, ast.Constant):
                raise AssertionError("a GATES entry in %s has a non-literal "
                                     "label or script" % label)
            out.append((str(first.value), str(second.value)))
        if not out:
            raise AssertionError("GATES in %s is empty; a suite with no gates "
                                 "passes everything" % label)
        return out
    raise AssertionError("no GATES list found in %s" % label)


def doc_scripts(text, label="<doc>"):
    """The script names listed under 'checks it wraps:' in mcp_setup.txt."""
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if "checks it wraps:" in line:
            start = i
            break
    if start is None:
        raise AssertionError("no 'checks it wraps:' block in %s; the layout "
                             "changed and this gate would be reading nothing"
                             % label)
    out = []
    for line in lines[start + 1:]:
        if line.strip() and not line.startswith(" "):
            break
        match = re.match(r"\s+python\s+(\S+\.py)", line)
        if match:
            out.append(os.path.basename(match.group(1)))
    if not out:
        raise AssertionError("the 'checks it wraps:' block in %s lists no "
                             "scripts at all" % label)
    return out


def compare(gates, listed):
    """Differences between the suite's table and the doc's list, both ways."""
    problems = []
    for script in gates:
        if script not in listed:
            problems.append("in _verify_all.py GATES but not in the doc: %s"
                            % script)
    for script in listed:
        if script not in gates:
            problems.append("in the doc but not run by _verify_all.py: %s"
                            % script)
    return problems


def count_problems(text, name, expected):
    """Every count in this document that claims to describe the suite."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        for match in COUNT_IN_PROSE.finditer(line):
            found.append((WORD_TO_NUM[match.group(1).lower()], number,
                          match.group(1)))
        for match in COUNT_IN_TRAILER.finditer(line):
            found.append((int(match.group(1)), number, match.group(1)))
    return [(word, number, name) for word, number, name in found
            if word != expected]


def selftest():
    """Prove both parsers and the comparator fire before trusting any of them.

    The failure this guards against is the one that made the original gate
    worthless rather than merely absent: a parser that matches nothing reports
    perfect agreement. Feeding it a synthetic pair that disagrees is the only
    way to tell "in step" apart from "not looking".
    """
    source = ('GATES = [\n    ("alpha", "_a.py", [], ROOT, 120),\n'
              '    ("beta", "_b.py", [], ROOT, 300),\n]\n')
    gates = gates_from_source(source)
    if [s for _, s in gates] != ["_a.py", "_b.py"]:
        raise AssertionError("GATES parser read %r" % (gates,))
    doc = ("The twenty-two checks it wraps:\n\n"
           "    python _a.py   does a\n"
           "                   wrapped description\n"
           "    python _c.py   does c\n"
           "\nnext section\n")
    listed = doc_scripts(doc)
    if listed != ["_a.py", "_c.py"]:
        raise AssertionError("doc parser read %r" % (listed,))
    diffs = compare([s for _, s in gates], listed)
    if len(diffs) != 2:
        raise AssertionError("comparator found %d differences between _a/_b "
                             "and _a/_c, expected 2: %r" % (len(diffs), diffs))
    prose = ("It runs the twenty-two checks below\n"
             "gates=22 passed=22 failed=0 missing=0 verdict=PASS\n"
             "Do not read nineteen green lines as twenty-four green ones.\n")
    bad = count_problems(prose, "synthetic", 22)
    if bad:
        raise AssertionError("count detector flagged a correct 22: %r" % (bad,))
    wrong = count_problems(prose.replace("twenty-two", "twenty-one")
                           .replace("gates=22", "gates=19"), "synthetic", 22)
    if len(wrong) != 2:
        raise AssertionError("count detector missed a wrong count: %r" % (wrong,))
def standalone_from(text):
    """The root's gate-shaped scripts the suite deliberately does not run.

    Read from _verify_all.py rather than hardcoded here, so the reason and the
    table stay in one place. An absent table is treated as empty, which keeps
    the orphan check strict rather than silently permissive.
    """
    match = STANDALONE_RE.search(text)
    if not match:
        return set(), False
    try:
        value = ast.literal_eval(match.group(1))
    except ValueError:
        return set(), False
    return set(value), True


def main():
    gate = gl.Gate("gate inventory")
    gate.run_selftest(selftest)

    for path in (VERIFY_ALL, DOC):
        if not os.path.isfile(path):
            gate.abort("required input is absent: %s" % path)

    verify_text = gl.read_text(VERIFY_ALL)
    try:
        entries = gates_from_source(verify_text, "_verify_all.py")
    except (AssertionError, SyntaxError) as exc:
        gate.abort("cannot read the gate table: %s" % exc)
        return 1
    scripts = [script for _, script in entries]
    count = len(scripts)

    seen = set()
    for script in scripts:
        if script in seen:
            gate.fail("listed twice in GATES: %s" % script)
        seen.add(script)
        base = os.path.basename(script)
        if not os.path.isfile(os.path.join(HERE, base)):
            gate.fail("GATES runs %s, which is not in the repo root; this "
                      "suite would report it MISSING" % script)

    try:
        listed = doc_scripts(gl.read_text(DOC), "mcp_setup.txt")
    except AssertionError as exc:
        gate.abort(str(exc))
        return 1
    for problem in compare(scripts, listed):
        gate.fail(problem)

    docs = count_doc_paths()
    for name, path in docs:
        if not os.path.isfile(path):
            gate.fail("count claims cannot be checked, %s is absent" % name)
            continue
        for value, line, raw in count_problems(gl.read_text(path), name, count):
            gate.fail("%s:%d claims %s (%d) but _verify_all.py runs %d gates"
                      % (name, line, raw, value, count))
    if len(docs) <= len(COUNT_DOCS):
        # Zero skills found is not "nothing to check", it is the detector going
        # quiet -- the exact shape of failure this gate exists to catch.
        gate.fail("no skill files were scanned, so skill count claims are "
                  "unchecked; SKILL_DIRS points at nothing (%s)"
                  % ", ".join(SKILL_DIRS))

    for name in ("_verify_all.py", "mcp_setup.txt", "README.md"):
        path = os.path.join(HERE, name)
        if not os.path.isfile(path):
            continue
        for script in ABSENT_CLAIM.findall(gl.read_text(path)):
            if os.path.isfile(os.path.join(HERE, script)):
                gate.fail("%s says %s is intentionally absent, but it is "
                          "present; the claim is now false" % (name, script))

    known, declared = standalone_from(verify_text)
    if not declared:
        gate.note("_verify_all.py declares no STANDALONE table, so every "
                  "gate-shaped script must be registered")
    for name in sorted(os.listdir(HERE)):
        if not GATE_SHAPED.match(name):
            continue
        if name in scripts or name in known or name == os.path.basename(__file__):
            continue
        gate.fail("%s is gate-shaped but is run by nothing: register it in "
                  "GATES or list it in STANDALONE with a reason. An unregistered "
                  "gate is coverage that exists on disk and nowhere else, which "
                  "is how _check_registration_order.py sat broken and unread for "
                  "its whole life" % name)

    gate.summary("%d gates in _verify_all.py, %d listed in mcp_setup.txt, "
                 "counts agree across %d documents (%d prose + %d skill)"
                 % (count, len(listed), len(docs), len(COUNT_DOCS),
                    len(docs) - len(COUNT_DOCS)))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())


