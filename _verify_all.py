"""Run every validation gate and stream one honest report.

    python _verify_all.py                  run all gates
    python _verify_all.py --only hygiene   run gates whose label or script matches

Writes _scratch/_verify_report.txt, streaming one line per gate as it finishes, and
ends with an explicit trailer:

    [RUN STARTED] pid=... gates=28
    [PASS] rules name only real tools  (_check_rules.py)
    ...
    [RUN COMPLETE] pid=... gates=28 passed=28 failed=0 missing=0 verdict=PASS

THE TRAILER IS THE CONTRACT. A report with no `[RUN COMPLETE]` line was INTERRUPTED --
by a killed shell, a machine reboot, or the next foreground command this tool starts,
which stops whatever is still running. That is a different fact from a gate having
failed, and the two must not be conflated: the correct response to a missing trailer is
to rerun, never to report the unrun gates as passing or as broken. Hence the trailer is
written last and flushed, and the per-gate lines are flushed as they happen, so the last
line of a truncated report names exactly where it stopped.

A gate whose SCRIPT IS ABSENT is reported `[MISSING]` and counts against the verdict.
It is not skipped. Silently skipping a gate is how a suite shrinks to nothing while
still printing green: the deleted scripts in this list are a real gap in coverage, and
the only honest rendering is a failing line that names the file.

Each gate runs in its own subprocess with its own timeout, because a gate that hangs is
indistinguishable from a gate that passed until you wait forever, and one hanging gate
must not cost the other twenty results.
"""

import io
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _workspace  # noqa: E402

ROOT = _workspace.repo()
TEST = os.path.join(ROOT, "mcp_project_test")
REPORT_NAME = "_verify_report.txt"

# (label, script, args, cwd, timeout_seconds)
#
# Order is cheap-and-likely-to-fail first. The registry and smoke gates each take
# minutes because they complete a real handshake with all eighteen servers; putting
# them last means a fast failure is visible in seconds instead of minutes.
GATES = [
    ("rules name only real tools", "_check_rules.py", [], ROOT, 120),
    ("skills name only real tools", "_check_skills.py", [], ROOT, 120),
    ("setup doc matches real servers", "_check_setup_doc.py", [], ROOT, 120),
    ("no published file names a machine", "_check_portable_repo.py", [], ROOT, 300),
    ("the gate table, the doc list and the prose counts agree",
     "_check_gate_inventory.py", [], ROOT, 120),
    ("the registry matches what each server defines, and is sorted",
     "_check_registration_order.py", [], ROOT, 120),
    ("no unbound names in servers", "_check_bindings.py", [], ROOT, 180),
    ("no dead imports, swallowed exceptions or redefined names",
     "_check_hygiene.py", [], ROOT, 180),
    ("no network call bypasses the fetch guard",
     "_check_network_door.py", [], ROOT, 180),
    ("the fetch guard pins the address it validated", "_pin_test.py", [], ROOT, 300),
    ("the fetch guard's byte cap bounds the download",
     "_cap_test.py", [], ROOT, 300),
    ("the paper download streams to disk instead of buffering",
     "_stream_test.py", [], ROOT, 300),
    ("caller-supplied code is gated before it runs", "exec_guard.py", [], ROOT, 300),
    ("an opt-in package import cannot wedge the server",
     "_import_probe_test.py", [], ROOT, 300),
    ("the PHI guard is wired into every shard write path",
     "_check_phi_wiring.py", [], ROOT, 300),
    ("the guardrail layer is installed on every server and refuses for real",
     "_check_policy_wiring.py", [], ROOT, 600),
    ("the XNAT and LONI tools are off unless explicitly opted into",
     "_check_archives_disabled.py", [], ROOT, 300),
    ("a RAG model role can be served from another machine, safely",
     "_check_remote_models.py", [], ROOT, 300),
    ("the rule catalogue claims no more than the code enforces",
     "_check_rag_rules.py", [], ROOT, 300),
    ("no unsanctioned dangerous primitive",
     "_check_dangerous_primitives.py", [], ROOT, 180),
    ("no tool is a stub or truncates without saying so",
     "_check_no_silent_stubs.py", [], ROOT, 300),
    ("the VRAM device policy chooses GPU or CPU on measured free memory",
     "_check_device_policy.py", [], ROOT, 180),
    ("all servers import", "_validate_servers.py", [], ROOT, 1800),
    ("numeric results are correct", "_check_correctness.py", [], ROOT, 1800),
    ("numbers mean what their keys claim", "_domain_invariants.py", [], ROOT, 1800),
    ("paper ingest and math bridge behave", "_check_paper_math.py", [], ROOT, 1800),
    # "_smoke_run.py" is intentionally absent. It drives the tool-coverage plan
    # in mcp_project_test/project_plan.py, which belongs to a different project
    # and is not shipped here. Per-tool contract coverage is therefore NOT
    # checked in this repo; _generate_registry.py --check still proves every
    # registered tool answers a real tools/list, which is the weaker claim.
    ("registry matches the live servers", "_generate_registry.py", ["--check"],
     ROOT, 2400),
    ("settings file matches the setup doc", "_generate_settings.py", ["--check"],
     ROOT, 300),
]

# Gate-shaped scripts that live in the root and are deliberately NOT run here,
# each with the reason. _check_gate_inventory.py enforces this: a gate-shaped
# file that is neither in GATES nor in this table is a failure, because an
# unregistered gate is coverage that exists on disk and nowhere else, and it
# rots exactly the way _check_registration_order.py did -- written, self-tested,
# never run, and eventually wrong about the thing it was checking.
STANDALONE = []


def emit(stream, text):
    stream.write(text + "\n")
    stream.flush()
    try:
        print(text)
    except UnicodeEncodeError:
        # A console codepage that cannot render a box character must not cost the
        # report; the file is the durable copy and is written as UTF-8.
        print(text.encode("ascii", "replace").decode("ascii"))


def crash_block(lines, cap=16):
    """The traceback in a gate's output, header included, or an empty list.

    run_gate used to hand back only the last six lines of a failing gate. For a
    crash those six are the tail of the stack plus the exception message, while
    the header and the frames naming the file and line that raised sit ABOVE them
    and were dropped. That is how a torn-write bug in _cap_test.py reached the
    report as "JSONDecodeError: Extra data: line 1 column 8" with nothing naming
    the gate at all, and it was then misdiagnosed as a port collision on servers
    that gate never binds. A crash report that cannot say where it crashed is not
    a report.
    """
    starts = [index for index, line in enumerate(lines)
              if line.startswith("Traceback (most recent call last)")]
    if not starts:
        return []
    block = lines[starts[-1]:]
    if len(block) > cap:
        keep = cap // 2
        block = (block[:keep]
                 + ["... %d frame line(s) elided ..." % (len(block) - cap)]
                 + block[-(cap - keep):])
    return block


def run_gate(label, script, args, cwd, timeout):
    """(status, detail_lines) for one gate. status is PASS/FAIL/TIMEOUT/MISSING."""
    path = script if os.path.isabs(script) else os.path.join(cwd, script)
    if not os.path.isfile(path):
        # Some gates live in mcp_project_test/ and are declared ROOT-relative for
        # readability. Resolve both before declaring a gate missing, so a relocation
        # cannot be reported as an absent control.
        alt = os.path.join(TEST, os.path.basename(script))
        if os.path.isfile(alt):
            path = alt
    if not os.path.isfile(path):
        return "MISSING", ["gate script absent: %s" % script,
                           "this property is NOT being checked; the suite cannot "
                           "claim it"]
    try:
        proc = subprocess.run(
            [sys.executable, path] + list(args), cwd=cwd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ["did not finish within %ds" % timeout]
    except OSError as exc:
        return "FAIL", ["could not run: %s" % exc]
    out = proc.stdout.decode("utf-8", errors="replace").rstrip()
    lines = out.splitlines()
    nonblank = [ln for ln in lines if ln.strip()]
    if proc.returncode == 0:
        # The gate's own summary line is the useful part, not its whole log.
        return "PASS", nonblank[-2:]
    # A non-zero exit is the commonest way a gate fails, and this path used to fall
    # off the end of the function returning None. `status, detail = run_gate(...)` in
    # main() then raised TypeError, so the runner died mid-report with no
    # [RUN COMPLETE] trailer -- which this file's own docstring defines as
    # "INTERRUPTED, go rerun, do not report failures". A genuine gate failure was
    # therefore indistinguishable from a killed shell, permanently, and rerunning
    # reproduced the same crash. Every recorded run of this suite has failed=0, so
    # nothing ever exercised the branch until 2026-11-29.
    #
    # FAIL lines first: they name the finding, and the summary line alone would say
    # only "3 check(s) failed" while the reason sat further up the log.
    fails = [ln for ln in nonblank if ln.startswith("FAIL:")][-5:]
    crash = crash_block(nonblank)
    if crash:
        # The gate did not report a failure, it died. Its own FAIL lines cannot
        # exist, so the only useful detail is the stack -- header and frames, not
        # just the exception line the old six-line tail happened to keep.
        detail = list(crash)
        if nonblank[-1] not in detail:
            detail.append(nonblank[-1])
        return "FAIL", detail
    tail = (fails + nonblank[-1:]) if fails else (
        nonblank[-6:] or ["gate produced no output; exit code %d"
                          % proc.returncode])
    return "FAIL", tail


SELFTEST_CASES = (
    # (name, source, expected status, strings the detail MUST contain)
    ("runner-pass", "print('finding')\nprint('all good')\nraise SystemExit(0)\n",
     "PASS", []),
    ("runner-fail", "print('FAIL: planted')\nprint('1 check(s) failed')\n"
     "raise SystemExit(1)\n", "FAIL", ["planted"]),
    ("runner-timeout", "import time\ntime.sleep(30)\n", "TIMEOUT", []),
    # A gate that dies rather than reporting. The detail must name the raising
    # function, which is the frame the old six-line tail threw away.
    ("runner-crash", "def raiser_frame():\n    raise ValueError('boom')\n"
     "raiser_frame()\n", "FAIL", ["ValueError: boom", "raiser_frame"]),
)


def selftest_runner():
    """Prove the runner can render PASS, FAIL and TIMEOUT before trusting them.

    Same principle the gates run on their own detectors: a control that cannot fail
    reports a clean sheet either way. Here the thing under test is the runner's own
    verdict plumbing, and the failure it guards against is the one already recorded
    in run_gate -- a status path that raises instead of reporting, which turns a real
    failure into an apparently interrupted run. The fourth case is the newer one: a
    gate that crashes must come back naming WHERE it crashed, because a report that
    says only "JSONDecodeError" got a harness bug attributed to the wrong subsystem.
    Costs four short subprocesses.
    """
    _workspace.ensure(_workspace.scratch_dir())
    problems = []
    for name, source, expected, required in SELFTEST_CASES:
        path = _workspace.report_path("_runner_selftest_%s.py" % name)
        with io.open(path, "w", encoding="utf-8") as handle:
            handle.write(source)
        try:
            status, detail = run_gate(name, path, [], ROOT,
                                      2 if expected == "TIMEOUT" else 30)
        except Exception as exc:  # noqa: BLE001 - the whole point is to catch this
            problems.append("%s raised %s: %s"
                            % (name, type(exc).__name__, exc))
            continue
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        if status != expected:
            problems.append("%s rendered %s, expected %s (%s)"
                            % (name, status, expected, detail))
        missing = [needle for needle in required
                   if not any(needle in line for line in detail)]
        if missing:
            # A FAIL that loses the finding, or a crash that loses the frame, is
            # nearly as bad as no FAIL at all -- it sends the reader off to fix
            # whatever the exception's vocabulary happens to suggest.
            problems.append("%s reported %s but dropped %r from the detail; the "
                            "runner must show what the gate found, and where a "
                            "crashed gate died" % (name, status, missing))
    # And the fourth status, which needs no subprocess: a script that is not there.
    status, _detail = run_gate("absent", _workspace.report_path(
        "_runner_selftest_no_such_gate.py"), [], ROOT, 5)
    if status != "MISSING":
        problems.append("runner-absent rendered %s, expected MISSING" % status)
    return problems

def selected(argv):
    """The gates to run. `--only SUBSTR` filters by label or script, case-insensitive."""
    if "--only" not in argv:
        return list(GATES)
    needle = argv[argv.index("--only") + 1].lower()
    return [g for g in GATES
            if needle in g[0].lower() or needle in g[1].lower()]


def main() -> int:
    argv = sys.argv[1:]
    gates = selected(argv)
    if not gates:
        print("no gate matched --only %r" % argv)
        return 2

    _workspace.ensure(_workspace.scratch_dir())
    report = _workspace.report_path(REPORT_NAME)
    counts = {"PASS": 0, "FAIL": 0, "TIMEOUT": 0, "MISSING": 0}
    missing_scripts = []

    with io.open(report, "w", encoding="utf-8", newline="\r\n") as out:
        emit(out, "[RUN STARTED] pid=%d gates=%d started=%s"
             % (os.getpid(), len(gates),
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
        # Prove the plumbing that renders a verdict works before spending minutes
        # producing verdicts with it. If this fails, every line below it is unsound:
        # a gate that failed would be reported as an interrupted run, which is the
        # exact defect this self-test exists to catch.
        runner_problems = selftest_runner()
        if runner_problems:
            emit(out, "[FAIL] the runner cannot report a failure  (selftest)")
            for line in runner_problems:
                emit(out, "        %s" % line[:400])
            emit(out, "NO GATE RAN. The runner's own PASS/FAIL/TIMEOUT/MISSING "
                      "rendering is broken, so no verdict from this suite can be "
                      "trusted until it is fixed.")
            emit(out, "[RUN COMPLETE] pid=%d gates=%d passed=0 failed=1 missing=0 "
                 "verdict=FAIL" % (os.getpid(), len(gates)))
            return 1
        emit(out, "        runner self-test passed: PASS, FAIL, TIMEOUT and MISSING "
             "all render, a FAIL carries its finding, and a crash keeps the frame "
             "that names where it died")
        for index, (label, script, args, cwd, timeout) in enumerate(gates, 1):
            started = time.time()
            status, detail = run_gate(label, script, args, cwd, timeout)
            counts[status] += 1
            if status == "MISSING":
                missing_scripts.append(os.path.basename(script))
            elapsed = time.time() - started
            emit(out, "[%s] %d/%d %s  (%s)  [%.0fs]"
                 % (status, index, len(gates), label, script, elapsed))
            for line in detail:
                emit(out, "        %s" % line[:400])

        missing = counts["MISSING"]
        failed = counts["FAIL"] + counts["TIMEOUT"]
        emit(out, "")
        if failed:
            emit(out, "%d CHECK(S) FAILED, %d TIMEOUT"
                 % (counts["FAIL"], counts["TIMEOUT"]))
        elif missing:
            emit(out, "NO GATE FAILED. %d GATE(S) COULD NOT RUN BECAUSE THEIR SCRIPT "
                      "IS MISSING, SO THIS IS NOT A CLEAN SUITE" % missing)
        else:
            emit(out, "ALL CHECKS PASSED")
        if missing_scripts:
            emit(out, "missing gate scripts: %s" % ", ".join(sorted(missing_scripts)))
        # The trailer is the last thing written. If this process is killed before
        # here, the file ends mid-list and the reader can tell.
        emit(out, "[RUN COMPLETE] pid=%d gates=%d passed=%d failed=%d missing=%d "
                 "verdict=%s"
             % (os.getpid(), len(gates), counts["PASS"], failed, missing,
                "PASS" if (not failed and not missing) else "FAIL"))

    return 0 if (not counts["FAIL"] and not counts["TIMEOUT"]
                 and not counts["MISSING"]) else 1


if __name__ == "__main__":
    sys.exit(main())

