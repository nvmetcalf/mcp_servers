"""Negative controls for code_insight._import_probe.

Restored 2026-11-28 from a surviving copy found in _scratch/. It had been deleted
from the project root along with the other gate scripts, which meant the suite
reported [MISSING] for "an opt-in package import cannot wedge the server" -- a
property mcp_setup.txt still claims.

The point of this file is that the timeout path is exercised for real, and that the
honest limitation is stated in the results rather than glossed: the child bounds the
hang and the sys.modules pollution, but it does NOT stop the module from having side
effects. The last control asserts the marker file WAS created, because a control that
quietly proves nothing is the failure mode this project keeps hitting -- a timeout
alone is equally consistent with "the child never started at all".

The blocking module is generated here rather than committed, so the control travels
with the test and cannot rot into a file nobody deletes. It is generated inside
_scratch/, the one directory a cleanup may delete without asking.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

SANDBOX = _workspace.scratch_dir()
# The probe spawns a child that inherits this process's sys.path, so the planted
# module is only importable if the scratch directory is on it. Without this line the
# blocking-import control fails with ModuleNotFoundError, and control 6 is the check
# that says so rather than letting a "timed out" shape pass on a module that never
# existed.
if SANDBOX not in sys.path:
    sys.path.insert(0, SANDBOX)
BLOCKER = os.path.join(SANDBOX, "_plant_hang_mod.py")
MARKER = os.path.join(SANDBOX, "_plant_hang_marker.txt")

# Written, not committed: the control must travel with the gate.
BLOCKER_SOURCE = (
    "import os, time\n"
    "open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"
    " '_plant_hang_marker.txt'), 'w').write('child ran\\n')\n"
    "time.sleep(30)\n"
)

# Short enough that a 30s sleep is unambiguously a timeout rather than a slow
# import, long enough that a real import of a small module finishes inside it.
PROBE_TIMEOUT_SECONDS = 3


def cleanup():
    for path in (BLOCKER, MARKER):
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            # A marker we cannot remove is reported by whoever needed it; removing
            # it is not a precondition for the rest of the gate.
            pass


def selftest() -> str:
    """Prove the harness can tell a hang from a normal import.

    Without this, "blocking import returns on timeout" could pass because the child
    failed to start for an unrelated reason -- the same class of false pass this
    file exists to catch.
    """
    import code_insight as ci
    benign = ci._import_probe("json")
    if "dump" not in (benign.get("public_names") or []):
        raise AssertionError("benign stdlib probe stopped returning names: %r"
                             % (benign.get("import_error"),))
    bogus = ci._import_probe("not a module")
    if "import_error" not in bogus:
        raise AssertionError("an invalid module name was accepted")
    return "benign stdlib probe returned names; invalid name refused"


def main() -> int:
    gate = gl.main_gate("_import_probe_test.py")
    gate.run_selftest(selftest)

    _workspace.ensure(SANDBOX)
    if not os.path.isdir(SANDBOX):
        gate.abort("scratch directory %s does not exist and could not be created"
                   % SANDBOX)

    with open(BLOCKER, "w", encoding="utf-8") as handle:
        handle.write(BLOCKER_SOURCE)
    if os.path.exists(MARKER):
        os.remove(MARKER)

    import code_insight as ci

    checks = []
    try:
        # 1. The benign case the smoke suite relies on must still work.
        res = ci._import_probe("json")
        checks.append((
            "benign stdlib import still returns names",
            "public_names" in res and "dump" in res["public_names"],
            res.get("import_error",
                    "names=%d" % len(res.get("public_names", [])))))

        # 2. A name that cannot be a module is refused without spawning anything.
        res = ci._import_probe("not a module")
        checks.append(("invalid module name refused", "import_error" in res,
                       res.get("import_error", "UNREFUSED")))

        # 3. A genuinely absent package is reported, not raised.
        res = ci._import_probe("definitely_not_a_pkg_xyz")
        checks.append(("absent package reported",
                       "ModuleNotFoundError" in res.get("import_error", ""),
                       res.get("import_error", "UNREPORTED")))

        # 4. The load-bearing one: a blocking import must return on the timeout.
        ci.IMPORT_TIMEOUT_SECONDS = PROBE_TIMEOUT_SECONDS
        started = time.time()
        res = ci._import_probe("_plant_hang_mod")
        elapsed = time.time() - started
        checks.append((
            "blocking import returns on timeout, not forever",
            "timed out" in res.get("import_error", "") and elapsed < 15,
            "%.1fs -- %s" % (elapsed, res.get("import_error", "UNREPORTED"))))

        # 5. The parent must not have inherited the blocked module.
        inherited = "_plant_hang_mod" in sys.modules
        checks.append(("parent sys.modules untouched", not inherited,
                       "LEAKED into parent sys.modules" if inherited else "absent"))

        # 6. The honest limit: the child DID run, side effects and all. If this
        #    fails, control 4 proved nothing about whether code executed.
        checks.append((
            "child really executed (blast radius bounded, not eliminated)",
            os.path.exists(MARKER),
            "marker present=%s" % os.path.exists(MARKER)))
    finally:
        cleanup()

    for label, ok, detail in checks:
        if not ok:
            gate.fail("%s -- %s" % (label, str(detail)[:160]))

    gate.note("the child bounds the hang and the sys.modules pollution; it does NOT "
              "prevent module side effects -- control 6 asserts the marker landed")

    if gate.ok:
        gate.summary("all %d import-probe controls passed, including the one proving "
                     "the blocked child actually ran" % len(checks))
    else:
        gate.summary("%d of %d import-probe controls failed"
                     % (len(gate.failures), len(checks)))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

