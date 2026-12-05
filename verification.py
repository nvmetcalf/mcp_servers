"""
verification.py -- turn "I think this is right" into "here is the evidence".

The most expensive mistakes in this project have not been crashes. They have been
results that were well-formed, plausible, and wrong: a coordinate conversion that
flipped the wrong axis, p-values rounded to a literal 0.0, a check that was
vacuously passing its own gate. Nothing else in the toolset catches those, because
the output looks fine. These tools attack correctness rather than validity.

verify_implementation_against_reference is the centrepiece: give it a candidate
implementation and an obviously-correct reference, and it hunts for the smallest
input where they disagree. A counterexample you can read is worth more than a
thousand passing cases.

SECURITY: verify_implementation_against_reference and benchmark_function_scaling
EXECUTE PYTHON SOURCE YOU PASS THEM. They used to do that with exec() into a
namespace containing __import__, which was measured to be arbitrary code
execution: a candidate_source of "import os" wrote a file to disk and read
os.environ. Both tools now gate the source through exec_guard before anything
runs -- no imports, no bare attribute reads, no dunder access, no names outside
the sandbox -- and the child executes against a builtins table that contains no
open, no __import__ and no getattr, so the common escapes have nothing to reach
even if the AST filter were stepped around.

That is a capability gate, not a kernel boundary. CPython has a history of
escape research; assume a determined attacker with a novel CPython bug still
gets out. The honest consequence is a rule, not a reassurance: pass these tools
your own code, and never code that arrived from outside. The guard makes the
accidental and the opportunistic case inert. It does not make hostile code safe
to run, and nobody should read it as permission to try.
"""

import json
import math
import os
import subprocess
import sys
import tempfile

import exec_guard
# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("verification")

MAX_TIMEOUT_SECONDS = 120.0
DEFAULT_TIMEOUT_SECONDS = 20.0
MAX_CASES = 20000
MAX_BENCHMARK_SECONDS = 60.0
RESULT_MARKER = "\n===RESULT===\n"


def _json_float(value, digits: int = 6):
    """Round to `digits` and map inf/nan to None (see data_analysis.py)."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return round(number, digits)


def _error(message) -> str:
    return json.dumps({"error": message})


def _run_child(script: str, timeout: float):
    """Run `script` in a fresh interpreter. Returns (returncode, stdout, stderr).

    A fresh process rather than a thread because a timeout has to be able to
    actually stop the work, and killing a thread cannot.
    """
    handle, path = tempfile.mkstemp(suffix=".py", prefix="_verify_child_")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as writer:
            writer.write(script)
        completed = subprocess.run(
            [sys.executable, path], capture_output=True, text=True,
            timeout=timeout, cwd=tempfile.gettempdir())
        return completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "child exceeded the timeout and was killed"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _child_result(out: str, err: str):
    """Pull the JSON payload out of the child's stdout, or explain its absence."""
    if RESULT_MARKER not in out:
        return None, _error("child produced no result. stderr tail: "
                            + (err.strip()[-1200:] or "(empty)"))
    try:
        return json.loads(out.split(RESULT_MARKER, 1)[1]), None
    except json.JSONDecodeError as exc:
        return None, _error(f"child returned unparsable result: {exc}")


# Shared preamble for the children that execute caller code. It execs each source
# into its own namespace and compares results as typed trees, so 1, 1.0 and True
# stay three different answers.
_HARNESS = r'''
import json, math, random, sys, time, traceback
sys.setrecursionlimit(10000)

def _emit(payload):
    sys.stdout.write("\n===RESULT===\n")
    sys.stdout.write(json.dumps(payload, default=str))
    sys.stdout.flush()

# The parent injected SAFE_BUILTIN_NAMES straight out of exec_guard, so the
# child's sandbox and the parent's gate are one table rather than two lists
# that quietly drift apart. __builtins__ is replaced wholesale: no open, no
# __import__, no getattr, so code that somehow stepped past the AST gate still
# has nothing to reach.
_b = __builtins__ if isinstance(__builtins__, dict) else vars(__builtins__)
_SANDBOX_BASE = {"__builtins__": {n: _b[n] for n in SAFE_BUILTIN_NAMES
                                  if n in _b}}
# The module list is injected rather than hardcoded here, so the parent's gate
# and this sandbox cannot disagree about what is importable. Hardcoding
# math/json was measured to break benchmark_function_scaling the moment
# exec_guard admitted random: the gate allowed the name and the sandbox then
# raised NameError for it -- the two halves of one feature drifting apart is
# exactly how a security change turns into a broken tool.
for _name in ALLOWED_MODULE_NAMES:
    try:
        _SANDBOX_BASE[_name] = __import__(_name)
    except ImportError:
        pass


def _sandbox(extra=None):
    ns = dict(_SANDBOX_BASE)
    if extra:
        ns.update(extra)
    return ns


def _load(name):
    ns = _sandbox()
    ns["__name__"] = "_src_" + name
    try:
        exec(SOURCES[name], ns)
    except Exception:
        return None, traceback.format_exc(limit=6)
    fn = ns.get(FUNCTION_NAME)
    if fn is None or not callable(fn):
        return None, "source defines no callable named %r" % FUNCTION_NAME
    return fn, None

def _clean(value):
    """Make a result comparable AND json-serialisable, preserving its type."""
    try:
        if isinstance(value, (list, tuple)):
            return [type(value).__name__] + [_clean(v) for v in value]
        if isinstance(value, dict):
            return ["dict"] + sorted((str(k), _clean(v))
                                     for k, v in value.items())
        if isinstance(value, (set, frozenset)):
            return ["set"] + sorted(str(v) for v in value)
    except Exception:
        return ["unreprable"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", value]
    if isinstance(value, float):
        return ["float", value if math.isfinite(value) else str(value)]
    if isinstance(value, complex):
        return ["complex", value.real, value.imag]
    return [type(value).__name__, repr(value)]

def _close(a, b, tol):
    """Compare two _clean() trees with a relative numeric tolerance."""
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b) or (a and b and a[0] != b[0]):
            return False
        if len(a) == 1:
            return True
        if a[0] == "float" and isinstance(a[1], float) and isinstance(b[1], float):
            if a[1] == b[1]:
                return True
            scale = max(abs(a[1]), abs(b[1]), 1e-300)
            return abs(a[1] - b[1]) <= tol * scale
        return all(_close(x, y, tol) for x, y in zip(a[1:], b[1:]))
    if isinstance(a, list) != isinstance(b, list):
        return False
    return a == b

def _call(fn, args):
    try:
        return ("ok", _clean(fn(*args)))
    except Exception as exc:
        return ("raised", type(exc).__name__)
'''


@mcp.tool()
def verify_implementation_against_reference(
    function_name: str,
    candidate_source: str,
    reference_source: str = "",
    input_cases_json: str = "[]",
    case_generator: str = "",
    random_case_count: int = 0,
    tolerance: float = 1e-09,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> str:
    """
    Differential-test a function against a reference and return the smallest
    input where they disagree.

    Both sources must define `function_name`. Pass a reference_source that is
    obviously correct -- the slow brute-force version, the textbook formula
    written out literally, or a call into a library you already trust. Speed does
    not matter here; being evidently right does. Leave reference_source empty and
    the tool can only check that the candidate runs without raising, which says
    nothing at all about whether the answer is right.

    Cases come from input_cases_json (a JSON array of argument lists, always run
    first and reported by index) plus optional randomised ones: set case_generator
    to a Python expression that is handed an `rng` (random.Random) and returns one
    argument list, and random_case_count to how many to draw. For a 3-vector:
    "[rng.uniform(-1e6, 1e6) for _ in range(3)]".

    Returns the smallest failing case -- shortest argument list, then numerically
    smallest -- because that is the one you can actually reason about. Numeric
    comparison is relative to `tolerance`; everything else must match exactly,
    including the result TYPE, so 1, 1.0 and True are three different answers. A
    case where one side raises and the other returns is also a mismatch: agreeing
    on the answer but not on when to error is still a bug.

    Executes both sources in a subprocess with a timeout, after gating them
    through exec_guard: no imports beyond math/json/random, no bare attribute
    reads, no dunder access, no names outside the sandbox, and a builtins table
    with no open, __import__ or getattr in it. That makes the tools refuse code
    that reaches outside its own computation. It is a capability gate and not a
    kernel boundary -- pass your own code, never code that arrived from outside.
    """
    if not function_name.strip():
        return _error("function_name is required.")
    if not candidate_source.strip():
        return _error("candidate_source is empty.")
    self_check = not reference_source.strip()
    if self_check:
        reference_source = candidate_source

    # Gate every piece of caller-supplied source BEFORE it is written to a file
    # and handed to an interpreter. This is the check that was missing: the
    # child used to exec whatever arrived, in a namespace that held
    # __import__, so "import os" at the top of candidate_source was simply a
    # feature. Refusing here rather than inside the child means the caller gets
    # a reason naming the construct, instead of a stack trace from a sandbox.
    for label, source in (("candidate_source", candidate_source),
                          ("reference_source", reference_source)):
        if not source.strip():
            continue
        try:
            exec_guard.guard_source(source, function_name=function_name)
        except exec_guard.GuardError as exc:
            return _error("%s was refused: %s" % (label, exc))
    if case_generator.strip():
        try:
            exec_guard.guard_expression(case_generator, extra_names=("rng",))
        except exec_guard.GuardError as exc:
            return _error("case_generator was refused: %s" % exc)

    try:
        cases = json.loads(input_cases_json) if input_cases_json.strip() else []
    except json.JSONDecodeError as exc:
        return _error(f"input_cases_json is not valid JSON: {exc}")
    if not isinstance(cases, list):
        return _error("input_cases_json must be a JSON array of argument lists.")
    if any(not isinstance(case, list) for case in cases):
        return _error("every entry in input_cases_json must itself be an array "
                      "of arguments.")

    try:
        random_case_count = max(0, int(random_case_count))
    except (TypeError, ValueError):
        return _error("random_case_count must be an integer.")
    if random_case_count and not case_generator.strip():
        return _error("random_case_count needs a case_generator expression to "
                      "produce the arguments from.")
    if len(cases) + random_case_count > MAX_CASES:
        return _error(f"too many cases: {len(cases) + random_case_count} exceeds "
                      f"the {MAX_CASES} cap.")

    try:
        tolerance = float(tolerance)
    except (TypeError, ValueError):
        return _error("tolerance must be a number.")
    if not (0 <= tolerance < 1):
        return _error("tolerance must lie in [0, 1).")

    try:
        timeout = min(max(float(timeout_seconds), 0.5), MAX_TIMEOUT_SECONDS)
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT_SECONDS

    script = (
        "SAFE_BUILTIN_NAMES = "
        + repr(sorted(exec_guard.SAFE_BUILTIN_NAMES)) + "\n"
        "ALLOWED_MODULE_NAMES = "
        + repr(sorted(exec_guard.ALLOWED_MODULES)) + "\n"
        "SOURCES = " + repr({"candidate": candidate_source,
                             "reference": reference_source}) + "\n"
        "FUNCTION_NAME = " + repr(function_name) + "\n"
        "FIXED_CASES = " + repr(cases) + "\n"
        "GENERATOR = " + repr(case_generator) + "\n"
        "RANDOM_COUNT = " + repr(random_case_count) + "\n"
        "TOL = " + repr(tolerance) + "\n"
        "SELFCHECK = " + repr(self_check) + "\n"
        + _HARNESS + r'''
cand, err = _load("candidate")
if err:
    _emit({"error": "candidate_source failed to load: " + err})
    sys.exit(0)
ref = cand
if not SELFCHECK:
    ref, err = _load("reference")
    if err:
        _emit({"error": "reference_source failed to load: " + err})
        sys.exit(0)

collected = [("explicit case %d" % i, args) for i, args in enumerate(FIXED_CASES)]

if RANDOM_COUNT:
    rng = random.Random(20250101)
    drawn = 0
    attempts = 0
    while drawn < RANDOM_COUNT and attempts < RANDOM_COUNT * 20:
        attempts += 1
        try:
            args = eval(GENERATOR, _sandbox({"rng": rng}))
        except Exception as exc:
            _emit({"error": "case_generator raised on attempt %d: %s: %s"
                   % (attempts, type(exc).__name__, exc)})
            sys.exit(0)
        if not isinstance(args, list):
            args = [args]
        collected.append(("random case %d" % drawn, args))
        drawn += 1


def _size(args):
    """Recursive (element_count, numeric_magnitude); nested args must count."""
    def _measure(value):
        if isinstance(value, bool):
            return (1, 1.0)
        if isinstance(value, (int, float)):
            try:
                magnitude = abs(float(value))
            except (OverflowError, ValueError):
                magnitude = 0.0
            return (1, magnitude)
        if isinstance(value, (list, tuple, set, frozenset)):
            parts = [_measure(item) for item in value]
            return (1 + sum(p[0] for p in parts), sum(p[1] for p in parts))
        if isinstance(value, dict):
            parts = [_measure(item) for item in value.values()]
            return (1 + sum(p[0] for p in parts), sum(p[1] for p in parts))
        return (1, float(len(repr(value))))
    counts = [_measure(arg) for arg in args]
    return (sum(c[0] for c in counts), sum(c[1] for c in counts))


mismatches = []
for label, args in collected:
    c_status, c_value = _call(cand, args)
    r_status, r_value = _call(ref, args)
    if c_status == "raised" and r_status == "raised":
        continue  # both refusing the input counts as agreement
    if c_status != r_status or not _close(c_value, r_value, TOL):
        mismatches.append({
            "case": label,
            "args": args,
            "candidate": ("raised " + str(c_value) if c_status == "raised"
                          else json.dumps(c_value, default=str)),
            "reference": ("raised " + str(r_value) if r_status == "raised"
                          else json.dumps(r_value, default=str)),
            "_size": _size(args),
        })

mismatches.sort(key=lambda m: m["_size"])
for m in mismatches:
    del m["_size"]

_emit({
    "function_name": FUNCTION_NAME,
    "self_check_only": SELFCHECK,
    "cases_run": len(collected),
    "mismatch_count": len(mismatches),
    "verdict": "MISMATCH" if mismatches else "MATCH",
    "smallest_counterexample": (mismatches[0] if mismatches else None),
    "other_mismatches": mismatches[1:15],
    "note": ("reference_source was empty, so this only shows the candidate ran "
             "without raising on these inputs." if SELFCHECK else
             "Result types are compared, so int/float/bool are distinct."),
})
''')

    code, out, err = _run_child(script, timeout + 5)
    if code == 124:
        return _error(f"verification exceeded {timeout + 5}s and was killed. "
                      f"Lower random_case_count or the work per case.")
    parsed, problem = _child_result(out, err)
    if problem:
        return problem
    if "error" in parsed:
        return json.dumps(parsed, indent=2)
    parsed["stderr_tail"] = err.strip()[-400:] or "NONE"
    return json.dumps(parsed, indent=2)


@mcp.tool()
def benchmark_function_scaling(
    function_name: str,
    function_source: str,
    sizes_json: str,
    repetitions: int = 5,
    timeout_seconds: float = 30.0,
) -> str:
    """
    Measure how a function's runtime grows with input size and name the curve.

    function_source must define `function_name(n)` that builds its own workload
    from n, e.g. `def build(n): return sorted(range(n))`. Each size runs
    `repetitions` times and the BEST time is kept, which rejects scheduler noise
    and page faults; the spread is reported so you can see the machine fighting
    you rather than your algorithm.

    The growth rate is a least-squares fit of log(time) on log(n), so
    `power_law_exponent` is close to the big-O you would write: ~0 constant, ~1
    linear, ~2 quadratic, ~3 cubic. `fit_r_squared` tells you whether to believe
    it -- under about 0.90 the exponent is fiction, usually because the sizes are
    too small for the asymptote to have arrived or a constant term dominates.
    `log_linear_fit_r_squared` is fitted alongside so an O(n log n) sort is not
    quietly sold to you as linear.

    Stops and says so if the budget runs out instead of fitting a confident
    number from two points. Executes your source in a subprocess, gated through
    exec_guard first: no imports beyond math/json/random, no bare attribute
    reads, no dunder access. See this module's docstring for what that does and
    does not protect against.
    """

    if not function_name.strip():
        return _error("function_name is required.")
    if not function_source.strip():
        return _error("function_source is empty.")
    # Same gate as verify_implementation_against_reference: this tool also execs
    # caller source in a child, so it gets the same refusal rather than a
    # smaller one. Two tools that run user code must not disagree about what
    # they are willing to run.
    try:
        exec_guard.guard_source(function_source, function_name=function_name)
    except exec_guard.GuardError as exc:
        return _error("function_source was refused: %s" % exc)
    try:
        sizes = json.loads(sizes_json)
    except json.JSONDecodeError as exc:
        return _error(f"sizes_json is not valid JSON: {exc}")
    if not isinstance(sizes, list) or not sizes:
        return _error("sizes_json must be a non-empty JSON array of numbers.")
    try:
        clean_sizes = sorted({int(float(item)) for item in sizes})
    except (TypeError, ValueError):
        return _error("every sizes_json entry must be a number.")
    if any(item <= 0 for item in clean_sizes):
        return _error("sizes must be positive.")
    if len(clean_sizes) < 3:
        return _error("need at least 3 distinct sizes to fit a growth curve; "
                      "fewer cannot separate n from n log n.")
    if len(clean_sizes) > 24:
        return _error("use at most 24 sizes.")
    try:
        repetitions = max(1, min(int(repetitions), 50))
    except (TypeError, ValueError):
        return _error("repetitions must be an integer.")
    try:
        budget = min(max(float(timeout_seconds), 1.0), MAX_BENCHMARK_SECONDS)
    except (TypeError, ValueError):
        budget = 30.0

    script = (
        # The harness builds its sandbox from this table, so every script that
        # appends _HARNESS has to inject it. Missing here was measured: the
        # benchmark child died with NameError on _SANDBOX_BASE and the tool
        # reported "child produced no result" -- a broken tool wearing the mask
        # of a refused one.
        "SAFE_BUILTIN_NAMES = "
        + repr(sorted(exec_guard.SAFE_BUILTIN_NAMES)) + "\n"
        "ALLOWED_MODULE_NAMES = "
        + repr(sorted(exec_guard.ALLOWED_MODULES)) + "\n"
        "SOURCES = {'candidate': " + repr(function_source) + "}\n"
        "FUNCTION_NAME = " + repr(function_name) + "\n"
        "SIZES = " + repr(clean_sizes) + "\n"
        "REPS = " + repr(repetitions) + "\n"
        "BUDGET = " + repr(budget) + "\n"
        + _HARNESS + r'''
import numpy as _np

fn, err = _load("candidate")
if err:
    _emit({"error": "function_source failed to load: " + err})
    sys.exit(0)

rows = []
started = time.time()
aborted = None
for n in SIZES:
    if time.time() - started > BUDGET:
        aborted = ("stopped after %d of %d sizes; the largest ones were never "
                   "measured" % (len(rows), len(SIZES)))
        break
    times = []
    failure = None
    for _ in range(REPS):
        try:
            t0 = time.perf_counter()
            fn(n)
            times.append(time.perf_counter() - t0)
        except Exception as exc:
            failure = "%s: %s" % (type(exc).__name__, exc)
            break
    if failure:
        aborted = "function raised at n=%d: %s" % (n, failure)
        break
    if not times:
        continue
    rows.append({"n": n, "best_seconds": min(times),
                 "median_seconds": sorted(times)[len(times) // 2],
                 "worst_seconds": max(times)})

if len(rows) < 3:
    _emit({"error": "only %d usable size(s) measured, not enough to fit a "
                    "curve. %s" % (len(rows), aborted or "")})
    sys.exit(0)

ns = _np.array([r["n"] for r in rows], dtype=float)
ts = _np.array([max(r["best_seconds"], 1e-9) for r in rows], dtype=float)


def _fit(x, y):
    """Least-squares line; returns (slope, r_squared)."""
    slope, intercept = _np.polyfit(x, y, 1)
    pred = slope * x + intercept
    ss_res = float(((y - pred) ** 2).sum())
    ss_tot = float(((y - y.mean()) ** 2).sum())
    return float(slope), (1.0 - ss_res / ss_tot if ss_tot > 0 else 0.0)


power_exp, power_r2 = _fit(_np.log(ns), _np.log(ts))
ll_exp, ll_r2 = _fit(_np.log(ns * _np.log(ns)), _np.log(ts))

if max(power_r2, ll_r2) < 0.90:
    verdict = ("inconclusive -- neither model fits, so the sizes are probably "
               "too small for the asymptote or a constant term dominates")
elif ll_r2 > power_r2 + 0.02:
    verdict = "n log n"
elif power_exp < 0.25:
    verdict = "roughly constant"
elif power_exp < 1.35:
    verdict = "roughly linear"
elif power_exp < 2.35:
    verdict = "quadratic"
elif power_exp < 3.35:
    verdict = "cubic"
elif power_exp > 4.0:
    verdict = "super-polynomial -- look for an accidental exponential"
else:
    verdict = "power law n^%.2f" % power_exp

_emit({
    "function_name": FUNCTION_NAME,
    "measurements": rows,
    "power_law_exponent": round(power_exp, 3),
    "fit_r_squared": round(power_r2, 4),
    "log_linear_fit_r_squared": round(ll_r2, 4),
    "verdict": verdict,
    "repetitions": REPS,
    "budget_seconds": BUDGET,
    "aborted": aborted or "NONE",
    "caveat": "best-of-N wall time in one warm process. Good for finding an "
              "accidental n**2, not for publishing timings.",
})
''')

    code, out, err = _run_child(script, budget + 15)
    if code == 124:
        return _error(f"benchmark exceeded {budget + 15}s and was killed.")
    parsed, problem = _child_result(out, err)
    if problem:
        return problem
    if "error" in parsed:
        return json.dumps(parsed, indent=2)
    for row in parsed.get("measurements", []):
        for key in ("best_seconds", "median_seconds", "worst_seconds"):
            row[key] = _json_float(row[key], 9)
    return json.dumps(parsed, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "verification")
if __name__ == "__main__":
    mcp.run(transport="stdio")

