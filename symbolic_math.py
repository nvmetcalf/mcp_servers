"""
symbolic_math.py -- exact symbolic mathematics.

These wrap SymPy, which is not worth re-deriving per request, and every tool
returns an exact string alongside a LaTeX form so a result can go straight into
a paper. Exactness is the point: '1/3' and 'sqrt(2)' survive rather than being
flattened to floats.

Removed in an earlier pass: the AntiLoopCircuitBreaker that hashed the previous
call's arguments and hard-failed the third identical call in a row. Legitimate
workflows re-run the same query to verify a result or to retry after an
unrelated error, Cline already has its own repeated-call detection, and a global
"last call" hash never caught an alternating A/B/A/B loop anyway.
"""

import json
import math
import re

import sympy as sp
from sympy.parsing.sympy_parser import (
    parse_expr,
    standard_transformations,
    implicit_multiplication_application,
    convert_xor,
)

import exec_guard
# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("symbolic-math")


TRANSFORMATIONS = standard_transformations + (
    implicit_multiplication_application,
    convert_xor,
)

# sympy's parser eval()s whatever its transformations hand back, and eval()
# silently inserts __builtins__ into any globals mapping that does not already
# have it. So passing a "restricted" global_dict without that key is not a
# restriction at all -- the builtins come straight back and __import__ is
# reachable again. The key has to be present AND empty.
#
# sympy's own namespace is kept rather than a hand-picked subset: pruning it
# would turn an unknown name like factorial into a Symbol by the auto_symbol
# transformation, and the expression would then evaluate to something else
# entirely -- a silently wrong answer, which is worse than a refused one.
PARSER_GLOBALS = {name: value for name, value in vars(sp).items()
                  if not name.startswith("__")}
# sympy's own default globals carried the Python builtins, and the parser
# resolves a name against them before falling back to Symbol. Dropping them all
# silently changed answers rather than refusing: 'min(2, 5)' stopped being a
# call, became a Symbol times a tuple under implicit multiplication, and raised
# a TypeError that names nothing relevant. Measured, not theorised. So the safe
# builtins go back in explicitly, and __builtins__ stays pinned empty -- which
# is what keeps __import__, open and getattr unreachable.
PARSER_GLOBALS.update(exec_guard.SAFE_BUILTINS)
PARSER_GLOBALS["__builtins__"] = {}


def parse_math(expr_str: str):
    """Parse a human-typed expression, accepting '^' as exponentiation."""
    cleaned = str(expr_str).strip().replace("^", "**")
    # A formula is not code, but this line is about to eval() it. guard_formula
    # refuses the shapes a string needs in order to become code -- attribute
    # access, a dunder name, a call to something that is not a math function --
    # while still admitting '2x', which is the whole reason this tool does not
    # use ast.parse. See exec_guard's formula section for why global_dict alone
    # cannot do this job.
    exec_guard.guard_formula(cleaned)
    return parse_expr(cleaned, transformations=TRANSFORMATIONS,
                      global_dict=dict(PARSER_GLOBALS), local_dict={})

# Names sympy's parser resolves to a constant before this server can treat them
# as variables, and which do so SILENTLY -- no exception, just a different
# number. See _shadowed_names.
SHADOWED_BY_SYMPY = frozenset(("pi", "E", "I", "oo", "zoo", "nan"))


def _split_identifier_warning(expr_str, parsed):
    """Warn when implicit multiplication silently decomposed a name.

    TRANSFORMATIONS includes implicit_multiplication_application, which is what
    makes '2x' and 'E = m c^2' work. The cost is that a multi-letter name the
    caller meant as ONE variable -- 'ipd' for inter-pupillary distance, 'near'
    for the near plane -- parses as a product of single letters. The answer is
    then algebraically correct for a different formula and looks completely
    plausible, which is the worst kind of wrong: nothing downstream can tell.

    Only names that actually decomposed into their own letters are reported, so
    'pi' and 'E', which parse to constants rather than split symbols, stay quiet.
    """
    try:
        free = {str(s) for s in parsed.free_symbols}
    except (AttributeError, TypeError):
        return None
    split = []
    for match in re.finditer(r"[A-Za-z_][A-Za-z_0-9]*", str(expr_str)):
        token = match.group(0)
        if len(token) < 2 or token in free:
            continue
        if re.match(r"\s*\(", str(expr_str)[match.end():match.end() + 8]):
            continue                      # a function call such as sqrt(2)
        letters = {c for c in token if c.isalpha()}
        if letters and letters <= free:
            split.append("%s -> %s" % (token, "*".join(sorted(letters))))
    if not split:
        return None
    return ("implicit multiplication decomposed these names into single "
            "letters, so the result is a different formula than intended: %s. "
            "Use underscores (inter_pupillary_distance) or pass the name to "
            "math-bridge's parse_math_to_sympy, which binds every identifier "
            "as one symbol." % "; ".join(sorted(set(split))))



def _shadowed_names(expr_str, parsed):
    """Identifiers the caller wrote that sympy had already bound to a constant.

    The complement of _split_identifier_warning, which covers names that
    decomposed into single letters and deliberately stays quiet about names that
    became constants instead. `pi*r^2` with pi declared in [1,2] evaluated as
    pi=3.14159... and reported success: `pi` never reached free_symbols, so the
    caller's range was silently discarded and the expected values were for a
    different formula.

    `N`, `S`, `O`, `Q`, `beta`, `gamma`, `zeta` and `Lambda` are bound too, but
    they raise TypeError the moment the parser multiplies them by a Symbol, so
    they surface as a parse error. Ugly to read, but not silent, so they are not
    listed here -- this list is only the ones that produce a wrong NUMBER.
    """
    try:
        free = {str(s) for s in parsed.free_symbols}
    except (AttributeError, TypeError):
        return []
    hit = set()
    for match in re.finditer(r"[A-Za-z_][A-Za-z_0-9]*", str(expr_str)):
        token = match.group(0)
        if token in SHADOWED_BY_SYMPY and token not in free:
            hit.add(token)
    return sorted(hit)


def _combine_warnings(*messages):
    """Join warnings, or 'none' -- the sentinel this server already returns."""
    parts = [m for m in messages if m]
    return " ".join(parts) if parts else "none"


def _error(message, code: str = "ERROR") -> str:
    """The one failure envelope this server emits.

    It used to be json.dumps({"error": message}) and nothing else, which is a
    failure only a caller looking for the key "error" can see. Every other server
    in this fleet marks failure with ok or status, so a caller written against the
    fleet's convention read a symbolic-math failure as a success and then found no
    result fields. That is not hypothetical: a harness reported
    generate_test_vectors_from_formula as PASSING for several runs while the tool
    had been erroring on every call, because the payload carried no marker to find.

    ok:false is the marker. error_code names the failure so a caller can branch
    without pattern-matching an English sentence, and error stays for the readers
    that were already looking for it.
    """
    return json.dumps({"ok": False, "error": message, "error_code": code},
                      indent=2)


def _matrix_to_json(matrix) -> list:
    """
    Convert a SymPy Matrix to JSON-safe nested lists.

    Matrix.tolist() hands back raw SymPy numbers (One, Zero, Rational,
    Integer), none of which json.dumps() can serialise. Stringifying keeps the
    exact value -- '1/3' rather than 0.3333333333 -- which is the whole point of
    using a symbolic engine.
    """
    return [[str(entry) for entry in row] for row in matrix.tolist()]


@mcp.tool()
def solve_symbolic_equation(
    equation_str: str, variable_str: str = "x"
) -> str:
    """
    Solve an equation or expression symbolically.

    Accepts 'x**2 - 4', 'x**2 - 4 = 0' or 'E = m*c**2'. Returns exact roots
    (radicals/fractions preserved) plus a 12-digit numeric evaluation.
    """
    try:
        var = sp.Symbol(variable_str)

        if "=" in equation_str:
            lhs_str, rhs_str = equation_str.split("=", 1)
            target = sp.Eq(parse_math(lhs_str), parse_math(rhs_str))
        else:
            target = parse_math(equation_str)

        raw = sp.solve(target, var)

        # solve() returns a list, a dict, or a list of dicts depending on the
        # input shape; normalise all three into parallel exact/numeric lists.
        if isinstance(raw, dict):
            raw = [raw]

        exact, numeric = [], []
        for sol in raw:
            values = list(sol.values()) if isinstance(sol, dict) else [sol]
            for value in values:
                exact.append(str(value))
                try:
                    numeric.append(float(sp.N(value, 12)))
                except (TypeError, ValueError):
                    numeric.append(None)

        return json.dumps({
            "ok": True,
            "variable": variable_str,
            "solutions_count": len(exact),
            "exact_solutions": exact,
            "numeric_solutions": numeric,
            "warning": _split_identifier_warning(equation_str, target)
                       or "none",
        }, indent=2)
    except Exception as exc:
        return _error(f"Equation solver error: {exc}", "SOLVER_ERROR")


@mcp.tool()
def compute_calculus_derivative_integral(
    expression_str: str,
    variable_str: str = "x",
    operation: str = "derivative",
    lower_bound: str = "",
    upper_bound: str = "",
) -> str:
    """
    Symbolic derivative or integral. Pass bounds for a definite integral.

    operation: 'derivative' or 'integral'. Bounds accept expressions such as
    '0', 'pi', 'oo' or 'sqrt(2)'.
    """
    try:
        var = sp.Symbol(variable_str)
        expr = parse_math(expression_str)
        op = operation.lower().strip()

        if op == "derivative":
            result = sp.diff(expr, var)
        elif op == "integral":
            if lower_bound.strip() and upper_bound.strip():
                result = sp.integrate(
                    expr,
                    (var, parse_math(lower_bound), parse_math(upper_bound)),
                )
            else:
                result = sp.integrate(expr, var)
        else:
            return _error(f"Unsupported operation '{operation}'. "
                          f"Use 'derivative' or 'integral'.",
                          "UNSUPPORTED_OPERATION")

        absent = ""
        if var not in expr.free_symbols:
            # The number is defensible -- a partial derivative of an expression
            # that does not mention the variable is 0 -- but "warning: none" at
            # exactly the moment an assumption about an unbound name is doing all
            # the work is the wrong thing to report. A typo in variable_str ('t'
            # for 'x') produces this same confident zero, and the one field that
            # exists to carry the distinction was saying "nothing to flag".
            present = sorted(str(s) for s in expr.free_symbols)
            absent = (
                "VARIABLE_NOT_IN_EXPRESSION: '%s' does not appear in '%s'. The "
                "%s is 0 because the expression is constant in '%s', which is the "
                "correct reading -- and also exactly what a typo in variable_str "
                "produces. Free symbols actually present: %s."
                % (variable_str, expression_str,
                   "derivative" if op == "derivative" else "integral term",
                   variable_str,
                   ", ".join(present) if present
                   else "none, the expression is a constant"))

        # A definite integral across a pole has no value, and SymPy says so by
        # returning NaN. That used to be serialised as ok:true with
        # "warning: none", so the integral of 1/x over [-1, 1] reported a NaN
        # behind a success flag and any caller trusting `ok` propagated it
        # downstream as a number. NaN is SymPy declining to produce a value, so
        # it is now returned as the refusal it actually is.
        #
        # +/-oo is a different claim and is treated differently: that IS the
        # answer for a one-sided divergence (1/x^2 over [0, 1] returns oo), so it
        # stays a success -- but it no longer reports "warning: none" while doing
        # so.
        #
        # Two API facts this version of SymPy (1.14) forced, both verified
        # against the installed package rather than assumed: sp.finite and
        # sp.isnan do not exist, and S.NaN.is_finite is None rather than False.
        # Testing `is_finite is False` alone therefore misses NaN completely,
        # which is the one case this guard exists for.
        is_definite = bool(lower_bound.strip() and upper_bound.strip())
        what = "definite integral" if is_definite else "expression"
        is_nan = result.is_number and result is sp.S.NaN
        result_is_finite = None
        if result.is_number:
            result_is_finite = False if is_nan else bool(result.is_finite)

        if is_nan:
            return _error(
                "The %s evaluated to NaN, which is SymPy declining to produce "
                "a value rather than an answer. For a definite integral the "
                "usual cause is a pole inside the interval: 1/x over [-1, 1] "
                "diverges on both sides and yields NaN. Narrow the bounds to "
                "one side of the singularity, or evaluate a Cauchy principal "
                "value deliberately and label it as one." % what,
                "NON_FINITE_RESULT")

        divergence_note = ""
        if result_is_finite is False:
            divergence_note = (
                "RESULT_NOT_FINITE: the %s diverges to %s. That is SymPy's "
                "answer rather than a failure to evaluate one, but it is not a "
                "number and must not be used as one." % (what, str(result)))

        return json.dumps({
            "ok": True,
            "expression": expression_str,
            "operation": op,
            "variable": variable_str,
            "variable_in_expression": var in expr.free_symbols,
            "result": str(result),
            "result_latex": sp.latex(result),
            "result_numeric": (
                str(result.evalf(12)) if result.is_number else None
            ),
            "result_is_finite": result_is_finite,
            "warning": _combine_warnings(
                _split_identifier_warning(expression_str, expr), absent,
                divergence_note),
        }, indent=2)
    except Exception as exc:
        return _error(f"Calculus engine error: {exc}", "CALCULUS_ERROR")


@mcp.tool()
def simplify_and_factor_expression(
    expression_str: str, action: str = "simplify"
) -> str:
    """
    Rewrite an expression. action: 'simplify', 'expand', 'factor' or 'trigsimp'.
    """
    try:
        expr = parse_math(expression_str)
        act = action.lower().strip()

        operations = {
            "simplify": sp.simplify,
            "expand": sp.expand,
            "factor": sp.factor,
            "trigsimp": sp.trigsimp,
        }
        if act not in operations:
            return _error(f"Invalid action '{action}'. "
                          f"Choose from {sorted(operations)}.",
                          "INVALID_ACTION")

        result = operations[act](expr)
        return json.dumps({
            "ok": True,
            "original_expression": expression_str,
            "action_applied": act,
            "result": str(result),
            "result_latex": sp.latex(result),
            "warning": _split_identifier_warning(expression_str, expr)
                       or "none",
        }, indent=2)
    except Exception as exc:
        return _error(f"Simplification error: {exc}", "SIMPLIFY_ERROR")


@mcp.tool()
def matrix_linear_algebra_engine(matrix_json: str, operation: str) -> str:
    """
    Linear algebra on a matrix, returned as exact values plus LaTeX.

    matrix_json: nested list, e.g. '[[1, 2], [3, 4]]'. Entries accept SymPy
    expressions such as 'sqrt(2)' or 'pi', so results stay exact.
    operation: 'determinant', 'inverse', 'eigenvalues', 'rank' or 'rref'.
    """
    try:
        raw = json.loads(matrix_json)
        matrix = sp.Matrix(raw)
        op = operation.lower().strip()

        if matrix.rows != matrix.cols and op in (
            "determinant", "inverse", "eigenvalues"
        ):
            return _error(f"'{op}' requires a square matrix; "
                          f"got {matrix.rows}x{matrix.cols}.",
                          "SQUARE_MATRIX_REQUIRED")

        if op == "determinant":
            det = matrix.det()
            payload = {
                "operation": op,
                "determinant": str(det),
                "determinant_latex": sp.latex(det),
                "determinant_numeric": str(sp.N(det, 12)),
            }
        elif op == "inverse":
            inv = matrix.inv()
            payload = {
                "operation": op,
                "inverse_matrix": _matrix_to_json(inv),
                "inverse_latex": sp.latex(inv),
            }
        elif op == "eigenvalues":
            # eigenvals() returns {value: algebraic_multiplicity}.
            raw_eigs = matrix.eigenvals()
            eigs = []
            for value, multiplicity in raw_eigs.items():
                try:
                    numeric = complex(sp.N(value, 12))
                    numeric = (
                        numeric.real if abs(numeric.imag) < 1e-12
                        else str(numeric)
                    )
                except (TypeError, ValueError):
                    numeric = None
                eigs.append({
                    "value": str(value),
                    "latex": sp.latex(value),
                    "multiplicity": int(multiplicity),
                    "numeric": numeric,
                })
            payload = {
                "operation": op,
                "characteristic_polynomial": str(
                    matrix.charpoly().as_expr()
                ),
                "eigenvalues": eigs,
            }
        elif op == "rank":
            payload = {"operation": op, "rank": int(matrix.rank())}
        elif op == "rref":
            reduced, pivot_columns = matrix.rref()
            payload = {
                "operation": op,
                "reduced_matrix": _matrix_to_json(reduced),
                "pivot_columns": [int(c) for c in pivot_columns],
                "rank": len(pivot_columns),
            }
        else:
            return _error(f"Invalid operation '{operation}'. Choose from "
                          f"determinant, inverse, eigenvalues, rank, rref.",
                          "INVALID_OPERATION")

        payload["ok"] = True
        payload["shape"] = f"{matrix.rows}x{matrix.cols}"
        return json.dumps(payload, indent=2)
    except json.JSONDecodeError as exc:
        return _error(f"matrix_json is not valid JSON: {exc}", "INVALID_JSON")
    except Exception as exc:
        return _error(f"Matrix algebra error: {exc}", "MATRIX_ERROR")


@mcp.tool()
def verify_symbolic_identity(expression_a: str, expression_b: str,
                             variables_json: str = "[]",
                             sample_count: int = 40) -> str:
    """
    Decide whether two expressions are the same function, and say how sure it is.

    This is the paper-to-code check: the closed form you derived against the
    expression you actually typed. Run it before trusting a hand-derivation.

    It works in tiers and reports which one it reached, because "simplify gave 0"
    and "agreed at 40 random points" are very different claims.

    PROVEN IDENTICAL -- a canonicalisation (simplify, expand, trigsimp, radsimp,
    powsimp, logcombine, expand_trig) drove the difference to exact zero. That is
    a real proof of equality as symbolic expressions.

    NUMERICALLY CONSISTENT, NOT PROVEN -- the difference never simplified but
    agreed at every sampled point. Evidence, not proof: expressions can agree at
    40 points and differ elsewhere, and SymPy's simplifier is not complete for
    arbitrary combinations of transcendental functions. Do not report this as an
    identity.

    NOT AN IDENTITY -- a concrete counterexample was found and is returned so you
    can see where they part company.

    `domain_caveat` matters: sqrt, log and fractional powers are multi-valued, so
    `sqrt(x**2)` and `x` agree for positive x and disagree for negative x.
    With no domain declared the default range is [-10, 10] and both signs are
    sampled, which is what catches that bug.

    `variables_json` pins domains, e.g.
    '[{"name": "x", "min": 0.1, "max": 10}]'. A restricted domain makes an
    identity easier to pass, not harder: nothing outside the declared range is
    sampled, not even the 0 / 1 / -1 probes, so `sqrt(x**2)` and `x` are accepted
    on [0.1, 10] where the identity is genuinely true. That is a decision about a
    domain and not a general claim, so `domain_caveat` says which side went
    untested and `all_samples_in_declared_domain` confirms the sampler obeyed.
    Widen the domain if a claim fails only at the edges.
    """
    try:
        left = parse_math(expression_a)
        right = parse_math(expression_b)
    except Exception as exc:
        return _error(f"could not parse: {type(exc).__name__}: {exc}")

    try:
        names = json.loads(variables_json) if variables_json.strip() else []
    except json.JSONDecodeError as exc:
        return _error(f"variables_json is not valid JSON: {exc}")
    if not isinstance(names, list):
        return _error("variables_json must be a JSON array of {name, min, max} "
                      "objects or plain names.")
    try:
        sample_count = max(1, min(int(sample_count), 2000))
    except (TypeError, ValueError):
        return _error("sample_count must be an integer.")

    free = sorted((str(symbol) for symbol
                   in (left.free_symbols | right.free_symbols)),
                  key=lambda text: (len(text), text))
    domains = {}
    # Which names the CALLER pinned, as opposed to which this function defaulted
    # to (-10, 10). The distinction decides whether the negative side may be
    # sampled at all, and it cannot be recovered afterwards from `domains` alone,
    # because a defaulted range and a declared one look identical.
    declared = set()
    for entry in names:
        if isinstance(entry, str):
            domains[entry] = (-10.0, 10.0)
            declared.add(entry)
        elif isinstance(entry, dict) and "name" in entry:
            domains[entry["name"]] = (float(entry.get("min", -10.0)),
                                      float(entry.get("max", 10.0)))
            declared.add(entry["name"])
    for name in free:
        domains.setdefault(name, (-10.0, 10.0))

    difference = left - right
    strategies = (
        ("simplify", sp.simplify),
        ("expand", lambda e: sp.expand(sp.simplify(e))),
        ("trigsimp", sp.trigsimp),
        ("radsimp", sp.radsimp),
        ("powsimp", sp.powsimp),
        ("logcombine", sp.logcombine),
        ("expand_log", lambda e: sp.expand_log(sp.simplify(e), force=True)),
        ("expand_trig", sp.expand_trig),
    )
    proven_by, residual = None, None
    for label, strategy in strategies:
        try:
            reduced = strategy(difference)
        except (TypeError, ValueError, AttributeError, ZeroDivisionError):
            continue
        if reduced == 0 or reduced.is_zero is True:
            proven_by, residual = label, 0
            break
        if residual is None:
            residual = reduced

    if proven_by:
        return json.dumps({
            "ok": True,
            "expression_a": str(left), "expression_b": str(right),
            "variables": free, "verdict": "PROVEN IDENTICAL",
            "method": proven_by,
            "note": "The difference reduced to exact zero, so these are the same "
                    "expression and not merely equal at the points tried.",
        }, indent=2)

    # Reject a domain that cannot be sampled before any of this is reported as a
    # verdict. min > max used to reach random.uniform, which happily returns a
    # value between them in the wrong order, and a non-finite bound reaches
    # uniform(-inf, inf) and yields inf, which is then unevaluable rather than
    # obviously a bad argument.
    for name, (low, high) in sorted(domains.items()):
        if not (math.isfinite(low) and math.isfinite(high)):
            return _error(f"domain for '{name}' must be finite, got [{low}, "
                          f"{high}]. Use finite bounds; the sampler does not "
                          f"draw from an unbounded range.",
                          "DOMAIN_NOT_FINITE")
        if low > high:
            return _error(f"domain for '{name}' has min > max: [{low}, {high}].",
                          "DOMAIN_REVERSED")

    # Not proven symbolically, so sample.
    #
    # Two things were wrong here. The probes 0, 1 and -1 were inserted
    # unconditionally, and every random draw was mirrored to -value, so a caller
    # who pinned x to [0.1, 10] was handed counterexamples at -1.0 and -4.22 --
    # points outside the range they had just declared. That is what made
    # sqrt(x^2) == x read as NOT AN IDENTITY on a domain where it is true, and the
    # 83 points / 42 agreeing in the report was exactly 3 probes + 40 draws + 40
    # mirror images.
    #
    # The fix is one rule rather than a special case: a candidate value is kept
    # only if it lies in that symbol's declared domain. Mirroring survives where
    # the domain spans zero, so the unpinned default still catches the sign bugs
    # it was written to catch; it disappears where the caller excluded negatives.
    #
    # Points are now JOINT. Each substitution used to bind a single symbol, so for
    # two free symbols difference.subs({x: 0.5}) left y symbolic, complex() raised,
    # and every point came back unevaluable -- a two-variable identity could only
    # ever be INCONCLUSIVE.
    import random
    random.seed(12345)
    symbols = sorted(left.free_symbols | right.free_symbols,
                     key=lambda s: (len(str(s)), str(s)))

    def _in_domain(name, value):
        if name not in declared:
            return True
        low, high = domains[name]
        return low <= value <= high

    per_symbol = []
    for symbol in symbols:
        name = str(symbol)
        low, high = domains[name]
        span = high - low
        candidates = [0, 1, -1, low, high]
        # A hair inside each endpoint: where a boundary comparison most often
        # breaks, and inside the range so a declared domain keeps it.
        if span > 0:
            candidates.extend([low + span * 1e-6, high - span * 1e-6])
        for _ in range(sample_count):
            value = random.uniform(low, high)
            candidates.extend([value, -value])
        per_symbol.append([v for v in candidates if _in_domain(name, v)])

    if any(not values for values in per_symbol):
        empty = sorted(str(s) for s, v in zip(symbols, per_symbol) if not v)
        return _error(
            f"the declared domain admits no sample for {', '.join(empty)}. Every "
            f"probe (0, 1, -1, the endpoints) and every draw fell outside it, so "
            f"no verdict could be supported. Widen min/max.",
            "DOMAIN_UNSAMPLEABLE")

    point_count = max(len(values) for values in per_symbol)
    substitutions = []
    for index in range(point_count):
        point = {}
        for symbol, values in zip(symbols, per_symbol):
            value = values[index % len(values)]
            point[symbol] = (sp.Integer(value) if isinstance(value, int)
                             else sp.Float(value, 20))
        substitutions.append(point)

    def _magnitude(expression, point):
        try:
            return abs(complex(sp.N(expression.subs(point), 25)))
        except (TypeError, ValueError, AttributeError):
            return 1.0

    counterexamples, unevaluable, agreements = [], 0, 0
    for point in substitutions:
        try:
            numeric = complex(sp.N(difference.subs(point), 25))
        except (TypeError, ValueError, AttributeError, ZeroDivisionError):
            unevaluable += 1
            continue
        if not (math.isfinite(numeric.real) and math.isfinite(numeric.imag)):
            unevaluable += 1
            continue
        scale = max(_magnitude(left, point), _magnitude(right, point), 1.0)
        if abs(numeric) > 1e-7 * scale:
            if len(counterexamples) < 5:
                counterexamples.append({
                    "point": {str(key): str(val) for key, val in point.items()},
                    "a": str(sp.N(left.subs(point), 12)),
                    "b": str(sp.N(right.subs(point), 12)),
                    "difference": f"{numeric:.6e}",
                })
        else:
            agreements += 1

    tested = len(substitutions) - unevaluable
    if counterexamples:
        verdict = "NOT AN IDENTITY"
    elif tested == 0:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "NUMERICALLY CONSISTENT, NOT PROVEN"

    # Where the residual is expanded about. The old code always used 0, which for
    # a domain of [0.1, 10] describes behaviour at a point the caller excluded --
    # and for log(x) does not exist at all.
    series_at, series_about = 0, "0"
    for name in free:
        if name in declared:
            low, high = domains[name]
            if not (low <= 0.0 <= high):
                series_at = (low + high) / 2.0
                series_about = str(series_at)
                break

    series = None
    try:
        if difference.free_symbols:
            series = str(sp.series(difference,
                                   sorted(difference.free_symbols,
                                          key=lambda s: len(str(s)))[0],
                                   series_at, n=5).removeO())[:300]
    except (TypeError, ValueError, AttributeError):
        pass

    # Truthful about what was actually sampled. The old text asserted both signs
    # were tried in every response, including the ones where the caller had pinned
    # x positive and the sampler had obeyed -- so it both lied about the run and
    # hid the one thing the caller most needed to know: that the excluded side went
    # untested, which is precisely where a multi-valued function can still differ.
    excluded = []
    sampled_negative = any(
        float(str(val)) < 0 for point in substitutions for val in point.values())
    for name in free:
        if name in declared and domains[name][0] > 0:
            excluded.append("%s in [%g, %g]" % (name, domains[name][0],
                                                domains[name][1]))
    if excluded:
        domain_caveat = (
            "the caller pinned %s, so no value outside those bounds was sampled "
            "and no negative value was tried. An identity that holds only for "
            "positive values passes here by construction. sqrt, log and "
            "fractional powers are multi-valued, so widen the domain to test the "
            "excluded side before treating this as a general identity."
            % "; ".join(excluded))
    else:
        domain_caveat = (
            "sqrt, log and fractional powers are multi-valued, so sampling only "
            "positive values would have hidden disagreements on the negative "
            "side; %s."
            % ("negative values were sampled here" if sampled_negative
               else "no negative value falls inside the declared domains"))

    out_of_domain = []
    for point in substitutions:
        for symbol, val in point.items():
            name = str(symbol)
            if name in declared:
                low, high = domains[name]
                number = float(val)
                if not (low <= number <= high):
                    out_of_domain.append((name, number))

    return json.dumps({
        "ok": True,
        "expression_a": str(left), "expression_b": str(right),
        "variables": free,
        "domains": {key: list(value) for key, value in sorted(domains.items())},
        "declared_domains": sorted(declared),
        "points_tested": tested,
        "points_agreeing": agreements,
        "points_unevaluable": unevaluable,
        "all_samples_in_declared_domain": not out_of_domain,
        "verdict": verdict,
        "counterexamples": counterexamples or "NONE",
        "simplest_residual_form": (str(residual)[:300]
                                   if residual is not None else None),
        "difference_series_at": series_about,
        "difference_series": series,
        "domain_caveat": domain_caveat,
        "note": ("One counterexample refutes an identity."
                 if verdict == "NOT AN IDENTITY" else
                 "A non-zero residual means the simplifier gave up, not that the "
                 "expressions differ -- but agreement at sampled points is still "
                 "not a proof."),
    }, indent=2)


@mcp.tool()
def generate_test_vectors_from_formula(
    formula: str,
    variables_json: str,
    vector_count: int = 20,
    precision_digits: int = 17,
    include_edge_cases: bool = True,
) -> str:
    """
    Turn a closed-form expression into a JSON test-vector file for another
    language.

    The porting problem: a formula in a paper, a C / JS / MATLAB implementation of
    it, and no way to tell whether the port agrees. Comparing two float64
    evaluations only shows that they differ in the last bits, which proves
    nothing. This evaluates the formula with SymPy at `precision_digits` decimal
    places -- beyond what any target language reaches -- so the expected value is
    ground truth a correct implementation should converge toward, and the gap
    tells you the error is real rather than a rounding dispute.

    Expected values are decimal strings, not JSON numbers, so no float round-trip
    in the consumer silently alters them.

    `variables_json` gives each variable a range, e.g.
    '[{"name": "x", "min": -5, "max": 5}, {"name": "n", "min": 1, "max": 50}]'.
    With include_edge_cases the first vectors are 0, 1, -1, the range endpoints and
    values a hair inside them -- where a ported implementation almost always
    breaks -- before the random ones.

    Points where the formula is undefined, or where it leaves the real line, go to
    `skipped` with a reason rather than being emitted as NaN, because a test vector
    whose expected value is NaN tests nothing.

    `formula` uses this server's usual syntax: '^' for powers and implicit
    multiplication, so '2x^2' and 'sin(x)^2' both parse.

    Implicit multiplication has a consequence that is easy to get wrong: a
    multi-character identifier is read as a product of single symbols, and
    digits are split off as well. `ipd` is i*p*d, `x1` is x*1, and `x1*x2`
    evaluates as 2*x**2. Names that must stay whole need an underscore --
    `ip_d`, `x_1` -- which is also what `variables_json` should then name. A
    declared name that sympy already binds (`pi`, `E`, `I`, `oo`, `zoo`, `nan`)
    is refused rather than silently evaluated as the constant.
    """
    try:
        expression = parse_math(formula)
    except Exception as exc:
        return _error(f"could not parse formula: {type(exc).__name__}: {exc}")

    try:
        specs = json.loads(variables_json)
    except (json.JSONDecodeError, TypeError) as exc:
        return _error(f"variables_json is not valid JSON: {exc}")
    if not isinstance(specs, list) or not specs:
        return _error("variables_json must be a non-empty JSON array of "
                      "{name, min, max} objects.")
    if any(not isinstance(spec, dict) or "name" not in spec for spec in specs):
        return _error("every variables_json entry needs a 'name'.")
    try:
        vector_count = max(1, min(int(vector_count), 5000))
        precision_digits = max(1, min(int(precision_digits), 60))
    except (TypeError, ValueError):
        return _error("vector_count and precision_digits must be integers.")

    free = sorted((str(symbol) for symbol in expression.free_symbols),
                  key=lambda text: (len(text), text))
    named = {spec["name"] for spec in specs}

    # A declared name that sympy had already bound is not "a name that does not
    # appear in the formula" -- it is a name whose range was thrown away. Saying
    # so matters, because the alternative reading sends the caller off editing
    # the formula when the formula is what they meant.
    shadowed = [n for n in _shadowed_names(formula, expression) if n in named]
    if shadowed:
        return _error(
            f"variables_json declares {shadowed}, but sympy binds "
            f"{'them' if len(shadowed) > 1 else 'it'} to a constant, so the "
            f"declared range would be ignored and the expected values computed "
            f"for a different formula. Rename "
            f"{'each one' if len(shadowed) > 1 else 'it'} to something sympy "
            f"does not reserve, for example 'pi_c' for pi.")

    unknown = sorted(named - set(free))
    if unknown:
        # Implicit multiplication is a documented feature of `formula`, and it is
        # irreconcilable with a multi-character variable name: 'ipd' has to read
        # as i*p*d. The old message reported the resulting letter soup as if the
        # caller had mistyped a name -- "names ['aspect','ipd','near'] do not
        # appear in the formula, which uses
        # ['a','c','d','e','i','n','p','r','s','t','z']", where the second list
        # is simply the letters of the first -- so the actual cause was
        # undiagnosable from the response.
        split = [n for n in unknown if len(n) > 1]
        if split:
            return _error(
                f"variables_json declares {split}, but `formula` is parsed with "
                f"implicit multiplication, so a multi-character name reads as a "
                f"product of single symbols and digits are split off too: 'ipd' "
                f"becomes i*p*d and 'x1' becomes x*1. The formula actually "
                f"resolves to {free}. Give every sampled variable an underscored "
                f"name such as 'ip_d' or 'x_1', which do not split.")
        return _error(f"variables_json names {unknown} do not appear in the "
                      f"formula, which uses {free}")
    missing = sorted(set(free) - named)
    if missing:
        return _error(f"the formula uses {missing} but variables_json gives no "
                      f"range for them")

    domains = {}
    for spec in specs:
        try:
            low, high = float(spec.get("min", 0.0)), float(spec.get("max", 1.0))
        except (TypeError, ValueError):
            return _error(f"variable {spec['name']}: min and max must be numbers")
        if low >= high:
            return _error(f"variable {spec['name']}: min must be less than max")
        domains[spec["name"]] = (low, high)

    import random
    random.seed(20260118)

    def _substitute(values):
        return {sp.Symbol(name): sp.Float(value, 30)
                for name, value in values.items()}

    candidates = []
    if include_edge_cases:
        for name in free:
            low, high = domains[name]
            for value in (0.0, 1.0, -1.0, low, high,
                          low + (high - low) / 2.0,
                          low + 1e-12, high - 1e-12):
                if low - 1e-15 <= value <= high + 1e-15:
                    point = {key: domains[key][0] for key in free}
                    point[name] = value
                    candidates.append(("edge", point))
    for _ in range(vector_count):
        candidates.append(("random", {name: random.uniform(*domains[name])
                                      for name in free}))

    vectors, skipped, seen = [], [], set()
    for kind, point in candidates:
        marker = tuple(round(point[name], 12) for name in free)
        if marker in seen:
            continue
        seen.add(marker)
        try:
            value = sp.N(expression.subs(_substitute(point)),
                         precision_digits + 5)
        except (TypeError, ValueError, AttributeError,
                ZeroDivisionError) as exc:
            skipped.append({"inputs": point,
                            "reason": f"{type(exc).__name__}: {exc}"})
            continue
        if value.has(sp.zoo) or value.has(sp.oo) or value.has(sp.nan):
            skipped.append({"inputs": point, "reason": "undefined here"})
            continue
        try:
            as_complex = complex(sp.N(value, 15))
        except (TypeError, ValueError, AttributeError):
            skipped.append({"inputs": point,
                            "reason": f"not numeric: {sp.N(value, 6)}"})
            continue
        if abs(as_complex.imag) > 1e-12:
            skipped.append({"inputs": point,
                            "reason": f"complex result {sp.N(value, 8)}"})
            continue
        vectors.append({
            "kind": kind,
            "inputs": {name: point[name] for name in free},
            "expected": str(sp.N(value, precision_digits)),
        })

    return json.dumps({
        "ok": True,
        "formula": formula,
        "parsed_as": str(expression),
        # The silent case the checks above cannot catch: a caller who declares
        # the letters that `aspect` decomposed INTO gets a clean success and
        # ground-truth values for a*c*c*e*p*s*t, not for the one variable they
        # meant. parsed_as already shows this, but a field nobody has to go
        # looking for is a field nobody reads.
        "warning": _split_identifier_warning(formula, expression),
        "variables": free,
        "domains": {key: list(value) for key, value in sorted(domains.items())},
        "precision_digits": precision_digits,
        "vector_count": len(vectors),
        "skipped_count": len(skipped),
        "skipped": skipped[:20],
        "vectors": vectors,
        "usage_note": "expected is a decimal string at the stated precision, "
                      "which is above float64. A correct port should agree to "
                      "about 15-16 significant digits; a much wider gap is a "
                      "real bug, not rounding.",
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "symbolic-math")
if __name__ == "__main__":
    mcp.run(transport="stdio")
