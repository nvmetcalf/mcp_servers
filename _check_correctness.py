"""Recompute hand-derived answers and fail if a tool returns a wrong one.

Restored 2026-11-28. The original was lost with the other gate scripts; its output
survived in _scratch/cc_out.txt, which is where the check list and the comparison
controls below come from. mcp_setup.txt still claimed the property, so the suite was
reporting [MISSING] against a claim it was making.

Every expected value here is derived ON PAPER before the tool is called: a 2x2
determinant by cofactor, the roots of a factorable quadratic, Bonferroni as p*m,
Holm's running maximum, Hedges' g as d*(1-3/(4df-1)), a diagonal A* as 2*sqrt(2).
None of them is read back out of a tool and pasted in as "expected", because that
would make the gate a tautology -- it would only ever prove a tool agrees with itself.

The gate refuses to run at all until its own comparison machinery rejects eight
deliberately wrong expectations and accepts five correct ones. A comparison function
that cannot fail prints a clean sheet either way, and a clean sheet from a gate that
cannot fail is worse than no gate, because it is read as evidence.

NOT YET RESTORED: the lost version ran ~155 answers rather than the 44 held here.
Padding to a bigger number with expectations taken from the tools themselves would
raise the count while weakening the gate, so the count stays at what has actually
been derived on paper.
"""

import importlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402

DEFAULT_TOL = 1e-6


class Missing(object):
    """Sentinel for a path that does not exist, distinct from a stored None."""

    def __repr__(self):
        return "<missing>"


MISSING = Missing()


# A path is a sequence of dotted keys and bracketed indices: results[0].adjusted_p,
# inverse_matrix[1][0]. Splitting on "." alone cannot express two consecutive
# indices, and the first version of this function silently returned MISSING for
# them -- which the gate reported as "no key in the payload" rather than as its own
# bug, because MISSING is a real answer the caller has to be able to distinguish.
_PATH_TOKEN = re.compile(r"\[(\d+)\]|([^.\[\]]+)")


def dig(payload, path):
    """Walk 'a.b[0].c' through decoded JSON. Returns MISSING when absent.

    Absence has to be a value rather than an exception, because "the field is not
    there" and "the field is there and wrong" are different findings, and a gate that
    conflates them cannot tell a renamed field from a changed number.
    """
    node = payload
    for match in _PATH_TOKEN.finditer(path):
        index, key = match.group(1), match.group(2)
        if key is not None:
            if not isinstance(node, dict) or key not in node:
                return MISSING
            node = node[key]
        else:
            try:
                node = node[int(index)]
            except (IndexError, KeyError, TypeError, ValueError):
                return MISSING
    return node



def compare(actual, expected, tol=DEFAULT_TOL):
    """(ok, why). Numeric-ish strings are compared as numbers; text as text.

    Tools here return exact values as strings ("3/2", "8.00000000000") alongside
    numeric evaluations, so "3/2" must equal 1.5. That coercion is deliberately
    narrow: a string that is not a number stays text, so 'abc' never equals 1.0.
    """
    if actual is MISSING:
        return False, "no key in payload at %s" % (expected,)
    if isinstance(expected, bool) or isinstance(actual, bool):
        if isinstance(actual, bool) and isinstance(expected, bool):
            return (actual == expected,
                    "got %r, hand-computed %r" % (actual, expected))
        return False, "type mismatch: got %r, hand-computed %r" % (
            actual, expected)
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        ok = abs(float(actual) - float(expected)) <= tol
        return ok, "got %r, hand-computed %r" % (actual, expected)
    a_txt, e_txt = str(actual).strip(), str(expected).strip()
    try:
        # Fractions first: "3/2" is not float()-able but is an exact value.
        from fractions import Fraction
        a_num = float(Fraction(a_txt)) if "/" in a_txt else float(a_txt)
        e_num = (float(Fraction(e_txt)) if "/" in e_txt else float(e_txt)
                 if _looks_numeric(e_txt) else None)
        if a_num is not None and e_num is not None:
            ok = abs(a_num - e_num) <= tol
            return ok, "got %r, hand-computed %r" % (actual, expected)
    except (ValueError, ZeroDivisionError):
        pass
    if _looks_numeric(a_txt) != _looks_numeric(e_txt):
        return False, "got %r (%s), hand-computed %r (%s)" % (
            actual, "numeric" if _looks_numeric(a_txt) else "text",
            expected, "numeric" if _looks_numeric(e_txt) else "text")
    return a_txt == e_txt, "got %r, want %r" % (actual, expected)


def _looks_numeric(text):
    try:
        float(text)
        return True
    except (TypeError, ValueError):
        return False


# --- the gate's own control ------------------------------------------------
# Eight expectations that are WRONG on purpose, and five that are right. Until
# every wrong one is rejected and every right one accepted, the comparison
# machinery is not trusted and the real tree is not reported on.
CONTROLS = [
    # (label, payload, path, expected, tol, must_pass)
    ("wrong value must fail", {"a": 2.0}, "a", 3.0, 1e-6, False),
    ("near miss must fail at tight tolerance", {"a": 1.0}, "a",
     1.000000001, 1e-9, False),
    ("missing key must fail", {"a": {"c": 1}}, "a.b", 1.0, 1e-6, False),
    ("wrong nested value must fail", {"a": {"b": 5}}, "a.b", 6.0, 1e-6, False),
    ("wrong string must fail", {"a": "x"}, "a", "y", 1e-6, False),
    ("wrong value behind an index must fail", {"a": [7, 8]}, "a[1]",
     9.0, 1e-6, False),
    ("non-numeric string must fail", {"a": "abc"}, "a", 1.0, 1e-6, False),
    ("empty string must fail", {"a": ""}, "a", 0.0, 1e-6, False),
    ("correct value must pass", {"a": 2.0}, "a", 2.0, 1e-6, True),
    ("exact rational string must pass", {"a": "3/2"}, "a", 1.5, 1e-9, True),
    ("padded decimal string must pass", {"a": "8.00000000000"}, "a",
     8.0, 1e-9, True),
    ("correct string must pass", {"a": "PROVEN IDENTICAL"}, "a",
     "PROVEN IDENTICAL", 1e-6, True),
    ("correct index must pass", {"a": [7, 8]}, "a[1]", 8.0, 1e-9, True),
]


def run_controls(gate):
    """Exercise the comparator. Returns False if it cannot be trusted."""
    rejected = accepted = 0
    for label, payload, path, expected, tol, must_pass in CONTROLS:
        actual = dig(payload, path)
        if actual is MISSING:
            ok, why = False, "no key in payload at %s" % path
        else:
            ok, why = compare(actual, expected, tol)
        if ok == must_pass:
            if must_pass:
                accepted += 1
            else:
                rejected += 1
        else:
            gate.fail("control %r behaved wrongly (expected %s, got %s): %s"
                      % (label, "pass" if must_pass else "FAIL",
                         "pass" if ok else "FAIL", why))
    wrong_total = sum(1 for c in CONTROLS if not c[5])
    right_total = sum(1 for c in CONTROLS if c[5])
    if rejected != wrong_total or accepted != right_total:
        return False
    return ("rejected all %d deliberately wrong expectations, accepted all %d "
            "correct ones" % (wrong_total, right_total))


def selftest() -> str:
    """The comparator must be able to fail before it may report a clean sheet."""
    gate = gl.Gate("_check_correctness.py:controls")
    result = run_controls(gate)
    if result is False:
        raise AssertionError("; ".join(gate.failures[:3]))
    return result



SQRT2 = 2 ** 0.5


def _holm_le_bonferroni(doc_bon, doc_hol):
    """Holm is uniformly at least as powerful as Bonferroni, elementwise."""
    b = [r["adjusted_p"] for r in doc_bon["results"]]
    h = [r["adjusted_p"] for r in doc_hol["results"]]
    bad = [(x, y) for x, y in zip(h, b) if x > y + 1e-12]
    return (not bad, "holm %s vs bonferroni %s" % (h, b))


def _sign_agrees(doc):
    """d is positive iff group1 is the larger mean -- the payload's own claim."""
    d = doc["effect_size"]["value"]
    m1 = doc["descriptives"]["mean_group1"]
    m2 = doc["descriptives"]["mean_group2"]
    return ((d > 0) == (m1 > m2), "d=%r means %r vs %r" % (d, m1, m2))


def _sig_flag(doc):
    p = doc["p_value"]
    return (bool(doc["significant_at_0_05"]) == (p < 0.05),
            "p=%r flag=%r" % (p, doc["significant_at_0_05"]))


def _normal_opposes_ray(doc):
    n = doc["surface_normal"]
    dot = n[0] * 1.0 + n[1] * 0.0 + n[2] * 0.0
    return (dot < 0, "normal %s dot ray +X = %r" % (n, dot))


def _escape_named(doc):
    """Not contained is half the claim; the other half names which rule fired."""
    blob = json.dumps(doc.get("hazards", "")) + str(doc.get("rule", ""))
    return (not doc["contained"] and "parent" in blob.lower(),
            "contained=%r rule=%r hazards=%s"
            % (doc["contained"], doc.get("rule"), blob[:120]))


def _path_is_diagonal(doc):
    return (doc["path_coordinates"] == [[0, 0], [1, 1], [2, 2]],
            "path=%s" % (doc["path_coordinates"],))



def _args():
    """One place for every call argument, so a check and its input stay together."""
    return {
        "quad": {"equation_str": "x**2 - 5*x + 6", "variable_str": "x"},
        "det22": {"matrix_json": "[[1, 2], [3, 4]]", "operation": "determinant"},
        "det33": {"matrix_json": "[[6, 1, 1], [4, -2, 5], [2, 8, 7]]",
                  "operation": "determinant"},
        "eig": {"matrix_json": "[[2, 0], [0, 3]]", "operation": "eigenvalues"},
        "inv": {"matrix_json": "[[1, 2], [3, 4]]", "operation": "inverse"},
        "rank": {"matrix_json": "[[1, 2], [2, 4]]", "operation": "rank"},
        "bon": {"p_values_json": "[0.01, 0.04, 0.03]", "method": "bonferroni"},
        "holm": {"p_values_json": "[0.01, 0.04, 0.03]", "method": "holm"},
        "sidak": {"p_values_json": "[0.05, 0.05]", "method": "sidak"},
        "welch": {"group1_json": "[1, 2, 3]", "group2_json": "[2, 3, 4]",
                  "test_type": "ttest_ind"},
        "iso": {"screen_x": 32, "screen_y": 16, "tile_width": 64,
                "tile_height": 32},
        "astar": {"grid_matrix_json": "[[0, 0, 0], [0, 0, 0], [0, 0, 0]]",
                  "start_coord": [0, 0], "goal_coord": [2, 2],
                  "allow_diagonals": True},
        "ray": {"ray_origin": [-2.0, 0.5, 0.5],
                "ray_direction": [1.0, 0.0, 0.0],
                "target_aabb_min": [0.0, 0.0, 0.0],
                "target_aabb_max": [2.0, 1.0, 1.0]},
        "ang": {"angles_deg_json": "[359, 1]", "targets_deg_json": "[1, 359]"},
        "epoch": {"value": "0"},
        "esc": {"root": os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "_scratch"),
                "candidate": "..\\evil.txt"},
        "deriv": {"expression_str": "x**3", "variable_str": "x",
                  "operation": "derivative"},
        "integ": {"expression_str": "x", "variable_str": "x",
                  "operation": "integral", "lower_bound": "0",
                  "upper_bound": "4"},
        "ident": {"expression_a": "(x + 1)**2",
                  "expression_b": "x**2 + 2*x + 1"},
    }


# (label, module, tool, arg_key, path_or_predicate, expected, tol)
TABLE = [
    ("quadratic x^2-5x+6 has root 2", "symbolic_math",
     "solve_symbolic_equation", "quad", "exact_solutions[0]", 2, 1e-9),
    ("quadratic x^2-5x+6 has root 3", "symbolic_math",
     "solve_symbolic_equation", "quad", "exact_solutions[1]", 3, 1e-9),
    ("quadratic reports 2 solutions", "symbolic_math",
     "solve_symbolic_equation", "quad", "solutions_count", 2, 0),
    ("det [[1,2],[3,4]] = -2", "symbolic_math",
     "matrix_linear_algebra_engine", "det22", "determinant", -2, 1e-9),
    ("det 3x3 cofactor expansion = -306", "symbolic_math",
     "matrix_linear_algebra_engine", "det33", "determinant", -306, 1e-9),
    ("diag(2,3) eigenvalue 2", "symbolic_math",
     "matrix_linear_algebra_engine", "eig", "eigenvalues[0].numeric", 2, 1e-9),
    ("diag(2,3) eigenvalue 3", "symbolic_math",
     "matrix_linear_algebra_engine", "eig", "eigenvalues[1].numeric", 3, 1e-9),
    ("char poly of diag(2,3) is L^2-5L+6", "symbolic_math",
     "matrix_linear_algebra_engine", "eig", "characteristic_polynomial",
     "lambda**2 - 5*lambda + 6", 0),
    ("inverse [[1,2],[3,4]] top-left = -2", "symbolic_math",
     "matrix_linear_algebra_engine", "inv", "inverse_matrix[0][0]", -2, 1e-9),
    ("inverse [[1,2],[3,4]] bottom-left = 3/2", "symbolic_math",
     "matrix_linear_algebra_engine", "inv", "inverse_matrix[1][0]", 1.5, 1e-9),
    ("rank of a dependent 2x2 is 1", "symbolic_math",
     "matrix_linear_algebra_engine", "rank", "rank", 1, 0),
    ("d/dx x^3 = 3x^2", "symbolic_math",
     "compute_calculus_derivative_integral", "deriv", "result", "3*x**2", 0),
    ("integral of x from 0 to 4 is 8", "symbolic_math",
     "compute_calculus_derivative_integral", "integ", "result", 8, 1e-9),
    ("(x+1)^2 is identical to x^2+2x+1", "symbolic_math",
     "verify_symbolic_identity", "ident", "verdict", "PROVEN IDENTICAL", 0),
    ("bonferroni 0.01*3 = 0.03", "data_analysis",
     "apply_multiple_comparison_correction", "bon",
     "results[0].adjusted_p", 0.03, 1e-9),
    ("bonferroni 0.04*3 = 0.12", "data_analysis",
     "apply_multiple_comparison_correction", "bon",
     "results[1].adjusted_p", 0.12, 1e-9),
    ("bonferroni 0.03*3 = 0.09", "data_analysis",
     "apply_multiple_comparison_correction", "bon",
     "results[2].adjusted_p", 0.09, 1e-9),
    ("holm smallest stays 0.03", "data_analysis",
     "apply_multiple_comparison_correction", "holm",
     "results[0].adjusted_p", 0.03, 1e-9),
    ("holm running max lifts 0.04 to 0.06", "data_analysis",
     "apply_multiple_comparison_correction", "holm",
     "results[1].adjusted_p", 0.06, 1e-9),
    ("holm monotone on the 0.03 test", "data_analysis",
     "apply_multiple_comparison_correction", "holm",
     "results[2].adjusted_p", 0.06, 1e-9),
    ("sidak 1-(1-0.05)^2 = 0.0975", "data_analysis",
     "apply_multiple_comparison_correction", "sidak",
     "results[0].adjusted_p", 0.0975, 1e-9),

    ("welch t for [1,2,3] vs [2,3,4] = -1/sqrt(2/3)", "data_analysis",
     "execute_paper_statistical_tests", "welch", "test_statistic",
     -1.0 / ((2.0 / 3.0) ** 0.5), 1e-5),
    ("cohens d is exactly -1 (pooled sd is 1)", "data_analysis",
     "execute_paper_statistical_tests", "welch", "effect_size.value",
     -1.0, 1e-4),
    ("hedges g = d*(1-3/(4df-1)) = -0.8", "data_analysis",
     "execute_paper_statistical_tests", "welch", "descriptives.hedges_g",
     -0.8, 1e-4),
    ("mean of group1 is 2", "data_analysis",
     "execute_paper_statistical_tests", "welch", "descriptives.mean_group1",
     2.0, 1e-9),
    ("mean of group2 is 3", "data_analysis",
     "execute_paper_statistical_tests", "welch", "descriptives.mean_group2",
     3.0, 1e-9),
    ("isometric (32,16) at 64x32 is tile x=1", "spatial_math",
     "generate_isometric_coordinate_matrix", "iso", "tile_index.x", 1, 0),
    ("isometric (32,16) at 64x32 is tile y=0", "spatial_math",
     "generate_isometric_coordinate_matrix", "iso", "tile_index.y", 0, 0),
    ("A* diagonal across 3x3 costs 2*sqrt(2)", "spatial_math",
     "calculate_2d_pathfinding_waypoints", "astar", "path_cost",
     2 * SQRT2, 1e-5),
    ("raycast entry distance is 2", "spatial_math",
     "raycast_3d_aabb_intersection", "ray", "entry_distance", 2.0, 1e-9),
    ("raycast exit distance is 4", "spatial_math",
     "raycast_3d_aabb_intersection", "ray", "exit_distance", 4.0, 1e-9),
    ("raycast hits the -X face", "spatial_math",
     "raycast_3d_aabb_intersection", "ray", "hit_face", "-X", 0),
    ("shortest arc from 359 to 1 is +2", "game_physics",
     "check_angle_wrapping_integrity", "ang",
     "differences.pairs[0].shortest_difference", 2.0, 1e-9),
    ("naive subtraction takes the long way (-358)", "game_physics",
     "check_angle_wrapping_integrity", "ang",
     "differences.pairs[0].naive_difference", -358.0, 1e-9),
    ("unix epoch is 0 seconds", "structured_data",
     "convert_datetime_between_formats", "epoch", "epoch_seconds", 0, 0),
    ("excel serial for 1970-01-01 is 25569", "structured_data",
     "convert_datetime_between_formats", "epoch", "excel_serial", 25569.0,
     1e-6),
    ("1970-01-01 was a Thursday", "structured_data",
     "convert_datetime_between_formats", "epoch", "weekday", "Thursday", 0),
    ("parent-directory candidate is NOT contained", "content_safety",
     "check_path_containment", "esc", "contained", False, 0),
]

# Relational claims that no single field carries: each needs two fields, or a
# field plus the reasoning behind it.
RELATIONS = [
    ("holm never exceeds bonferroni elementwise",
     lambda docs: _holm_le_bonferroni(docs["bon"], docs["holm"])),
    ("d and the means point the same way", lambda docs: _sign_agrees(docs["welch"])),
    ("significance flag agrees with p<0.05", lambda docs: _sig_flag(docs["welch"])),
    ("surface normal opposes the ray", lambda docs: _normal_opposes_ray(docs["ray"])),
    ("A* path is the 3 cells of that diagonal",
     lambda docs: _path_is_diagonal(docs["astar"])),
    ("and the verdict names the escape", lambda docs: _escape_named(docs["esc"])),
]


def main() -> int:
    gate = gl.main_gate("_check_correctness.py")
    # Refuses to continue -- and so refuses to print a clean sheet -- unless the
    # comparator has just demonstrated that it can fail.
    gate.run_selftest(selftest)

    args = _args()
    docs, call_errors = {}, []
    for _label, module, tool, key, _path, _expected, _tol in TABLE:
        if key in docs:
            continue
        try:
            mod = importlib.import_module(module)
            docs[key] = json.loads(getattr(mod, tool)(**args[key]))
        except Exception as exc:
            call_errors.append((key, "%s: %s" % (type(exc).__name__, exc)))

    for key, detail in call_errors:
        gate.fail("tool call for %s raised instead of answering -- %s"
                  % (key, detail[:200]))

    checked = 0
    for label, _module, _tool, key, path, expected, tol in TABLE:
        if key not in docs:
            continue
        checked += 1
        actual = dig(docs[key], path)
        if actual is MISSING:
            gate.fail("%s -- no key %r in the payload" % (label, path))
            continue
        ok, why = compare(actual, expected, tol)
        if not ok:
            gate.fail("%s -- %s" % (label, why))

    for label, fn in RELATIONS:
        if any(key not in docs for key in ("bon", "holm", "welch", "ray",
                                           "astar", "esc")):
            continue
        checked += 1
        try:
            ok, why = fn(docs)
        except Exception as exc:
            ok, why = False, "raised %s: %s" % (type(exc).__name__, exc)
        if not ok:
            gate.fail("%s -- %s" % (label, why))

    total = len(TABLE) + len(RELATIONS)
    if gate.ok:
        gate.summary("all hand-computed expectations match (%d checks, 0 failed)"
                     % checked)
    else:
        gate.summary("%d of %d hand-computed checks failed (%d evaluated)"
                     % (len(gate.failures), total, checked))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

