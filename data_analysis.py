"""
data_analysis.py -- go from a pile of numbers to a defensible claim.

Domain-agnostic numerical work: describe a distribution, choose the right test,
run it with the matching effect size, then correct for the fact that you ran it
many times. The tools are ordered as a workflow -- summarize_dataset_statistics
ends by naming the exact test_type string to hand to
execute_paper_statistical_tests, and apply_multiple_comparison_correction is
what you owe it afterwards.

Moved here: execute_paper_statistical_tests and
compute_functional_connectome_topology (generic graph metrics on a matrix, not an
fMRI-specific operation) from neuro_hpc_tools, and peek_signal_matrices from
academic_parser.

Every float leaves these tools through _json_float. json.dumps() happily emits
Infinity and NaN, which are not valid JSON and will make a strict MCP client
reject the whole payload; zero-variance inputs are the usual way to hit it.
"""

import os
import json

import numpy as np
import scipy.stats as stats
import scipy.io as sio

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("data-analysis")


def _error(message, code: str = "INVALID_REQUEST") -> str:
    """The one failure envelope this server emits.

    Refusals used to come back as a bare "Error: ..." string on a result whose
    isError flag was never set, so a client rendered the failure as though it were
    the answer, and a client that json.loads the content got a parse error instead of
    an error object. Every outcome this server models is already JSON, which makes the
    plain-text refusal the inconsistency rather than a design.

    ok:false and status:"ERROR" are both set because this fleet has no single
    convention -- some servers mark failure with ok, others with status -- and a
    caller written against either must not read a refusal as a result. error_code
    names the failure so branching does not require matching English.

    Two normalisations, because this is called both on a fresh message and on one a
    helper already formatted:

    A leading "Error: " is dropped. Internal helpers use a (value, error) tuple
    convention and hand up a sentence carrying that prefix; without the drop the
    caller reads {"error": "Error: ..."}, doubling the marker the envelope replaces.

    An argument that is already an envelope is returned untouched. A helper here may
    produce the refusal and a boundary may wrap it on the way out; without this the
    client gets an error object whose "error" field is a JSON string holding a second
    error object, which parses fine and means nothing.
    """
    if isinstance(message, str):
        if message.startswith("Error: "):
            message = message[len("Error: "):]
        if message.lstrip()[:1] == "{":
            try:
                prior = json.loads(message)
            except ValueError:
                prior = None
            if (isinstance(prior, dict) and prior.get("status") == "ERROR"
                    and "error" in prior):
                return message
    return json.dumps({
        "ok": False,
        "status": "ERROR",
        "error": message,
        "error_code": code,
    }, indent=2)


def _json_float(value, digits: int = 6):
    """
    Round to `digits` and map inf/nan to None.

    json.dumps() happily emits Infinity and NaN, which are not valid JSON --
    a strict MCP client will reject the whole payload. Zero-variance inputs are
    the common way to hit that, so every float leaves this tool through here.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not np.isfinite(number):
        return None
    return round(number, digits)


def _json_p(value) -> float:
    """
    Round a p-value to 6 SIGNIFICANT digits rather than decimal places.

    round(1e-12, 8) is 0.0, so rounding p-values to a fixed number of decimals
    silently reports "p = 0.0" for any strongly significant result -- which is
    not a legal p-value and reads as an exact zero in a manuscript.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not np.isfinite(number):
        return None
    if number == 0.0:
        return 0.0
    return float(f"{number:.6g}")


@mcp.tool()
def peek_signal_matrices(mat_file_path: str) -> str:
    """
    List the variable names, shapes and dtypes inside a MATLAB .mat file.

    Reads only the header structure, so it is safe on multi-gigabyte
    electrophysiology or parcel files.
    """
    expanded_path = os.path.abspath(os.path.expanduser(mat_file_path))
    if not os.path.isfile(expanded_path):
        return _error(f"target .mat file not found: '{expanded_path}'")

    try:
        report = [
            {
                "variable_name": name,
                "shape": list(shape),
                "dtype": str(dtype),
            }
            for name, shape, dtype in sio.whosmat(expanded_path)
        ]
        return json.dumps({
            "source_mat_file": expanded_path,
            "total_arrays_mapped": len(report),
            "variables": report,
        }, indent=2)
    except Exception as exc:
        return _error(f"could not read MATLAB header: {exc}")


@mcp.tool()
def compute_functional_connectome_topology(
    matrix_json_str: str, threshold: float = 0.3,
    signed_edges: bool = False, symmetrise: str = "upper",
) -> str:
    """
    Graph metrics for an N x N functional connectivity matrix.

    Thresholds into an undirected binary graph, then reports mean degree, both
    clustering coefficients and edge density.

    Two decisions used to be baked in and invisible, so they are arguments now and
    both are echoed back in the result. A number whose convention you cannot
    recover from the output is not reproducible, however careful the caller was.

    signed_edges=False (default) puts an edge wherever |r| >= threshold, so a
      strong NEGATIVE correlation counts as connected. That is the absolute-network
      convention, and it is a methodological position rather than a neutral default:
      it changes hub structure, degree and clustering.
    signed_edges=True requires r >= threshold, leaving anticorrelated regions
      unconnected -- the signed-network convention.

    symmetrise="upper" mirrors the upper triangle and discards the lower half.
    symmetrise="average" uses (M + M.T)/2, keeping both halves when the asymmetry
      is measurement noise rather than signal. Applies only when the input is not
      already symmetric; input_was_symmetric says whether it applied at all.
    """
    try:
        mat = np.array(json.loads(matrix_json_str), dtype=float)
    except (json.JSONDecodeError, ValueError) as exc:
        return json.dumps({
            "error": f"matrix_json_str is not valid JSON: {exc}"
        })

    if mat.ndim != 2 or mat.shape[0] != mat.shape[1]:
        return json.dumps({"error": "Matrix must be a square 2D array."})

    n = mat.shape[0]
    if n < 3:
        return json.dumps({"error": "Need at least 3 nodes for graph metrics."})

    symmetrise_key = str(symmetrise).strip().lower()
    if symmetrise_key not in ("upper", "average"):
        return json.dumps({
            "error": f"symmetrise must be 'upper' or 'average', got {symmetrise!r}."
        })

    try:
        symmetric = bool(np.allclose(mat, mat.T, atol=1e-6, equal_nan=True))
        if not symmetric:
            if symmetrise_key == "average":
                mat = (mat + mat.T) / 2.0
            else:
                mat = np.triu(mat, 1) + np.triu(mat, 1).T

        # The absolute-value test was the silent one: it made -0.9 an edge exactly
        # like +0.9. It stays the default because that is how the tool was written,
        # but it is now a named argument, and the output says which one produced
        # the numbers -- so a saved result carries its own convention with it.
        if signed_edges:
            adj = (mat >= float(threshold)).astype(np.int64)
        else:
            adj = (np.abs(mat) >= float(threshold)).astype(np.int64)
        np.fill_diagonal(adj, 0)

        degrees = adj.sum(axis=1)

        # diag(A^3) already counts every triangle through node i twice, once per
        # traversal direction, and the local coefficient divides by k*(k-1) rather
        # than by k*(k-1)/2 -- the same factor of two, applied once. The first
        # version of this line multiplied by 2 a second time on top of a quantity
        # that already carried it, and so reported a clustering coefficient of 2.0
        # for a plain triangle. A coefficient is a fraction and cannot exceed 1, so
        # no expertise was needed to catch it -- only the invariant, which
        # _domain_invariants.py now asserts against K3, K4, a star and a ring.
        triangles = np.diagonal(np.linalg.matrix_power(adj, 3)).astype(float)
        possible = degrees * (degrees - 1)
        local_clustering = np.divide(
            triangles, possible,
            out=np.zeros(n, dtype=float), where=possible > 0,
        )

        # Two different quantities were being conflated, with the first printed
        # under the second's name. Average local C weights every NODE equally;
        # transitivity weights every connected TRIPLE equally. On a hub-heavy real
        # connectome they are not close, and which one a reader means is not this
        # function's call to make silently -- so both are reported.
        total_possible = float(possible.sum())
        transitivity = (float(triangles.sum()) / total_possible
                        if total_possible > 0 else 0.0)

        return json.dumps({
            "network_nodes_n": int(n),
            "threshold_applied": float(threshold),
            "input_was_symmetric": symmetric,
            "edge_rule": (
                "r >= threshold: anticorrelated regions are NOT connected "
                "(signed-network convention)" if signed_edges else
                "|r| >= threshold: a strong NEGATIVE correlation IS an edge "
                "(absolute-network convention)"
            ),
            "symmetrise_rule": (
                "input was already symmetric, so nothing was applied" if symmetric
                else f"symmetrise='{symmetrise_key}'" + (
                    ": lower triangle discarded" if symmetrise_key == "upper"
                    else ": averaged with the upper triangle")
            ),
            "graph_metrics": {
                "mean_degree": round(float(degrees.mean()), 4),
                "average_local_clustering_coefficient": round(
                    float(local_clustering.mean()), 4
                ),
                "global_clustering_coefficient": round(transitivity, 4),
                "edge_density": round(float(adj.sum()) / (n * (n - 1)), 4),
            },
            "note": (
                "average_local_clustering_coefficient is the mean over nodes of "
                "each node's own clustering; global_clustering_coefficient is "
                "transitivity, the fraction of connected triples that close into "
                "triangles. They are different quantities and are not "
                "interchangeable in a write-up."
            ),
        }, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"Connectome topology error: {exc}"})


@mcp.tool()
def execute_paper_statistical_tests(
    group1_json: str, group2_json: str, test_type: str = "ttest_ind",
    effect_size_sd: str = "pooled",
) -> str:
    """
    Two-sample hypothesis test with the matching effect size and 95% CI.

    test_type: 'ttest_ind' (Welch), 'ttest_rel' (paired) or 'mannwhitneyu'.
    Paired data gets Cohen's d_z; independent data gets Cohen's d plus Hedges' g
    for small-sample bias. NaNs are dropped per group. Every value is cast to a
    plain Python float/bool so the payload is JSON-serialisable.

    Effect-size sign is consistent across all three tests: POSITIVE means group1 is
    the larger of the two.

    effect_size_sd chooses the denominator of Cohen's d for 'ttest_ind', and the
    choice is reported back as sd_basis because it changes the number:
      'pooled'  (default) sqrt of the variance pooled over n1+n2-2. This ASSUMES
              the two groups share a variance -- which the Welch t sitting beside it
              explicitly refuses to assume, so the two halves of one payload were
              quietly making opposite assumptions.
      'average' d_av: sqrt((s1^2 + s2^2)/2), weighting the two variances equally
              instead of by n, which needs no equal-variance assumption.
    The 95% interval is built from the SAME denominator as the value it surrounds, so
    changing effect_size_sd moves the interval as well as the estimate, and ci_method
    states which construction produced it. That string is static, so it cannot say
    when the large-sample approximation behind the interval actually bites:
    ci_small_sample_caution names the sample size and explains the effect whenever
    min(n1, n2) < 30, and reads "NONE" otherwise. The exact noncentral-t interval is
    NOT computed here; it exists for the pooled denominator only, so choosing
    'average' would rule it out anyway. The descriptives block keys the value by
    the measure itself (cohens_d_pooled or cohens_d_av), never a generic cohens_d.
    Ignored by the paired and Mann-Whitney branches, which have their own measures.
    """
    try:
        g1 = np.asarray(json.loads(group1_json), dtype=float).ravel()
        g2 = np.asarray(json.loads(group2_json), dtype=float).ravel()
    except (json.JSONDecodeError, ValueError) as exc:
        return json.dumps({"error": f"Input JSON could not be parsed: {exc}"})

    g1 = g1[~np.isnan(g1)]
    g2 = g2[~np.isnan(g2)]

    if g1.size < 2 or g2.size < 2:
        return json.dumps({
            "error": f"Both groups need at least 2 finite values "
                     f"(got {g1.size} and {g2.size})."
        })

    kind = test_type.lower().strip()
    if kind not in ("ttest_ind", "ttest_rel", "mannwhitneyu"):
        return json.dumps({
            "error": f"Unsupported test_type '{test_type}'. Use ttest_ind, "
                     f"ttest_rel or mannwhitneyu."
        })

    sd_basis = str(effect_size_sd).strip().lower()
    if sd_basis not in ("pooled", "average"):
        return json.dumps({
            "error": f"effect_size_sd must be 'pooled' or 'average', got "
                     f"{effect_size_sd!r}."
        })

    if kind == "ttest_rel":
        if g1.size != g2.size:
            return json.dumps({
                "error": f"ttest_rel needs equal-length groups "
                         f"(got {g1.size} and {g2.size})."
            })
        if np.std(g1 - g2, ddof=1) == 0:
            return json.dumps({
                "error": "Every paired difference is identical, so the paired "
                         "t-statistic is undefined (division by zero). Check "
                         "that the two columns are really pre/post measures."
            })
    if kind == "ttest_ind" and np.std(g1, ddof=1) == 0 and np.std(g2, ddof=1) == 0:
        return json.dumps({
            "error": "Both groups are constant, so the t-statistic is "
                     "undefined. Report the group means instead."
        })

    try:
        if kind == "ttest_ind":
            result = stats.ttest_ind(g1, g2, equal_var=False)
            measure = "cohens_d_pooled"
        elif kind == "ttest_rel":
            result = stats.ttest_rel(g1, g2)
            measure = "cohens_dz"
        else:
            result = stats.mannwhitneyu(g1, g2, alternative="two-sided")
            measure = "rank_biserial"

        stat = float(result.statistic)
        pval = float(result.pvalue)
        dof = float(result.df) if hasattr(result, "df") else None

        n1, n2 = int(g1.size), int(g2.size)
        t_crit = stats.t.ppf(0.975, dof) if dof else None
        ci_low = ci_high = None

        if kind == "ttest_ind":
            # Welch's t declines to assume equal variances; a pooled SD assumes
            # exactly that. Offering both and naming the one used is the fix --
            # picking for the caller silently was the original fault.
            if sd_basis == "average":
                spread = np.sqrt((np.var(g1, ddof=1) + np.var(g2, ddof=1)) / 2.0)
                measure = "cohens_d_av"
            else:
                spread = np.sqrt(
                    ((n1 - 1) * np.var(g1, ddof=1)
                     + (n2 - 1) * np.var(g2, ddof=1)) / (n1 + n2 - 2)
                )
                measure = "cohens_d_pooled"
            effect = float((g1.mean() - g2.mean()) / spread) if spread > 0 else 0.0
            correction = 1.0 - 3.0 / (4.0 * (n1 + n2) - 9.0)
            # The interval has to be built from the same denominator as the point
            # estimate it surrounds; otherwise the payload reports a d_av sitting
            # inside a pooled d's uncertainty. Both branches keep the same first
            # term -- that is what the equal-population-SD simplification reduces
            # to -- and differ only in the COEFFICIENT on d^2. For d_av the delta
            # method gives
            #     d^2/8 * (1/(n1-1) + 1/(n2-1)),
            # and by AM-GM on (n1-1) and (n2-1) that coefficient equals the pooled
            # one, 1/(2*(n1+n2-2)), exactly when n1 == n2 and exceeds it otherwise.
            # The two intervals still differ on a balanced design, because the d
            # each one uses is a different number; what cannot differ is the
            # penalty charged for it.
            if sd_basis == "average":
                se = np.sqrt((n1 + n2) / (n1 * n2)
                             + (effect ** 2 / 8.0) * (1.0 / (n1 - 1)
                                                      + 1.0 / (n2 - 1)))
            else:
                se = np.sqrt((n1 + n2) / (n1 * n2)
                             + effect ** 2 / (2.0 * (n1 + n2 - 2)))
            ci_method = (f"large-sample SE of {measure} on the {sd_basis} "
                         f"denominator, scaled by a t critical value on the "
                         f"Welch degrees of freedom")
            extra = {
                # Keyed by the measure itself. A generic 'cohens_d' held the d_av
                # whenever 'average' was selected -- the same defect that once had
                # the clustering coefficient reporting a quantity its own name
                # denied, reintroduced one function away from where it was fixed.
                measure: _json_float(effect, 4),
                "hedges_g": _json_float(effect * correction, 4),
                "mean_group1": _json_float(g1.mean()),
                "mean_group2": _json_float(g2.mean()),
            }
        elif kind == "ttest_rel":
            diffs = g1 - g2
            sd = float(np.std(diffs, ddof=1))
            effect = float(diffs.mean() / sd) if sd > 0 else 0.0
            se = np.sqrt(1.0 / n1 + effect ** 2 / (2.0 * n1))
            ci_method = ("large-sample SE of cohens_dz, scaled by a t critical "
                         "value on n-1 degrees of freedom")
            extra = {
                "cohens_dz": _json_float(effect, 4),
                "mean_difference": _json_float(diffs.mean()),
                "sd_of_differences": _json_float(sd),
            }
        else:
            # Sign convention matters more than it looks. scipy returns U for
            # group1, which is 0 when every group1 value sits below every group2
            # value, so 1 - 2U/(n1*n2) comes out POSITIVE for the case the rest of
            # this tool reports with a NEGATIVE Cohen's d. A table mixing t-tests
            # and Mann-Whitney would then have half its effect sizes pointing the
            # wrong way. Flipped to match Cohen's d: positive means group1 larger.
            effect = 2.0 * stat / (n1 * n2) - 1.0
            se = None
            ci_method = "no interval is computed for rank-biserial"
            extra = {
                "rank_biserial": _json_float(effect, 4),
                "mannwhitney_u": _json_float(stat),
                "median_group1": _json_float(np.median(g1)),
                "median_group2": _json_float(np.median(g2)),
            }

        if se is not None and t_crit is not None and np.isfinite(se):
            ci_low = _json_float(effect - t_crit * se, 4)
            ci_high = _json_float(effect + t_crit * se, 4)

        # The SE above is a large-sample result, and ci_method already says so. What
        # a static string cannot say is that at THIS sample size it matters: the
        # interval comes out somewhat too narrow when a group is small, and nothing
        # else in this payload would reveal it. The threshold is quoted inside the
        # message so it is not a silent convention, and the key is always present --
        # "NONE" means it was considered and did not apply.
        smallest = min(n1, n2)
        ci_caution = "NONE"
        if se is not None and smallest < 30:
            ci_caution = (
                f"min(n1, n2) = {smallest} is below 30, so the large-sample SE "
                "behind this interval is doing real work and the interval is "
                "somewhat too narrow at this size. The exact interval inverts the "
                "noncentral t distribution; that construction exists for the pooled "
                "denominator, not for d_av or d_z."
            )

        return json.dumps({
            "test_type": kind,
            "sample_sizes": {"group1": n1, "group2": n2},
            "test_statistic": _json_float(stat),
            "p_value": _json_p(pval),
            "degrees_of_freedom": _json_float(dof, 3),
            "significant_at_0_05": bool(pval < 0.05),
            "effect_size": {
                "measure": measure,
                "value": _json_float(effect, 4),
                "ci_95_low": ci_low,
                "ci_95_high": ci_high,
                "sd_basis": (sd_basis if kind == "ttest_ind" else "not applicable"),
                # The interval is a number in this payload, so it names its own
                # construction. That also surfaces the normal approximation the
                # domain review sheet flags as item 2, in the result rather than
                # only in a file the caller may never open.
                "ci_method": ci_method,
                "ci_small_sample_caution": ci_caution,
            },
            "descriptives": extra,
        }, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"Statistical execution error: {exc}"})


def _descriptives(values: np.ndarray) -> dict:
    """One group's summary statistics. Non-finite values are already removed."""
    n = int(values.size)
    quartiles = np.percentile(values, [25, 50, 75])
    mean = float(values.mean())
    sd = float(values.std(ddof=1)) if n > 1 else None
    return {
        "n": n,
        "mean": _json_float(mean),
        "std_dev": _json_float(sd),
        "median": _json_float(quartiles[1]),
        "iqr": _json_float(quartiles[2] - quartiles[0]),
        "min": _json_float(values.min()),
        "max": _json_float(values.max()),
        "skew": _json_float(stats.skew(values)) if n > 2 else None,
        "excess_kurtosis": (
            _json_float(stats.kurtosis(values)) if n > 3 else None
        ),
        "coefficient_of_variation_percent": (
            _json_float(100.0 * sd / mean, 3)
            if sd is not None and mean != 0 else None
        ),
    }


def _normality(values: np.ndarray):
    """Shapiro-Wilk for one group, or the reason it could not be run."""
    n = int(values.size)
    if n < 3:
        return None, "needs n >= 3"
    if n > 5000:
        # Shapiro-Wilk's approximation degrades badly past 5000 observations.
        return None, "needs n <= 5000 (Scipy's Shapiro-Wilk limit)"
    result = stats.shapiro(values)
    return {
        "test": "shapiro_wilk",
        "statistic": _json_float(result.statistic, 6),
        "p_value": _json_float(result.pvalue, 8),
        "normal_at_0_05": bool(result.pvalue > 0.05),
    }, None


@mcp.tool()
def summarize_dataset_statistics(
    group1_json: str, group2_json: str = "", paired: bool = False
) -> str:
    """
    Descriptive statistics, normality checks, and which test to run next.

    Run this BEFORE execute_paper_statistical_tests. It reports n, mean, SD,
    median, IQR, range, skew and excess kurtosis per group, counts the non-finite
    values it dropped, runs Shapiro-Wilk on each group, and runs Levene's test
    across two groups. `recommended_test` is a literal test_type string that
    execute_paper_statistical_tests accepts, so pass it straight through.

    The recommendation is a starting point, not a verdict -- it cannot see your
    design. A repeated-measures design needs paired=True, and a bimodal or
    ceiling-limited distribution can still pass Shapiro-Wilk at small n.
    """
    try:
        raw1 = json.loads(group1_json)
        raw2 = json.loads(group2_json) if group2_json.strip() else []
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"Input JSON could not be parsed: {exc}"})

    try:
        g1 = np.asarray(raw1, dtype=float).ravel()
        g2 = np.asarray(raw2, dtype=float).ravel()
    except (TypeError, ValueError) as exc:
        return json.dumps({
            "error": f"Groups must be flat arrays of numbers: {exc}"
        })

    dropped1 = int(g1.size - np.count_nonzero(np.isfinite(g1)))
    dropped2 = int(g2.size - np.count_nonzero(np.isfinite(g2)))
    g1 = g1[np.isfinite(g1)]
    g2 = g2[np.isfinite(g2)]

    if g1.size == 0:
        return json.dumps({"error": "group1 has no finite values."})
    if group2_json.strip() and g2.size == 0:
        return json.dumps({"error": "group2 has no finite values."})

    two_groups = bool(group2_json.strip())

    groups = {"group1": _descriptives(g1)}
    normality = {}
    caveats = []

    samples = [("group1", g1)]
    if two_groups:
        samples.append(("group2", g2))
        groups["group2"] = _descriptives(g2)

    for label, sample in samples:
        entry, why = _normality(sample)
        if why:
            normality[label] = {"test": None, "reason_not_run": why}
            caveats.append(f"{label} normality not assessed: {why}.")
        else:
            normality[label] = entry

    levene = None
    if two_groups and g1.size >= 2 and g2.size >= 2:
        result = stats.levene(g1, g2, center="median")
        levene = {
            "test": "brown_forsythe_levene",
            "statistic": _json_float(result.statistic, 6),
            "p_value": _json_float(result.pvalue, 8),
            "equal_variance_at_0_05": bool(result.pvalue > 0.05),
        }

    assessed = [n for n in normality if normality[n].get("test")]
    both_normal = bool(assessed) and all(
        normality[n]["normal_at_0_05"] for n in assessed
    )
    unknown = any(normality[n]["test"] is None for n in normality)

    if not two_groups:
        recommended, rationale = None, (
            "One group only, so there is no comparison to test. Pass "
            "group2_json to get a recommendation."
        )
    elif paired:
        recommended = "ttest_rel"
        rationale = ("paired=True, so the paired t-test is the matching "
                     "parametric test.")
        if not both_normal:
            caveats.append(
                "The difference distribution does not look normal, so a paired "
                "t-test is questionable. The right test is Wilcoxon "
                "signed-rank, which execute_paper_statistical_tests does NOT "
                "implement. Do not substitute mannwhitneyu: it discards the "
                "pairing and loses most of your power."
            )
    elif both_normal:
        recommended = "ttest_ind"
        rationale = (
            "Both groups pass Shapiro-Wilk, so Welch's t-test is appropriate. "
            "It runs with equal_var=False, so Levene's result does not change "
            "the choice."
        )
    elif unknown:
        recommended = "ttest_ind"
        rationale = (
            "Normality could not be assessed at these sample sizes; Welch's "
            "t-test is the default, but look at the histograms first."
        )
    else:
        recommended = "mannwhitneyu"
        rationale = ("At least one group fails Shapiro-Wilk, so the rank-based "
                     "Mann-Whitney U is the safer choice.")

    small = [f"{label} (n={int(sample.size)})"
             for label, sample in samples if sample.size < 3]
    if small:
        caveats.append(
            f"Underpowered for any test here: {', '.join(small)}. Report the "
            f"raw values rather than a p-value."
        )

    return json.dumps({
        "descriptives": groups,
        "normality": normality,
        "variance_test": levene or "not applicable (one group)",
        "non_finite_values_dropped": {
            "group1": dropped1, "group2": dropped2 if two_groups else 0,
        },
        "paired_design": bool(paired) if two_groups else None,
        "recommended_test": recommended,
        "rationale": rationale,
        "caveats": caveats or "NONE",
    }, indent=2)


CORRECTION_METHODS = ("bonferroni", "sidak", "holm", "fdr_bh")


@mcp.tool()
def apply_multiple_comparison_correction(
    p_values_json: str,
    method: str = "fdr_bh",
    alpha: float = 0.05,
    labels_json: str = "",
) -> str:
    """
    Adjust a family of p-values for the fact that you ran many tests.

    method: 'bonferroni' (p*m; always valid, conservative), 'sidak'
    (1-(1-p)^m; marginally less conservative under independence), 'holm'
    (step-down; controls FWER like Bonferroni but is uniformly more powerful --
    prefer it any time you would have reached for Bonferroni), or 'fdr_bh'
    (Benjamini-Hochberg; controls the false DISCOVERY RATE, the usual choice
    when screening hundreds of tests where a few false positives are tolerable).

    Adjusted p-values are forced monotone, so a smaller raw p can never come out
    larger after adjustment, and are clipped at 1.0. Tied raw p-values receive
    equal adjusted p-values. Pass labels_json as '["ROI_a", ...]' to get results
    keyed by name; output order always matches input order.
    """
    try:
        raw = json.loads(p_values_json)
        labels = json.loads(labels_json) if labels_json.strip() else []
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"Input JSON could not be parsed: {exc}"})

    try:
        p = np.asarray(raw, dtype=float).ravel()
    except (TypeError, ValueError) as exc:
        return json.dumps({
            "error": f"p_values_json must be an array of numbers: {exc}"
        })

    if p.size == 0:
        return json.dumps({"error": "p_values_json is empty."})
    if not np.all(np.isfinite(p)):
        return json.dumps({
            "error": "p-values must all be finite; got NaN or Infinity."
        })
    if np.any((p < 0) | (p > 1)):
        offenders = [float(v) for v in p[(p < 0) | (p > 1)][:5]]
        return json.dumps({
            "error": f"p-values must lie in [0, 1]; offending values: "
                     f"{offenders}"
        })
    if labels and not isinstance(labels, list):
        return json.dumps({
            "error": "labels_json must be a JSON array of strings, e.g. "
                     '[\"ROI_a\", \"ROI_b\"].'
        })
    if labels and len(labels) != p.size:
        return json.dumps({
            "error": f"labels_json has {len(labels)} entries but there are "
                     f"{p.size} p-values."
        })
    method_key = method.strip().lower()
    if method_key not in CORRECTION_METHODS:
        return json.dumps({
            "error": f"Unknown method '{method}'. Choose from "
                     f"{list(CORRECTION_METHODS)}."
        })

    alpha = float(alpha)
    if not (0.0 < alpha < 1.0):
        return json.dumps({"error": "alpha must be strictly between 0 and 1."})

    count = int(p.size)
    order = np.argsort(p, kind="stable")
    ranked = p[order]
    ranks = np.arange(1, count + 1, dtype=float)

    if method_key == "bonferroni":
        adjusted_ranked = ranked * count
    elif method_key == "sidak":
        adjusted_ranked = 1.0 - np.power(1.0 - ranked, count)
    elif method_key == "holm":
        # Step-down, then a running maximum so ties and small p cannot make a
        # larger p come out smaller.
        adjusted_ranked = np.maximum.accumulate(ranked * (count - ranks + 1.0))
    else:
        # Step-up, then a running minimum from the top so ties collapse onto the
        # same adjusted value instead of splitting on sort order.
        adjusted_ranked = np.minimum.accumulate(
            (ranked * count / ranks)[::-1]
        )[::-1]

    adjusted_ranked = np.clip(adjusted_ranked, 0.0, 1.0)
    adjusted = np.empty(count, dtype=float)
    adjusted[order] = adjusted_ranked

    significant_before = p < alpha
    significant_after = adjusted < alpha

    results = []
    for index in range(count):
        results.append({
            "label": labels[index] if labels else f"test_{index + 1}",
            "raw_p": _json_p(p[index]),
            "adjusted_p": _json_p(adjusted[index]),
            "significant_before": bool(significant_before[index]),
            "significant_after": bool(significant_after[index]),
            "lost_by_correction": bool(
                significant_before[index] and not significant_after[index]
            ),
        })

    lost = [r["label"] for r in results if r["lost_by_correction"]]
    controls = {
        "bonferroni": "family-wise error rate (FWER)",
        "sidak": "family-wise error rate (FWER), exact only under independence",
        "holm": "family-wise error rate (FWER)",
        "fdr_bh": "false discovery rate (FDR) -- NOT the family-wise error rate",
    }[method_key]

    return json.dumps({
        "method": method_key,
        "controls": controls,
        "alpha": alpha,
        "number_of_tests": count,
        "significant_before": int(significant_before.sum()),
        "significant_after": int(significant_after.sum()),
        "lost_by_correction": lost or "NONE",
        "results": results,
        "note": (
            "Adjusted p-values are monotone and clipped at 1.0. A method that "
            "controls FWER bounds the chance of ANY false positive; one that "
            "controls FDR bounds the expected PROPORTION of false positives "
            "among what you call significant. Do not describe an FDR-adjusted "
            "result as family-wise corrected."
        ),
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "data-analysis")
if __name__ == "__main__":
    mcp.run(transport="stdio")
