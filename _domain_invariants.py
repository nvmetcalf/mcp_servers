"""Check numeric claims against oracles that refuse to reuse the tool's formula.

Restored 2026-11-28. mcp_setup.txt claimed this property; the script was gone.

A correctness gate that re-derives the formula under test proves the tool agrees with
itself. This gate instead asserts facts that hold by definition, from a source the
tool cannot influence:

  * closed-form graph families whose answers are textbook -- K_n has degree n-1,
    density 1 and clustering 1; a star K1,k has mean degree 2k/(k+1) and no triangle
    at all; the ring C_n has degree 2 and density 2/(n-1);
  * the handshaking lemma, sum(deg) = 2|E|, which any degree list must obey;
  * transitivity recounted triple-by-triple in plain Python, with no matrix power
    anywhere in the oracle, because the tool computes it with one;
  * the definition of a frustum: six inward unit normals, an axis point mid-frustum
    inside all six, and a point behind the camera outside at least one;
  * a projection matrix checked against its own definition rather than against
    another matrix -- near must map to NDC -1 and far to +1, it must stay monotonic
    and inside [-1,1], and it must cross zero at exactly 2fn/(f+n). The zero crossing
    is the check that pins the z row independently of the two endpoints, so a matrix
    that reaches both endpoints by cancelling two separate errors still fails here;
  * ordering theorems that hold between correction methods for ANY family of
    p-values: Bonferroni is min(1,mp), Sidak is 1-(1-p)^m and Bernoulli's inequality
    puts it at or below mp, and neither Holm nor BH may exceed Bonferroni.

Two real defects came from exactly this style of check historically: a clustering
coefficient of 2.0 for a triangle, and a rank-biserial signed opposite to the Cohen's
d printed beside it. Both were well-formed JSON and both were invisible to a gate that
only re-derives the formula under test.

THE DOC IS CHECKED, NOT CORRECTED BY HAND: mcp_setup.txt once said Bernoulli
"bounds [Sidak] below by mp". It bounds it ABOVE -- Bernoulli gives
(1-p)^m >= 1-mp, hence 1-(1-p)^m <= mp, which is just the union bound. The doc
now states the true direction, and a section below re-reads the doc and fails if
that ever regresses. A prose correction in a gate's docstring fixes a document
once; asserting against the document keeps it fixed.

The last section plants five faults and requires all five to be detected. A harness
that cannot fail has not checked anything.
"""

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import data_analysis as da  # noqa: E402
import spatial_math as sm  # noqa: E402

TOL = 1e-9

# The connectome tool reports graph metrics rounded to 4 decimal places, so an
# exact-rational oracle has to compare at the precision the output actually carries.
# Asserting 1e-9 against a rounded field produces a failure that reads like a wrong
# number and is really a formatting choice -- which is how a gate gets ignored.
ROUND_TOL = 5e-5



def _matrix(n, edges):
    """Correlation-shaped matrix: 1.0 on the diagonal, 1.0 on each listed edge."""
    m = [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    for a, b in edges:
        m[a][b] = m[b][a] = 1.0
    return m


def _complete(n):
    return _matrix(n, [(a, b) for a in range(n) for b in range(a + 1, n)])


def _star(k):
    """K1,k: node 0 is the hub, k leaves. n = k+1."""
    return _matrix(k + 1, [(0, i) for i in range(1, k + 1)])


def _ring(n):
    return _matrix(n, [(i, (i + 1) % n) for i in range(n)])


def _metrics(mat, threshold=0.5):
    doc = json.loads(da.compute_functional_connectome_topology(
        json.dumps(mat), threshold, True, "upper"))
    return doc, doc["graph_metrics"]


def _triangles_and_triples(mat):
    """Brute-force count of closed triangles and connected triples.

    Deliberately three nested loops over node indices. The tool reaches transitivity
    through a matrix power; an oracle that did the same could repeat the same algebraic
    mistake and report agreement.
    """
    n = len(mat)
    adj = [[1 if (i != j and mat[i][j] >= 0.5) else 0 for j in range(n)]
           for i in range(n)]
    closed = 0
    connected = 0
    for centre in range(n):
        for a in range(n):
            if a == centre or not adj[centre][a]:
                continue
            for b in range(a + 1, n):
                if b == centre or not adj[centre][b]:
                    continue
                connected += 1
                if adj[a][b]:
                    closed += 1
    # No division. A (centre, unordered neighbour pair) IS the triple, so each is
    # counted exactly once. The first version divided both counts by 3 on the theory
    # that a triangle is found at all three vertices -- true of triangles, false of
    # OPEN triples, which have one centre. That made two disjoint components look
    # like a perfect 1.0 where the tool correctly reported 3/4.
    return closed, connected



def _check_graph_families(gate):
    """Textbook answers, asserted against the tool's numbers."""
    for n in (3, 4, 5):
        _doc, g = _metrics(_complete(n))
        want = {"mean_degree": float(n - 1), "edge_density": 1.0,
                "global_clustering_coefficient": 1.0,
                "average_local_clustering_coefficient": 1.0}
        for key, expected in want.items():
            if abs(g[key] - expected) > ROUND_TOL:
                gate.fail("K%d %s = %r, textbook %r" % (n, key, g[key], expected))
        # A coefficient is a fraction. 2.0 for a triangle was one of the two real
        # bugs this style of check found, and it arrives as well-formed JSON.
        for key in ("global_clustering_coefficient",
                    "average_local_clustering_coefficient"):
            if not 0.0 <= g[key] <= 1.0:
                gate.fail("K%d %s = %r is outside [0,1], so it is not a coefficient"
                          % (n, key, g[key]))

    for k in (3, 5, 7):
        _doc, g = _metrics(_star(k))
        want_deg = 2.0 * k / (k + 1)
        if abs(g["mean_degree"] - want_deg) > ROUND_TOL:
            gate.fail("star K1,%d mean_degree = %r, textbook %r"
                      % (k, g["mean_degree"], want_deg))
        if abs(g["global_clustering_coefficient"]) > 1e-9:
            gate.fail("star K1,%d has no triangle, but transitivity = %r"
                      % (k, g["global_clustering_coefficient"]))

    for n in (4, 6, 9):
        _doc, g = _metrics(_ring(n))
        if abs(g["mean_degree"] - 2.0) > ROUND_TOL:
            gate.fail("ring C%d mean_degree = %r, textbook 2.0"
                      % (n, g["mean_degree"]))
        want_density = 2.0 / (n - 1)
        if abs(g["edge_density"] - want_density) > ROUND_TOL:
            gate.fail("ring C%d edge_density = %r, textbook 2/(n-1) = %r"
                      % (n, g["edge_density"], want_density))


def _check_handshaking_and_transitivity(gate):
    """Two identities that must hold on whatever the tool was actually given."""
    cases = (("K4", _complete(4)), ("star K1,4", _star(4)),
             ("ring C6", _ring(6)),
             ("mixed", _matrix(6, [(0, 1), (1, 2), (2, 0), (3, 4), (4, 5)])))
    for label, mat in cases:
        n = len(mat)
        _doc, g = _metrics(mat)
        edges = sum(1 for i in range(n) for j in range(i + 1, n)
                    if mat[i][j] >= 0.5)
        # mean_degree is rounded to 4 dp and then multiplied by n, so the rounding
        # error is amplified by the node count. A fixed tolerance either misses real
        # violations on large graphs or cries wolf on small ones.
        if abs(g["mean_degree"] * n - 2.0 * edges) > ROUND_TOL * n:
            gate.fail("%s violates handshaking: mean_degree %r * n %d != 2|E| = %r"
                      % (label, g["mean_degree"], n, 2.0 * edges))
        want_density = (2.0 * edges) / float(n * (n - 1))
        if abs(g["edge_density"] - want_density) > ROUND_TOL:
            gate.fail("%s edge_density %r != 2|E|/(n(n-1)) = %r"
                      % (label, g["edge_density"], want_density))

        triangles, triples = _triangles_and_triples(mat)
        want_t = (triangles / triples) if triples else 0.0
        got_t = g["global_clustering_coefficient"]
        if abs(got_t - want_t) > ROUND_TOL:
            gate.fail("%s transitivity = %r, but a triple-by-triple recount gives "
                      "%d/%d = %r" % (label, got_t, triangles, triples, want_t))



def _check_frustum(gate):
    fov, aspect, near, far = 90.0, 1.6, 0.1, 100.0
    doc = json.loads(sm.calculate_perspective_frustum_planes(
        fov, aspect, near, far, ""))
    planes = doc["planes"]
    if len(planes) != 6:
        gate.abort("frustum returned %d planes, not 6 -- nothing below this line "
                   "means anything" % len(planes))
    for plane in planes:
        normal = plane["normal_inward"]
        length = sum(c * c for c in normal) ** 0.5
        if abs(length - 1.0) > 1e-6:
            gate.fail("plane %r has |normal| = %r, so the signed-distance test the "
                      "tool documents is not what dot(n,c)+d actually computes"
                      % (plane["name"], length))

    def inside(point):
        return all(sum(n * p for n, p in zip(plane["normal_inward"], point))
                   + plane["d"] >= -1e-9 for plane in planes)

    mid = (near + far) / 2.0
    if not inside([0.0, 0.0, -mid]):
        gate.fail("the axis point mid-frustum at z=-%r must be inside all six "
                  "inward planes" % mid)
    if inside([0.0, 0.0, near / 10.0]):
        gate.fail("a point behind the camera at z=+%r was reported inside the "
                  "frustum" % (near / 10.0))
    if inside([0.0, 0.0, far * 10.0]):
        gate.fail("a point far beyond the far plane was reported inside")


def _ndc_z(matrix, z):
    """Apply the row-major matrix to (0,0,-z,1) and return clip z / clip w."""
    clip_z = matrix[2][2] * (-z) + matrix[2][3]
    clip_w = matrix[3][2] * (-z) + matrix[3][3]
    if abs(clip_w) < 1e-12:
        return None
    return clip_z / clip_w


def _check_projection_matrix(gate):
    """The matrix is a separate output from the planes, and was never verified.

    They are two outputs of one call, so verifying only the planes leaves the matrix
    beside them unclaimed.
    """
    fov, aspect, near, far = 90.0, 1.6, 0.1, 100.0
    doc = json.loads(sm.calculate_perspective_frustum_planes(
        fov, aspect, near, far, ""))
    matrix = doc["projection_matrix_row_major"]

    at_near = _ndc_z(matrix, near)
    at_far = _ndc_z(matrix, far)
    if at_near is None or abs(at_near + 1.0) > 1e-6:
        gate.fail("near plane maps to NDC z=%r, must be -1" % (at_near,))
    if at_far is None or abs(at_far - 1.0) > 1e-6:
        gate.fail("far plane maps to NDC z=%r, must be +1" % (at_far,))

    samples, previous = [], None
    for step in range(41):
        z = near + (far - near) * step / 40.0
        value = _ndc_z(matrix, z)
        if value is None:
            gate.fail("projection degenerate (clip w = 0) at view depth %r" % z)
            continue
        if not -1.0 - 1e-6 <= value <= 1.0 + 1e-6:
            gate.fail("NDC z = %r at view depth %r is outside [-1,1]" % (value, z))
        if previous is not None and value <= previous:
            gate.fail("NDC z is not monotonic across the depth range: %r then %r"
                      % (previous, value))
        previous = value
        samples.append((z, value))

    # The zero crossing pins the z row independently of the two endpoints, so a
    # matrix that reaches both endpoints by cancelling two separate errors still
    # fails here. Solved from the matrix rows, NOT interpolated from samples: z_ndc
    # is affine in 1/d, so a linear scan across a linear depth grid put the crossing
    # at 1.397 when the true value is 0.1998. The first version of this check failed
    # on a correct matrix.
    a_row, b_row = matrix[2][2], matrix[2][3]
    if abs(a_row) < 1e-12:
        gate.fail("projection z row has zero slope, so depth is not mapped at all")
    else:
        crossing = b_row / a_row
        want_zero = 2.0 * far * near / (far + near)
        if abs(crossing - want_zero) > 1e-6:
            gate.fail("NDC z crosses zero at depth %r; the definition says "
                      "2fn/(f+n) = %r" % (crossing, want_zero))

    # The near-plane corners must land on NDC x = +-1, which is what makes the fov
    # parameter mean what its name says. The half-angle is taken from the tool's own
    # left plane, so this cross-checks the matrix against the planes -- two separate
    # outputs of one call. Passing x=0 here (as the first version did) tests nothing,
    # because the x row has no constant term.
    left = next((p for p in doc["planes"] if p["name"] == "left"), None)
    if left is None:
        gate.fail("no plane named 'left', so the corner check has no half-angle")
    else:
        normal = left["normal_inward"]
        if abs(normal[2]) < 1e-12:
            gate.fail("left plane normal has no z component: %s" % (normal,))
        else:
            # The inward normal of the left plane is (cos t, 0, -sin t) where t is
            # the half-angle from the -z axis, so tan(t) = -n_z / n_x. The inverse
            # ratio -- n_x / -n_z -- is the complement, and it made a correct matrix
            # look wrong: it put the half-angle at 32 degrees instead of 58, and the
            # gate reported a defect that was in the oracle. The tool's own
            # near_plane_size (0.32) and corners_view_space (+-0.16) both agree with
            # the matrix, which is how the oracle was shown wrong rather than the
            # tool.
            half_tan = -normal[2] / normal[0]
            for sign, want_x in ((1.0, 1.0), (-1.0, -1.0)):
                px = sign * near * half_tan
                cx = matrix[0][0] * px + matrix[0][2] * (-near) + matrix[0][3]
                cw = matrix[3][0] * px + matrix[3][2] * (-near) + matrix[3][3]
                if abs(cw) < 1e-12:
                    gate.fail("near-plane corner has clip w = 0")
                    continue
                ndc_x = cx / cw
                if abs(ndc_x - want_x) > 1e-6:
                    gate.fail("near-plane corner at x=%r maps to NDC x=%r, must be "
                              "%r -- a frustum whose corner is not at +-1 is not "
                              "the frustum the fov parameter names"
                              % (px, ndc_x, want_x))
    if not 0.0 < near < far:
        gate.fail("parameters themselves are not a valid frustum: near=%r far=%r"
                  % (near, far))


def _adjusted(doc):
    return [r["adjusted_p"] for r in doc["results"]]


def _check_correction_theorems(gate):
    """Ordering facts that hold for ANY family of p-values, on random families."""
    import random

    rng = random.Random(20261128)
    for trial in range(40):
        m = rng.randint(2, 12)
        ps = [round(rng.random(), 6) for _ in range(m)]
        blob = json.dumps(ps)
        bon = _adjusted(json.loads(da.apply_multiple_comparison_correction(
            blob, "bonferroni", 0.05, "")))
        sid = _adjusted(json.loads(da.apply_multiple_comparison_correction(
            blob, "sidak", 0.05, "")))
        holm = _adjusted(json.loads(da.apply_multiple_comparison_correction(
            blob, "holm", 0.05, "")))
        bh = _adjusted(json.loads(da.apply_multiple_comparison_correction(
            blob, "fdr_bh", 0.05, "")))

        for i, p in enumerate(ps):
            want_bon = min(1.0, m * p)
            # 1e-5, not 1e-9: adjusted p is reported rounded to 6 decimals, and a
            # tolerance tighter than the output's own precision reports a formatting
            # choice as a wrong number.
            if abs(bon[i] - want_bon) > 1e-5:
                gate.fail("trial %d: Bonferroni[%d] = %r, definition min(1,mp) = %r"
                          % (trial, i, bon[i], want_bon))
            want_sid = 1.0 - (1.0 - p) ** m
            if abs(sid[i] - want_sid) > 1e-5:
                gate.fail("trial %d: Sidak[%d] = %r, definition 1-(1-p)^m = %r"
                          % (trial, i, sid[i], want_sid))
            # Bernoulli: (1-p)^m >= 1-mp, so Sidak <= mp. The setup doc says the
            # other way round; the direction asserted here is the true one.
            if sid[i] > want_bon + 1e-9:
                gate.fail("trial %d: Sidak[%d] %r exceeds Bonferroni %r, which "
                          "Bernoulli's inequality forbids"
                          % (trial, i, sid[i], want_bon))
            if holm[i] > bon[i] + 1e-9:
                gate.fail("trial %d: Holm[%d] %r exceeds Bonferroni %r"
                          % (trial, i, holm[i], bon[i]))
            if bh[i] > bon[i] + 1e-9:
                gate.fail("trial %d: BH[%d] %r exceeds Bonferroni %r"
                          % (trial, i, bh[i], bon[i]))
        # Monotone in SORTED p, not in the order the family was passed in. The
        # results come back in input order, so comparing neighbours positionally
        # asserted something no theorem claims and failed on every trial.
        pairs = {
            "holm": sorted(zip(ps, holm)),
            "fdr_bh": sorted(zip(ps, bh)),
            "sidak": sorted(zip(ps, sid)),
        }
        for name, ordered in pairs.items():
            for (_p0, a), (_p1, b) in zip(ordered, ordered[1:]):
                if b < a - 1e-6:
                    gate.fail("trial %d: %s adjusted p is not monotone in the "
                              "sorted family (%r at p=%r then %r at p=%r)"
                              % (trial, name, a, _p0, b, _p1))



# --- planted faults --------------------------------------------------------
# The harness must catch all five. Each is a shape that has actually shipped here.
def _clustering_is_a_fraction(doc):
    return 0.0 <= doc["graph_metrics"]["global_clustering_coefficient"] <= 1.0


def _degrees_obey_density(doc):
    g = doc["graph_metrics"]
    n = doc["network_nodes_n"]
    edges = g["edge_density"] * n * (n - 1) / 2.0
    return abs(g["mean_degree"] * n - 2.0 * edges) <= 1e-6


def _normals_are_unit(doc):
    return all(abs(sum(c * c for c in p["normal_inward"]) ** 0.5 - 1.0) <= 1e-6
               for p in doc["planes"])


def _depth_maps_endpoints(doc):
    m = doc["projection_matrix_row_major"]
    return (abs(_ndc_z(m, 0.1) + 1.0) <= 1e-6
            and abs(_ndc_z(m, 100.0) - 1.0) <= 1e-6)


def _effect_size_matches_medians(doc):
    es = doc["effect_size"]["value"]
    spread = doc["descriptives"]["median_group1"] - doc["descriptives"]["median_group2"]
    return (es > 0) == (spread > 0)


FAULTS = [
    ("clustering coefficient above 1.0",
     {"graph_metrics": {"global_clustering_coefficient": 2.0,
                        "mean_degree": 2.0, "edge_density": 1.0}},
     _clustering_is_a_fraction),
    ("mean degree inconsistent with density",
     {"network_nodes_n": 4,
      "graph_metrics": {"mean_degree": 3.0, "edge_density": 0.5}},
     _degrees_obey_density),
    ("frustum normal not unit length",
     {"planes": [{"normal_inward": [2.0, 0.0, 0.0]}]}, _normals_are_unit),
    # Monotonic, and inside [0,1] everywhere: it survives every range and monotonicity
    # check, which is exactly why the exact endpoint values are not redundant.
    ("depth row on [0,1] instead of [-1,1]",
     {"projection_matrix_row_major": [
         [1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0],
         [0.0, 0.0, -0.001001001001001, -0.0001001001001001],
         [0.0, 0.0, -0.01, 1.0]]}, _depth_maps_endpoints),
    ("effect size signed opposite its own medians",
     {"effect_size": {"value": -1.2},
      "descriptives": {"median_group1": 9.0, "median_group2": 2.0}},
     _effect_size_matches_medians),
]


def _fault_results():
    """(name, detected, note) for each planted fault."""
    out = []
    for name, payload, checker in FAULTS:
        try:
            out.append((name, not checker(payload), ""))
        except Exception as exc:
            # Counts as a refusal because a checker that cannot evaluate a malformed
            # payload has certainly not certified it as valid. The reason is recorded
            # rather than dropped, so "refused" and "crashed" stay distinguishable.
            out.append((name, True, "checker raised %s" % type(exc).__name__))
    return out


def selftest() -> str:
    """The fault plant IS the detector control: all five must be caught."""
    missed = [name for name, caught, _note in _fault_results() if not caught]
    if missed:
        raise AssertionError("harness failed to detect: %s" % ", ".join(missed))
    return "all %d planted faults detected" % len(FAULTS)


# --------------------------------------------------------------------------
# The doc's own mathematical claim
# --------------------------------------------------------------------------

# mcp_setup.txt describes this gate and, in doing so, states a theorem. It stated
# it backwards for a while: Bernoulli bounds Sidak ABOVE mp, not below. Correcting
# the sentence once is not the same as keeping it corrected, so the sentence is
# re-read here and asserted against. A doc that describes a check is itself an
# input to be checked.
SIDAK_CLAIM = re.compile(
    r"Sidak\s+is\s+1-\(1-p\)\^m\s+and\s+Bernoulli\s+bounds\s+it\s+(below|above)",
    re.IGNORECASE)


def _check_doc_states_sidak_direction(gate) -> None:
    """Assert mcp_setup.txt gives the Bernoulli/Sidak direction correctly."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcp_setup.txt")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except OSError as exc:
        gate.fail("cannot read mcp_setup.txt to check its claim: %s" % exc)
        return
    # The sentence is wrapped across indented lines, so collapse whitespace before
    # matching. Matching against raw text would fail on the newline alone and the
    # gate would report "claim not found" for a doc that states it perfectly well.
    flat = " ".join(text.split())
    match = SIDAK_CLAIM.search(flat)
    if match is None:
        gate.fail("mcp_setup.txt no longer states the Bernoulli/Sidak direction in a "
                  "recognisable form, so its correctness is unverified rather than "
                  "assumed -- reword the sentence to match SIDAK_CLAIM")
        return
    if match.group(1).lower() == "below":
        gate.fail("mcp_setup.txt says Bernoulli bounds Sidak BELOW by mp. It bounds it "
                  "ABOVE: (1-p)^m >= 1-mp, so 1-(1-p)^m <= mp")


def main() -> int:
    gate = gl.main_gate("_domain_invariants.py")
    # Refuses to report on the tree unless the harness has just proved it can fail.
    gate.run_selftest(selftest)

    _check_graph_families(gate)
    _check_handshaking_and_transitivity(gate)
    _check_frustum(gate)
    _check_projection_matrix(gate)
    _check_correction_theorems(gate)
    _check_doc_states_sidak_direction(gate)

    gate.note("oracles share no formula with the tools: graph families are textbook, "
              "transitivity is recounted triple-by-triple with no matrix power, and "
              "the projection matrix is checked against its own definition")
    gate.note("mcp_setup.txt's own Bernoulli/Sidak sentence is asserted against, not "
              "just corrected by hand -- the doc that describes a gate is an input to it")

    if gate.ok:
        gate.summary("domain invariants hold, and all %d planted faults were caught"
                     % len(FAULTS))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())


