"""
game_physics.py -- the arithmetic that quietly decides whether a game feels right.

Nothing here is about geometry. spatial-math already owns SAT, frustum planes,
quaternions and coordinate conventions, and xr-tools already profiles a frame-time
log. What no tool covered is TIME and UNITS, which is where engine work actually
rots, because every one of these failures produces plausible numbers:

  * `position += velocity` with no dt. At 60 fps the character moves twice as far
    per second as at 30 fps. Both runs look smooth. Nothing errors. check_timestep
    _integration_stability runs the same wall-clock duration at several frame rates
    and reports the spread, so "frame-rate dependent" becomes a measured number
    instead of a bug report nobody can reproduce.

  * Explicit Euler on a damped or oscillating system is unstable past a hard
    boundary, and the boundary is computable in advance: k*dt < 2 for decay,
    omega*dt < 2 for an oscillator, 2.785 for RK4. Past it the state diverges while
    still being a finite float, so a spring that slowly explodes looks like a tuning
    problem rather than an arithmetic one. This tool measures the amplification
    matrix of the integrator you actually asked for and bisects its own stability
    limit, then checks the simulation against the closed-form solution.

  * A fast body and a thin wall. A discrete overlap test at each frame says "never
    touched it" when the body passed straight through between two samples.
    check_continuous_collision_sweep computes the swept time of impact, runs the
    discrete test the naive engine would run, and reports the two disagreeing.

  * Rotations moved between engines. convert_coordinate_system_convention says in
    its own description that "winding order and quaternions do NOT travel with the
    numbers". That gap is this tool: it applies the signed permutation to the vector
    part, keeps the scalar, reorders components for the target's storage convention,
    and proves the round trip.

  * Angles crossing +-180. A naive difference takes the 358-degree way around, and
    `if a > 360: a -= 360` never fixes a negative angle.

  * Accumulating dt in float32 for ten minutes. The error grows, and int() truncates
    toward zero so a negative coordinate lands in the wrong tile.

Every tool reports the exact quantity it compared against and how it was derived, so
a verdict can be argued with. Where a claim needs a physics engine this refuses
instead of guessing.
"""

import json
import math
import random
import struct

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("game-physics")

MAX_STEPS = 4000000
MAX_FRAME_RATES = 32
STANDARD_GRAVITY = 9.80665          # m/s^2, exact by definition (CGPM 1901)
TUNNEL_MARGIN_RATIO = 1.05          # flag when travel per step exceeds thickness
EPSILON = 1e-12


def _error(message, **extra) -> str:
    payload = {"status": "ERROR", "error": message}
    payload.update(extra)
    return json.dumps(payload, indent=2)


def _json(payload) -> str:
    return json.dumps(payload, indent=2)


def _num(value, digits: int = 9):
    """Round, and map non-finite to None so the payload stays strict JSON.

    A diverged simulation legitimately reaches inf. Returning 1e400 would make
    json.dumps emit a bare `Infinity`, which the smoke harness rejects -- but
    silently clamping would hide the divergence, which is the whole point of
    running the check. None keeps both facts visible.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(number):
        return "NaN"
    if math.isinf(number):
        return "Infinity" if number > 0 else "-Infinity"
    return round(number, digits)


def _parse_json(raw, what: str):
    """Return (value, error_string). Never guesses when the caller's JSON is bad."""
    if raw is None:
        return None, None
    if isinstance(raw, (list, dict)):
        return raw, None
    try:
        return json.loads(raw), None
    except (TypeError, json.JSONDecodeError) as exc:
        return None, f"{what} is not valid JSON ({exc}). Pass e.g. " \
                     f"a JSON array of numbers."


# --------------------------------------------------------------------------
# Integrators. Each takes the derivative function f(state) -> d(state)/dt so the
# same code serves every system, and returns the state one step later.
# --------------------------------------------------------------------------
def _explicit_euler(f, state, dt):
    return [s + dt * d for s, d in zip(state, f(state))]


def _rk2_midpoint(f, state, dt):
    k1 = f(state)
    mid = [s + 0.5 * dt * d for s, d in zip(state, k1)]
    k2 = f(mid)
    return [s + dt * d for s, d in zip(state, k2)]


def _rk4_classic(f, state, dt):
    k1 = f(state)
    s2 = [s + 0.5 * dt * d for s, d in zip(state, k1)]
    k2 = f(s2)
    s3 = [s + 0.5 * dt * d for s, d in zip(state, k2)]
    k3 = f(s3)
    s4 = [s + dt * d for s, d in zip(state, k3)]
    k4 = f(s4)
    return [s + (dt / 6.0) * (a + 2.0 * b + 2.0 * c + d)
            for s, a, b, c, d in zip(state, k1, k2, k3, k4)]


INTEGRATORS = {
    "explicit_euler": _explicit_euler,
    "rk2_midpoint": _rk2_midpoint,
    "rk4_classic": _rk4_classic,
}


# --------------------------------------------------------------------------
# Systems with a closed-form solution, so accuracy is measured against truth
# rather than against a smaller time step (which only proves consistency).
# --------------------------------------------------------------------------
def _build_system(name: str, k: float, gravity: float):
    """Return a dict describing one testable ODE.

    Every entry carries `exact`, so the tool can state the error against the
    analytic answer. `deriv` is the state derivative used to measure the
    amplification matrix.
    """
    if name == "decay":
        # y' = -k y  ->  y(T) = y0 exp(-k T).  The canonical damping test.
        return {
            "dimension": 1,
            "labels": ["y"],
            "deriv": lambda s: [-k * s[0]],
            "semi_implicit": lambda s, dt: [s[0] / (1.0 + k * dt)],
            "verlet": None,
            "exact": lambda s0, T: [s0[0] * math.exp(-k * T)],
            "energy": lambda s: 0.5 * s[0] * s[0],
            "solution": "y(T) = y0 * exp(-k*T)",
            "limit_rule": "explicit Euler is stable while |1 - k*dt| < 1, "
                          "i.e. dt < 2/k",
        }
    if name == "harmonic_oscillator":
        # x' = v, v' = -k x, omega = sqrt(k). Energy behaviour separates the
        # symplectic schemes from explicit Euler, which is the whole reason to
        # care: an orbit that gains energy every frame looks fine for minutes
        # and then destroys the save.
        omega = math.sqrt(k)

        def exact(s0, T):
            c, s = math.cos(omega * T), math.sin(omega * T)
            return [s0[0] * c + (s0[1] / omega) * s,
                    -s0[0] * omega * s + s0[1] * c]

        return {
            "dimension": 2,
            "labels": ["x", "v"],
            "deriv": lambda s: [s[1], -k * s[0]],
            "semi_implicit": lambda s, dt: [
                s[0] + dt * (s[1] - k * s[0] * dt), s[1] - k * s[0] * dt],
            "verlet": lambda s, dt: _velocity_verlet(s, dt, k),
            "exact": exact,
            "energy": lambda s: 0.5 * (s[1] * s[1] + k * s[0] * s[0]),
            "solution": "x(T) = x0*cos(w*T) + (v0/w)*sin(w*T), w = sqrt(k)",
            "limit_rule": "explicit Euler is UNCONDITIONALLY UNSTABLE here: its "
                          "one-step determinant is 1 + k*dt^2 > 1 for every dt, so "
                          "energy always grows. omega*dt < 2 is the bound for the "
                          "symplectic pair (semi_implicit_euler, velocity_verlet), "
                          "not for explicit Euler; RK4 reaches omega*dt ~ 2.83.",
        }
    if name == "projectile":
        # y' = v, v' = -g. Constant acceleration is the one case where the
        # discrete error is known in closed form: explicit Euler lands at
        # y0 - g*dt^2*N(N-1)/2 = exact + (1/2)*g*T*dt, and semi-implicit lands at
        # exact - (1/2)*g*T*dt. The two straddle the truth symmetrically, which
        # makes this the cleanest available proof that the arithmetic is right.
        g = gravity

        def exact(s0, T):
            return [s0[0] + s0[1] * T - 0.5 * g * T * T, s0[1] - g * T]

        return {
            "dimension": 2,
            "labels": ["y", "v"],
            "deriv": lambda s: [s[1], -g],
            "semi_implicit": lambda s, dt: [s[0] + dt * (s[1] - g * dt),
                                            s[1] - g * dt],
            "verlet": lambda s, dt: [s[0] + s[1] * dt - 0.5 * g * dt * dt,
                                     s[1] - g * dt],
            "exact": exact,
            "energy": lambda s: 0.5 * s[1] * s[1] + g * s[0],
            "solution": "y(T) = y0 + v0*T - (1/2)*g*T^2",
            "limit_rule": "no stability limit for linear free fall; the error is "
                          "O(dt) with leading term (1/2)*g*T*dt",
        }
    return None


def _velocity_verlet(state, dt, k):
    x, v = state
    a0 = -k * x
    x1 = x + v * dt + 0.5 * a0 * dt * dt
    a1 = -k * x1
    return [x1, v + 0.5 * (a0 + a1) * dt]


def _step(system, integrator, state, dt, dt_scaling="linear"):
    """Advance one step. `dt_scaling` reproduces the classic unit bugs.

    'none' is `position += velocity` written without a time step: the state moves
    per FRAME, so the result depends on how fast the machine is. 'quadratic' is
    velocity multiplied by dt*dt, which is right for nothing and shows up anyway.
    """
    if dt_scaling == "none":
        effective = 1.0
    elif dt_scaling == "quadratic":
        effective = dt * dt
    else:
        effective = dt
    if integrator == "semi_implicit_euler":
        return system["semi_implicit"](state, effective)
    if integrator == "velocity_verlet":
        stepper = system["verlet"]
        if stepper is None:
            return None
        return stepper(state, effective)
    return INTEGRATORS[integrator](system["deriv"], state, effective)


def _eigvals_2x2(matrix):
    """Both eigenvalues of a real 2x2 matrix, complex allowed, in closed form.

    Written out rather than pulled from numpy so this server stays stdlib-only: a
    stability check that cannot run because a scientific stack is missing is worse
    than no check.
    """
    a, b = matrix[0][0], matrix[0][1]
    c, d = matrix[1][0], matrix[1][1]
    trace = a + d
    det = a * d - b * c
    root = complex(trace * trace - 4.0 * det) ** 0.5
    return [(trace + root) / 2.0, (trace - root) / 2.0]


def _amplification_matrix(system, integrator, dt, dt_scaling="linear"):
    """The one-step map, measured from the integrator itself.

    Columns are step(basis_j) - step(zero). Subtracting the zero-state response
    keeps this correct for affine systems such as projectile motion, whose update
    carries a constant -g term that is not part of the linear map. Because the
    matrix is measured rather than hard-coded it cannot drift out of agreement with
    the simulation it is being used to predict.
    """
    dim = system["dimension"]
    zero = _step(system, integrator, [0.0] * dim, dt, dt_scaling)
    if zero is None:
        return None
    columns = []
    for index in range(dim):
        basis = [0.0] * dim
        basis[index] = 1.0
        columns.append(_step(system, integrator, basis, dt, dt_scaling))
    if dim == 1:
        return [[columns[0][0] - zero[0]]]
    return [[columns[j][i] - zero[i] for j in range(dim)] for i in range(dim)]


def _spectral_radius(matrix):
    if matrix is None:
        return None
    if len(matrix) == 1:
        return abs(matrix[0][0])
    return max(abs(value) for value in _eigvals_2x2(matrix))


def _find_stability_limit(system, integrator, probe_dt, dt_scaling="linear"):
    """Largest dt for which the measured amplification stays inside the unit circle.

    The spectral radius is not monotonic in dt -- explicit Euler on decay starts at
    1, falls to 0 at dt = 1/k, then climbs back through 1 at dt = 2/k -- so a plain
    bisection from zero would report the wrong crossing. This scans outward for the
    FIRST crossing and then refines that bracket, which is the boundary a designer
    actually has to stay under.
    """
    if probe_dt <= 0:
        return None, "no probe dt"
    lo = probe_dt / 4096.0
    if _spectral_radius(_amplification_matrix(system, integrator, lo,
                                             dt_scaling)) > 1.0 + 1e-9:
        return None, "unstable even at dt/4096, so the scheme has no usable range"
    previous = lo
    cursor = lo
    limit = None
    for _ in range(6000):
        cursor *= 1.0035
        radius = _spectral_radius(_amplification_matrix(system, integrator,
                                                        cursor, dt_scaling))
        if radius is None:
            return None, "integrator not defined for this system"
        if not math.isfinite(radius):
            limit = previous
            break
        if radius > 1.0 + 1e-9:
            limit = cursor
            break
        previous = cursor
        if cursor > 1e6:
            break
    if limit is None:
        return None, "no finite limit found: this scheme is stable for every dt " \
                     "tested up to %.3g s" % cursor
    # Refine the bracket [previous, limit].
    high = limit
    for _ in range(80):
        mid = 0.5 * (previous + high)
        radius = _spectral_radius(_amplification_matrix(system, integrator, mid,
                                                        dt_scaling))
        if radius is not None and math.isfinite(radius) and radius <= 1.0 + 1e-9:
            previous = mid
        else:
            high = mid
    return previous, None


def _simulate(system, integrator, state0, dt, steps, dt_scaling="linear",
              track_energy=False):
    """Run the integrator. Returns (final_state, steps_taken, energy_report)."""
    state = list(state0)
    energy_growth = 0
    energy_samples = []
    initial_energy = None
    max_relative_drift = 0.0
    for index in range(steps):
        state = _step(system, integrator, state, dt, dt_scaling)
        if state is None:
            return None, index, None
        if any(not math.isfinite(value) for value in state):
            return state, index + 1, {"diverged_at_step": index + 1}
        if track_energy:
            energy = system["energy"](state)
            if initial_energy is None:
                initial_energy = energy if abs(energy) > 0 else 1.0
            elif index % max(1, steps // 200) == 0:
                drift = (energy - initial_energy) / abs(initial_energy)
                max_relative_drift = max(max_relative_drift, abs(drift))
                if drift > 1e-9:
                    energy_growth += 1
                energy_samples.append(drift)
    report = None
    if track_energy and energy_samples:
        report = {
            "max_relative_energy_drift": _num(max_relative_drift, 6),
            "sampled_steps_gaining_energy": energy_growth,
            "samples": len(energy_samples),
            "final_relative_drift": _num(energy_samples[-1], 6),
        }
    return state, steps, report


@mcp.tool()
def check_timestep_integration_stability(
    system: str = "harmonic_oscillator",
    integrator: str = "explicit_euler",
    dt: float = 0.016666666666666666,
    duration: float = 10.0,
    initial_state_json: str = "[1.0, 0.0]",
    stiffness: float = 100.0,
    gravity: float = STANDARD_GRAVITY,
    frame_rates_json: str = "[30, 60, 144]",
    dt_scaling: str = "linear",
    work_ms_per_step: float = 0.0,
    frame_budget_ms: float = 1000.0 / 60.0,
    max_catchup_steps: int = 5,
) -> str:
    """
    Prove whether a time step is stable, accurate, and frame-rate independent.

    Three separate questions get conflated in engine work, so they are answered
    separately here.

    STABILITY. The one-step amplification matrix is measured from the integrator
    you named, its spectral radius is computed in closed form, and the largest
    usable dt is found by scanning outward for the first crossing of the unit
    circle. Explicit Euler on y' = -k*y is stable only while k*dt < 2; the
    symplectic pair on an oscillator holds to omega*dt < 2; RK4 reaches 2*sqrt(2).
    Explicit Euler on an oscillator has no stable dt at all, because its one-step
    determinant is 1 + k*dt^2 > 1 -- the state still returns a finite float for a
    long time, which is why an exploding spring reads as a tuning problem instead
    of the arithmetic fault it is.

    ACCURACY. The result is compared against the closed-form solution of the ODE,
    not against a smaller time step -- halving dt only ever proves consistency.
    The observed convergence order is measured by running dt, dt/2 and dt/4, so a
    first-order scheme that was supposed to be second order is caught.

    FRAME-RATE INDEPENDENCE. The same wall-clock duration is run at every frame
    rate you list. `position += velocity` with no dt moves twice as far per second
    at 60 fps as at 30 fps; both look smooth and nothing errors. Pass
    dt_scaling='none' to see what that bug looks like in numbers.

    systems: 'decay' (y' = -k*y), 'harmonic_oscillator' (x' = v, v' = -k*x),
    'projectile' (y' = v, v' = -g). initial_state_json is [y0] or [x0, v0].
    stiffness is k for the first two and unused for projectile, which uses gravity.

    The exact solution is evaluated at steps*dt, the time actually simulated, not
    at the requested duration: comparing a 10.0 s run that landed on 9.996 s
    against exact(10.0) would report a truncation error as an integration error.

    Set work_ms_per_step above zero to also test the fixed-timestep accumulator
    loop for the spiral of death, where catch-up steps outrun the frame budget and
    the game freezes while faithfully simulating.
    """
    valid_integrators = ("explicit_euler", "semi_implicit_euler",
                         "velocity_verlet", "rk2_midpoint", "rk4_classic")
    if integrator not in valid_integrators:
        return _error(f"unknown integrator {integrator!r}. Choose from "
                      f"{list(valid_integrators)}.")
    if dt_scaling not in ("linear", "none", "quadratic"):
        return _error("dt_scaling must be 'linear', 'none' or 'quadratic'.")
    if dt <= 0 or duration <= 0:
        return _error("dt and duration must both be positive.")
    state0, problem = _parse_json(initial_state_json, "initial_state_json")
    if problem:
        return _error(problem)
    if not isinstance(state0, list) or not all(
            isinstance(v, (int, float)) for v in state0):
        return _error("initial_state_json must be a JSON array of numbers, "
                      "e.g. [1.0, 0.0].")
    rates, problem = _parse_json(frame_rates_json, "frame_rates_json")
    if problem:
        return _error(problem)
    if rates is not None and (not isinstance(rates, list)
                              or not all(isinstance(r, (int, float))
                                         and r > 0 for r in rates)):
        return _error("frame_rates_json must be a JSON array of positive "
                      "numbers, e.g. [30, 60, 144].")

    k = stiffness if stiffness > 0 else 1.0
    built = _build_system(system, k, gravity if gravity > 0 else STANDARD_GRAVITY)
    if built is None:
        return _error(f"unknown system {system!r}. Choose from 'decay', "
                      f"'harmonic_oscillator', 'projectile'.")
    if built["dimension"] != len(state0):
        return _error(f"{system} needs {built['dimension']} initial value(s) "
                      f"({built['labels']}), got {len(state0)}.")
    if integrator == "velocity_verlet" and built["verlet"] is None:
        return _error("velocity_verlet is a position/acceleration scheme; it is "
                      f"not defined for {system!r}. Use explicit_euler, "
                      "semi_implicit_euler, rk2_midpoint or rk4_classic.")

    steps = int(round(duration / dt))
    if steps > MAX_STEPS:
        return _error(f"{steps} steps exceeds the {MAX_STEPS} cap. Raise dt or "
                      "shorten duration.")
    simulated = steps * dt

    matrix = _amplification_matrix(built, integrator, dt, dt_scaling)
    radius = _spectral_radius(matrix)
    track = system == "harmonic_oscillator"
    final, taken, energy = _simulate(built, integrator, state0, dt, steps,
                                     dt_scaling, track_energy=track)
    exact = built["exact"](state0, simulated)

    errors = []
    if final is not None:
        errors = [abs(a - b) for a, b in zip(final, exact)]
    max_error = max(errors) if errors else None
    scale = max([abs(v) for v in exact] + [abs(v) for v in state0] + [1.0])

    # Observed order of accuracy. Halving dt only proves consistency against
    # yourself; the reference here is the analytic solution.
    order = None
    order_note = "not measured"
    orders = []
    convergence = []
    if max_error is not None and math.isfinite(max_error):
        previous_error = None
        for level in range(3):
            sub_dt = dt / (2 ** level)
            sub_steps = int(round(duration / sub_dt))
            if sub_steps > MAX_STEPS:
                break
            sub_final, _n, _e = _simulate(built, integrator, state0, sub_dt,
                                          sub_steps, dt_scaling)
            if sub_final is None:
                break
            sub_exact = built["exact"](state0, sub_steps * sub_dt)
            sub_error = max(abs(a - b) for a, b in zip(sub_final, sub_exact))
            convergence.append({"dt": _num(sub_dt, 12), "steps": sub_steps,
                                "max_abs_error": _num(sub_error, 12)})
            if previous_error and sub_error > 0 and previous_error > 0:
                orders.append(math.log2(previous_error / sub_error))
            if sub_error == 0:
                order_note = "exact to machine precision at every dt tested"
                break
            previous_error = sub_error
        if orders:
            order = orders[-1]

    limit_dt, limit_note = _find_stability_limit(built, integrator, dt, dt_scaling)
    stable = (radius is not None and math.isfinite(radius)
              and radius <= 1.0 + 1e-9)

    # An unstable scheme has no measurable order. Its error is dominated by
    # exponential growth, so log2(err(dt)/err(dt/2)) comes out a large positive
    # number that reads exactly like a high-order method. Explicit Euler on an
    # oscillator reported "order 5.24" in development; it is a first-order scheme
    # that is unstable at every dt. Reporting that number at all was the bug.
    if order is not None and not stable:
        order_note = ("not interpretable: the scheme is unstable at these dt, so "
                      "the error is dominated by exponential growth rather than "
                      "by truncation")
        order = None
    elif order is not None and order_note == "not measured":
        disagreement = max(orders) - min(orders) if len(orders) > 1 else 0.0
        order_note = ("consistent across refinement levels" if disagreement < 0.35
                      else "unstable estimate: refinement levels disagree by "
                           "%.2f orders, so the asymptotic regime is not reached"
                           % disagreement)

    frame_rows = []
    verdict_frames = "NOT_TESTED"
    diverged_rates = []
    if rates:
        if len(rates) > MAX_FRAME_RATES:
            return _error(f"frame_rates_json has {len(rates)} entries; the cap is "
                          f"{MAX_FRAME_RATES}.")
        for rate in rates:
            sub_dt = 1.0 / float(rate)
            sub_steps = int(round(duration / sub_dt))
            if sub_steps > MAX_STEPS:
                return _error(f"{rate} fps over {duration} s needs {sub_steps} "
                              f"steps, above the {MAX_STEPS} cap.")
            sub_final, _n, _e = _simulate(built, integrator, state0, sub_dt,
                                          sub_steps, dt_scaling)
            sub_exact = built["exact"](state0, sub_steps * sub_dt)
            frame_rows.append({
                "fps": _num(rate, 4), "dt": _num(sub_dt, 12), "steps": sub_steps,
                "final_state": [_num(v, 9) for v in (sub_final or [])],
                "error_vs_exact": _num(max(abs(a - b) for a, b in
                                           zip(sub_final or exact, sub_exact)), 9),
            })
        # _num() renders a diverged state as the STRING "Infinity" so the payload
        # stays strict JSON. Subtracting those raised TypeError, which meant this
        # tool crashed on exactly the unstable integrator it exists to examine.
        # Divergence is now reported as its own finding instead of subtracted.
        finals, diverged_rates = [], []
        for row in frame_rows:
            values = row["final_state"]
            numeric = [v for v in values if isinstance(v, (int, float))
                       and not isinstance(v, bool)]
            if values and len(numeric) == len(values):
                finals.append(values)
            else:
                diverged_rates.append(row["fps"])
        if len(finals) >= 2:
            spread = max(max(f) - min(f) for f in zip(*finals))
            relative = spread / max(scale, EPSILON)
            errs = [row["error_vs_exact"] for row in frame_rows
                    if row["error_vs_exact"] is not None]
            shrinking = len(errs) >= 2 and errs[-1] < errs[0]
            if relative > 1e-3 and not shrinking:
                verdict_frames = "FRAME_RATE_DEPENDENT"
            elif relative > 1e-3 and shrinking:
                verdict_frames = "CONVERGES_BUT_NOT_IDENTICAL"
            else:
                verdict_frames = "INDEPENDENT"
        if diverged_rates:
            # Diverging at some frame rates and not others is the strongest
            # possible frame-rate dependence, whatever the spread says.
            verdict_frames = "FRAME_RATE_DEPENDENT"


    spiral = None
    if work_ms_per_step > 0:
        accumulator = 0.0
        dt_ms = dt * 1000.0
        starved_frames = 0
        clamped_frames = 0
        worst_catchup = 0
        for _frame in range(600):
            accumulator += frame_budget_ms
            catchup = 0
            while accumulator >= dt_ms and catchup < max(1, max_catchup_steps):
                accumulator -= dt_ms
                catchup += 1
            if catchup >= max(1, max_catchup_steps) and accumulator >= dt_ms:
                clamped_frames += 1
                accumulator = 0.0
            worst_catchup = max(worst_catchup, catchup)
            if catchup * work_ms_per_step > frame_budget_ms:
                starved_frames += 1
        spiral = {
            "work_ms_per_step": _num(work_ms_per_step, 4),
            "frame_budget_ms": _num(frame_budget_ms, 4),
            "steps_required_per_frame": _num(frame_budget_ms / dt_ms, 4),
            "compute_time_per_frame_ms": _num(worst_catchup * work_ms_per_step, 4),
            "frames_over_budget": starved_frames,
            "frames_clamped_by_max_catchup": clamped_frames,
            "verdict": ("SPIRAL_OF_DEATH" if starved_frames > 300 else
                        "MARGINAL" if starved_frames else "HEADROOM"),
            "note": ("catch-up steps cost more than the frame budget, so the "
                     "accumulator grows every frame and the clamp silently "
                     "discards simulation time" if starved_frames > 300 else
                     "the loop keeps up at this cost"),
        }

    verdict = "STABLE" if stable else "UNSTABLE_AT_THIS_DT"
    if not stable and limit_dt:
        verdict = ("UNSTABLE_AT_THIS_DT (stable below dt = %.6g s, i.e. %.1f fps "
                   "or a smaller fixed step)" % (limit_dt, 1.0 / limit_dt))
    recommendations = []
    if not stable:
        recommendations.append(
            "Reduce dt below stability_limit_dt, substep the physics inside each "
            "frame, or use semi_implicit_euler, which is stable for damping at "
            "any dt.")
    if dt_scaling == "none":
        recommendations.append("Multiply the state delta by dt. As written the "
                               "simulation advances per frame, so its speed "
                               "depends on the machine.")
    if order is not None and order < 0.6:
        recommendations.append("Observed order is ~1: this is a first-order "
                               "scheme. rk4_classic or velocity_verlet trades work "
                               "for accuracy at the same dt.")
    if energy and abs(energy.get("final_relative_drift") or 0.0) > 0.05:
        recommendations.append("Energy is drifting. Explicit Euler adds energy to "
                               "an oscillator every step; velocity_verlet or "
                               "semi_implicit_euler keeps the drift bounded.")

    eigenvalues = []
    if matrix and len(matrix) == 2:
        eigenvalues = [{"re": _num(value.real, 9), "im": _num(value.imag, 9)}
                       for value in _eigvals_2x2(matrix)]
    elif matrix:
        eigenvalues = [{"re": _num(matrix[0][0], 9), "im": 0.0}]

    return _json({
        "status": "OK",
        "inputs": {"system": system, "integrator": integrator,
                   "dt": _num(dt, 12), "duration": duration, "stiffness": k,
                   "dt_scaling": dt_scaling,
                   "initial_state": [_num(v, 9) for v in state0]},
        "accounting": {"steps_requested": steps, "steps_taken": taken,
                       "time_simulated_s": _num(simulated, 9),
                       "time_requested_s": duration,
                       "time_lost_to_rounding_s": _num(duration - simulated, 12)},
        "stability": {
            "amplification_matrix": [[_num(v, 9) for v in row]
                                     for row in (matrix or [])],
            "eigenvalues": eigenvalues,
            "spectral_radius": _num(radius, 9),
            "stable": stable,
            "stability_limit_dt": _num(limit_dt, 12),
            "stability_limit_note": limit_note or "measured by scanning outward "
                                                  "for the first unit-circle "
                                                  "crossing",
            "rule": built["limit_rule"],
            "verdict": verdict,
        },
        "accuracy": {
            "closed_form": built["solution"],
            "evaluated_at_time_s": _num(simulated, 9),
            "simulated_final": [_num(v, 9) for v in (final or [])],
            "exact_final": [_num(v, 9) for v in exact],
            "max_abs_error": _num(max_error, 12),
            "relative_error": _num(None if max_error is None
                                   else max_error / scale, 12),
            "observed_order_of_accuracy": _num(order, 3),
            "order_note": order_note,
            "orders_between_refinement_levels": [_num(value, 3)
                                                 for value in orders],
            "refinement_sweep": convergence,
        },
        "energy_behaviour": energy or "NOT_TRACKED (only meaningful for an "
                                      "undamped oscillator)",
        "frame_rate_independence": {
            "runs": frame_rows,
            "verdict": verdict_frames,
            "meaning": "FRAME_RATE_DEPENDENT means two machines at different fps "
                       "simulate different games. CONVERGES_BUT_NOT_IDENTICAL is "
                       "normal for a single-player sim.",
        },
        "accumulator_stress": spiral or "NOT_TESTED (set work_ms_per_step > 0)",
        "recommendations": recommendations or ["none"],
    })


# --------------------------------------------------------------------------
# Swept geometry. The continuous test is the Minkowski difference: grow the
# static obstacle by the mover's size and cast a ray from the mover's centre
# along velocity*dt. That is exact for box-vs-box and sphere-vs-sphere.
# --------------------------------------------------------------------------
def _ray_slab(origin, direction, box_min, box_max):
    """Exact ray/AABB intersection. Returns (t_enter, t_exit) or None."""
    t_enter, t_exit = 0.0, float("inf")
    for axis, (lo, hi) in enumerate(zip(box_min, box_max)):
        low, high = min(lo, hi), max(lo, hi)
        if abs(direction[axis]) < 1e-15:
            if not (low <= origin[axis] <= high):
                return None
            continue
        inverse = 1.0 / direction[axis]
        first = (low - origin[axis]) * inverse
        second = (high - origin[axis]) * inverse
        if first > second:
            first, second = second, first
        t_enter = max(t_enter, first)
        t_exit = min(t_exit, second)
        if t_enter > t_exit:
            return None
    return t_enter, t_exit


def _ray_sphere(origin, direction, centre, radius):
    """Exact ray/sphere intersection. Returns the smallest t >= 0 or None."""
    offset = [o - c for o, c in zip(origin, centre)]
    a = sum(d * d for d in direction)
    if a < 1e-30:
        return 0.0 if sum(o * o for o in offset) <= radius * radius else None
    b = 2.0 * sum(o * d for o, d in zip(offset, direction))
    c = sum(o * o for o in offset) - radius * radius
    discriminant = b * b - 4.0 * a * c
    if discriminant < 0.0:
        return None
    root = math.sqrt(discriminant)
    first = (-b - root) / (2.0 * a)
    if first >= 0.0:
        return first
    second = (-b + root) / (2.0 * a)
    return 0.0 if second >= 0.0 else None


def _aabb_of(shape):
    centre = shape["center"]
    half = shape["half_extents"]
    return ([c - h for c, h in zip(centre, half)],
            [c + h for c, h in zip(centre, half)])


def _expand(box_min, box_max, half):
    return [m - h for m, h in zip(box_min, half)], [m + h for m, h in zip(box_max, half)]


def _overlaps_aabb(shape_a, shape_b):
    a_min, a_max = _aabb_of(shape_a)
    b_min, b_max = _aabb_of(shape_b)
    return all(a_min[i] <= b_max[i] and b_min[i] <= a_max[i]
               for i in range(len(a_min)))


def _distance(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def _swept_circle_past_box_2d(origin, direction, box_min, box_max, radius):
    """Exact circle-vs-AABB sweep in 2D: four face slabs plus four corner discs.

    The Minkowski sum of a box and a disc is the box, four edge rectangles and
    four quarter discs. Testing only the grown box -- which is what most engines
    do -- rounds the corners outward and reports hits that cannot happen when the
    circle grazes a corner diagonally.
    """
    best = None
    grown_min, grown_max = _expand(box_min, box_max, [radius] * 2)
    hit = _ray_slab(origin, direction, grown_min, grown_max)
    if hit is not None:
        t_enter, t_exit = hit
        for candidate in (t_enter, t_exit):
            point = [origin[i] + direction[i] * candidate for i in range(2)]
            inside_face = (box_min[0] - 1e-12 <= point[0] <= box_max[0] + 1e-12
                           or box_min[1] - 1e-12 <= point[1] <= box_max[1] + 1e-12)
            if inside_face and (best is None or candidate < best):
                best = candidate
    for corner_x in (box_min[0], box_max[0]):
        for corner_y in (box_min[1], box_max[1]):
            found = _ray_sphere(origin, direction, [corner_x, corner_y], radius)
            if found is not None and (best is None or found < best):
                best = found
    return best


def _swept_time(mover, obstacle):
    """Earliest fraction of the step at which the two first touch, or None.

    `mover` must carry `displacement` instead of velocity. Returns (t, method) so
    the caller can state which exactness guarantee produced the number.
    """
    mover_shape = mover["shape"]
    obstacle_shape = obstacle["shape"]
    origin = mover["center"]
    direction = mover["displacement"]
    dimension = len(origin)

    if mover_shape == "aabb" and obstacle_shape == "aabb":
        if len(mover["half_extents"]) != dimension:
            return None, "dimension mismatch"
        grown = _expand(*_aabb_of(obstacle), mover["half_extents"])
        hit = _ray_slab(origin, direction, grown[0], grown[1])
        if hit is None:
            return None, "exact box slab"
        return hit[0], "exact box slab"
    if mover_shape in ("circle", "sphere") and obstacle_shape in ("circle",
                                                                  "sphere"):
        total = obstacle["radius"] + mover["radius"]
        found = _ray_sphere(origin, direction, obstacle["center"], total)
        return found, "exact sphere quadratic"
    if mover_shape == "circle" and obstacle_shape == "aabb" and dimension == 2:
        return _swept_circle_past_box_2d(origin, direction, *_aabb_of(obstacle),
                                         mover["radius"]), \
            "exact 2D box faces plus corner discs"
    return None, "UNSUPPORTED"


@mcp.tool()
def check_continuous_collision_sweep(
    mover_json: str,
    obstacles_json: str,
    dt: float = 1.0 / 60.0,
    frames: int = 60,
    substeps_json: str = "[1, 2, 4, 8, 16]",
) -> str:
    """
    Show where a discrete overlap test misses a collision that really happened.

    A body moving 600 units per frame past a wall 0.2 units thick is on one side
    at sample n and on the other at sample n+1. Every per-frame overlap test
    returns false, the bullet renders on both sides, and nothing errors. This runs
    the two tests side by side: the exact swept time of impact, and the discrete
    test a naive engine performs, then reports the frames where they disagree.

    mover_json and each obstacle are {"shape": "aabb"|"circle"|"sphere",
    "center": [...], "half_extents": [...]} for a box or {"radius": r} for a
    round body. The mover also needs "velocity": [...]. 2D and 3D both work; the
    dimension is taken from center.

    Exactness is stated per pair rather than assumed. Box-vs-box uses the
    Minkowski-expanded slab test and is exact. Round-vs-round uses the quadratic
    and is exact. Circle-vs-box in 2D is exact because the Minkowski sum of a box
    and a disc is the box plus four edge rectangles plus four quarter discs, and
    all nine are tested -- growing the box by the radius alone, which is what most
    engines do, rounds the corners outward and invents corner hits. Sphere-vs-box
    in 3D is REFUSED: its exact Minkowski sum needs twelve cylinders, and
    approximating the corners and calling the answer exact is the failure this
    tool exists to catch.

    max_safe_dt is derived, not searched: a step tunnels when the travel along the
    separating axis exceeds the obstacle thickness plus the mover's own extent, so
    the largest step that still lands a sample inside is that distance divided by
    the closing speed. required_substeps is that ratio rounded up.
    """
    mover, problem = _parse_json(mover_json, "mover_json")
    if problem:
        return _error(problem)
    obstacles, problem = _parse_json(obstacles_json, "obstacles_json")
    if problem:
        return _error(problem)
    if not isinstance(mover, dict):
        return _error("mover_json must be one object with shape, center and "
                      "velocity.")
    if isinstance(obstacles, dict):
        obstacles = [obstacles]
    if not isinstance(obstacles, list) or not obstacles:
        return _error("obstacles_json must be a non-empty JSON array of shapes.")
    if dt <= 0 or frames < 1:
        return _error("dt must be positive and frames at least 1.")
    substeps, problem = _parse_json(substeps_json, "substeps_json")
    if problem:
        return _error(problem)
    if substeps is None:
        substeps = [1]
    if not isinstance(substeps, list) or not all(
            isinstance(s, int) and s >= 1 for s in substeps):
        return _error("substeps_json must be a JSON array of positive integers.")
    substeps = sorted(set(substeps))[:12]

    def validate(shape, label):
        if not isinstance(shape, dict):
            return f"{label}: not an object"
        kind = shape.get("shape")
        if kind not in ("aabb", "circle", "sphere"):
            return f"{label}: shape must be 'aabb', 'circle' or 'sphere'"
        center = shape.get("center")
        if not isinstance(center, list) or not all(
                isinstance(v, (int, float)) for v in center):
            return f"{label}: center must be an array of numbers"
        if kind == "aabb":
            half = shape.get("half_extents")
            if not isinstance(half, list) or len(half) != len(center) or not all(
                    isinstance(v, (int, float)) and v > 0 for v in half):
                return (f"{label}: half_extents must be {len(center)} positive "
                        "numbers (HALF-sizes, like spatial-math)")
        else:
            if not isinstance(shape.get("radius"), (int, float)) or shape["radius"] <= 0:
                return f"{label}: radius must be a positive number"
        return None

    problem = validate(mover, "mover")
    if problem:
        return _error(problem)
    for index, obstacle in enumerate(obstacles):
        problem = validate(obstacle, f"obstacles[{index}]")
        if problem:
            return _error(problem)
        if len(obstacle["center"]) != len(mover["center"]):
            return _error(f"obstacles[{index}] is {len(obstacle['center'])}D but "
                          f"the mover is {len(mover['center'])}D.")
    velocity = mover.get("velocity")
    if not isinstance(velocity, list) or len(velocity) != len(mover["center"]):
        return _error(f"mover velocity must be an array of "
                      f"{len(mover['center'])} numbers.")
    dimension = len(mover["center"])
    speed = math.sqrt(sum(v * v for v in velocity))
    if speed <= 0:
        return _error("the mover has zero velocity, so nothing can tunnel.")

    def static_overlap(shape_a, shape_b):
        """Exact static overlap for every supported pair, including sphere-vs-box
        (the static test needs no cylinders; only the swept one does)."""
        first, second = shape_a, shape_b
        if first["shape"] in ("circle", "sphere"):
            first, second = second, first
        if first["shape"] == "aabb" and second["shape"] == "aabb":
            return _overlaps_aabb(first, second)
        if first["shape"] == "aabb":
            box_min, box_max = _aabb_of(first)
            closest = [min(max(c, lo), hi) for c, lo, hi
                       in zip(second["center"], box_min, box_max)]
            return _distance(closest, second["center"]) <= second["radius"] + 1e-12
        return _distance(first["center"], second["center"]) <= \
            first["radius"] + second["radius"] + 1e-12

    def shifted(shape, offset):
        clone = dict(shape)
        clone["center"] = [c + o for c, o in zip(shape["center"], offset)]
        return clone

    max_samples = 200000
    results = []
    tunnel_count = 0
    refused = []
    for index, obstacle in enumerate(obstacles):
        label = obstacle.get("label", f"obstacle_{index}")
        mover_probe = dict(mover)
        mover_probe["displacement"] = [v * dt for v in velocity]
        first_hit_frame = None
        first_hit_time = None
        method = "unknown"
        for frame in range(frames):
            offset = [v * dt * frame for v in velocity]
            mover_probe["center"] = [c + o for c, o in zip(mover["center"],
                                                           offset)]
            found, method = _swept_time(mover_probe, obstacle)
            if method == "UNSUPPORTED":
                break
            if found is not None and 0.0 <= found <= 1.0:
                first_hit_frame = frame
                first_hit_time = frame + found
                break

        if method == "UNSUPPORTED":
            refused.append({
                "label": label,
                "status": "REFUSED",
                "reason": f"a {mover['shape']} sweeping a {obstacle['shape']} in "
                          f"{dimension}D has an exact Minkowski sum with curved "
                          "parts this tool does not implement, and approximating "
                          "them while labelling the answer exact is the failure "
                          "this tool exists to catch.",
                "workaround": "proxy the mover as an aabb, or proxy the obstacle "
                              "as a sphere, and re-run.",
            })
            continue

        discrete = []
        for count in substeps:
            if frames * count > max_samples:
                discrete.append({"substeps_per_frame": count,
                                 "status": "SKIPPED_TOO_MANY_SAMPLES"})
                continue
            caught_frame = None
            for sample in range(1, frames * count + 1):
                offset = [v * dt * sample / count for v in velocity]
                if static_overlap(shifted(mover, offset), obstacle):
                    caught_frame = sample / count
                    break
            discrete.append({"substeps_per_frame": count,
                             "sample_interval": _num(dt / count, 12),
                             "detected_at_frame": _num(caught_frame, 6)
                             if caught_frame is not None else None,
                             "verdict": "DETECTED" if caught_frame is not None
                                        else "MISSED"})
        dominant = max(range(dimension), key=lambda axis: abs(velocity[axis]))
        if mover["shape"] == "aabb":
            mover_extent = 2.0 * mover["half_extents"][dominant]
        else:
            mover_extent = 2.0 * mover["radius"]
        if obstacle["shape"] == "aabb":
            obstacle_thickness = 2.0 * obstacle["half_extents"][dominant]
        else:
            obstacle_thickness = 2.0 * obstacle["radius"]
        closing = abs(velocity[dominant])
        combined = obstacle_thickness + mover_extent
        safe_dt = combined / closing if closing > 0 else None
        travel = speed * dt
        ratio = travel / combined if combined > 0 else None

        single = next((row for row in discrete
                       if row.get("substeps_per_frame") == 1), None)
        continuous_hit = first_hit_frame is not None
        discrete_missed = (single is not None
                           and single.get("verdict") == "MISSED")
        if continuous_hit and discrete_missed:
            verdict = "TUNNELED"
            tunnel_count += 1
        elif continuous_hit:
            verdict = "DETECTED_BY_DISCRETE"
        elif not discrete_missed:
            verdict = "NO_CONTACT_BUT_SAMPLES_LANDED_INSIDE"
        else:
            verdict = "NO_CONTACT"

        results.append({
            "label": label,
            "status": "OK",
            "continuous": {
                "method": method,
                "hit_frame": first_hit_frame,
                "time_of_impact_frames": _num(first_hit_time, 6),
                "time_of_impact_seconds": _num(None if first_hit_time is None
                                               else first_hit_time * dt, 9),
            },
            "discrete": discrete,
            "verdict": verdict,
            "tunnel_geometry": {
                "dominant_axis_index": dominant,
                "obstacle_thickness_on_axis": _num(obstacle_thickness, 9),
                "mover_extent_on_axis": _num(mover_extent, 9),
                "combined_thickness": _num(combined, 9),
                "travel_per_frame": _num(travel, 9),
                "travel_per_frame_over_thickness": _num(ratio, 4),
                "max_safe_dt": _num(safe_dt, 12),
                "required_substeps_per_frame": (math.ceil(travel / combined)
                                                if combined > 0 else None),
                "rule": "a step tunnels when travel on the axis exceeds thickness "
                        "+ mover extent, so any dt under max_safe_dt lands a "
                        "sample inside the obstacle",
            },
        })

    verdict_all = ("TUNNELING_DETECTED" if tunnel_count else
                   "REFUSED" if refused and not results else "NO_TUNNELING")
    return _json({
        "status": "OK",
        "inputs": {"dimension": dimension, "dt": _num(dt, 12), "frames": frames,
                   "speed": _num(speed, 9), "substeps_tested": substeps,
                   "mover": mover.get("label", "mover"),
                   "obstacles_tested": len(obstacles)},
        "accounting": {"obstacles_analysed": len(results),
                       "obstacles_refused": len(refused),
                       "tunneled": tunnel_count, "verdict": verdict_all},
        "per_obstacle": results,
        "refused": refused or "NONE",
        "note": "DETECTED_BY_DISCRETE is not proof of correctness -- it only means "
                "the samples happened to land inside. Lower dt or raise substeps "
                "until travel_per_frame_over_thickness is under 1 and the answer "
                "stops changing.",
    })


# --------------------------------------------------------------------------
# Engine rotation conventions. `permutation` maps engine coordinates into the
# canonical frame (right-handed, Y up, -Z forward, the glTF/OpenGL frame) by
# reading canonical = permutation . engine. `det` is its determinant: -1 means
# the engine frame is left-handed, which reverses triangle winding.
#
# Conjugating a rotation by a signed permutation M gives axis det(M)*M*n with the
# angle unchanged, so the quaternion rule is v' = det(M) * M * v, w' = w. Getting
# this backwards is invisible: the quaternion stays unit-length and the mesh still
# rotates, it just rotates the wrong way.
# --------------------------------------------------------------------------
ENGINE_CONVENTIONS = {
    "opengl": {"permutation": [(1, 0, 0), (0, 1, 0), (0, 0, 1)], "det": 1,
               "storage": "wxyz", "handedness": "right", "up": "+Y",
               "forward": "-Z", "euler_order": "XYZ",
               "euler_note": "no Euler type exists; XYZ intrinsic is assumed"},
    "gltf": {"permutation": [(1, 0, 0), (0, 1, 0), (0, 0, 1)], "det": 1,
             "storage": "wxyz", "handedness": "right", "up": "+Y",
             "forward": "-Z", "euler_order": "XYZ",
             "euler_note": "glTF stores no Euler angles at all"},
    "godot": {"permutation": [(1, 0, 0), (0, 1, 0), (0, 0, 1)], "det": 1,
              "storage": "xyzw", "handedness": "right", "up": "+Y",
              "forward": "-Z", "euler_order": "YXZ",
              "euler_note": "Godot's Basis.from_euler default order YXZ: pass "
                            "rotation_degrees as [x, y, z] with euler_order YXZ"},
    "unity": {"permutation": [(1, 0, 0), (0, 1, 0), (0, 0, -1)], "det": -1,
              "storage": "xyzw", "handedness": "left", "up": "+Y",
              "forward": "+Z", "euler_order": "ZXY",
              "euler_note": "Quaternion.Euler(x,y,z) applies Z first, then X, "
                            "then Y, so pass euler_deg [z, x, y] with order ZXY"},
    "unreal": {"permutation": [(0, 1, 0), (0, 0, 1), (-1, 0, 0)], "det": -1,
               "storage": "xyzw", "handedness": "left", "up": "+Z",
               "forward": "+X", "euler_order": "XYZ",
               "euler_note": "FRotator(Pitch,Yaw,Roll) composes Rz(yaw) then "
                             "Ry(pitch) then Rx(roll), so roll about X is applied "
                             "first: pass euler_deg [roll, pitch, yaw] with "
                             "order XYZ"},
    "blender": {"permutation": [(1, 0, 0), (0, 0, 1), (0, -1, 0)], "det": 1,
                "storage": "wxyz", "handedness": "right", "up": "+Z",
                "forward": "-Y", "euler_order": "XYZ",
                "euler_note": "mathutils Euler order is scene-dependent; XYZ "
                              "assumed unless you pass euler_order"},
}


def _mat_mul(left, right):
    return [[sum(left[i][k] * right[k][j] for k in range(len(right)))
             for j in range(len(right[0]))] for i in range(len(left))]


# `_mat_vec` sat between _mat_mul and _transpose for a while and was never
# called: every place that applies a rotation here does it through
# _quat_to_matrix plus an explicit component expansion, so the generic helper
# had no caller to keep it honest. Deleted rather than left in place, because an
# unexercised numeric helper next to two exercised ones invites the next reader
# to trust a function no test has ever run.


def _transpose(matrix):
    return [list(row) for row in zip(*matrix)]


def _quat_to_matrix(quat):
    """Unit quaternion (w, x, y, z) to a 3x3 rotation matrix."""
    w, x, y, z = quat
    return [
        [1 - 2 * (y * y + z * z), 2 * (x * y - z * w), 2 * (x * z + y * w)],
        [2 * (x * y + z * w), 1 - 2 * (x * x + z * z), 2 * (y * z - x * w)],
        [2 * (x * z - y * w), 2 * (y * z + x * w), 1 - 2 * (x * x + y * y)],
    ]


def _matrix_to_quat(matrix):
    """Shepperd's method, branch-picked so nothing divides by a near-zero term."""
    trace = matrix[0][0] + matrix[1][1] + matrix[2][2]
    if trace > 0.0:
        scale = math.sqrt(trace + 1.0) * 2.0
        return [0.25 * scale, (matrix[2][1] - matrix[1][2]) / scale,
                (matrix[0][2] - matrix[2][0]) / scale,
                (matrix[1][0] - matrix[0][1]) / scale]
    if matrix[0][0] > matrix[1][1] and matrix[0][0] > matrix[2][2]:
        scale = math.sqrt(1.0 + matrix[0][0] - matrix[1][1] - matrix[2][2]) * 2.0
        return [(matrix[2][1] - matrix[1][2]) / scale, 0.25 * scale,
                (matrix[0][1] + matrix[1][0]) / scale,
                (matrix[0][2] + matrix[2][0]) / scale]
    if matrix[1][1] > matrix[2][2]:
        scale = math.sqrt(1.0 + matrix[1][1] - matrix[0][0] - matrix[2][2]) * 2.0
        return [(matrix[0][2] - matrix[2][0]) / scale,
                (matrix[0][1] + matrix[1][0]) / scale, 0.25 * scale,
                (matrix[1][2] + matrix[2][1]) / scale]
    scale = math.sqrt(1.0 + matrix[2][2] - matrix[0][0] - matrix[1][1]) * 2.0
    return [(matrix[1][0] - matrix[0][1]) / scale,
            (matrix[0][2] + matrix[2][0]) / scale,
            (matrix[1][2] + matrix[2][1]) / scale, 0.25 * scale]


def _axis_angle_to_matrix(axis, angle_deg):
    norm = math.sqrt(sum(v * v for v in axis))
    if norm <= 0:
        return None
    x, y, z = [v / norm for v in axis]
    angle = math.radians(angle_deg)
    c, s = math.cos(angle), math.sin(angle)
    t = 1.0 - c
    return [
        [t * x * x + c, t * x * y - s * z, t * x * z + s * y],
        [t * x * y + s * z, t * y * y + c, t * y * z - s * x],
        [t * x * z - s * y, t * y * z + s * x, t * z * z + c],
    ]


def _elementary(axis, angle_deg, handedness):
    """Rotation about one coordinate axis, in that engine's own frame.

    A left-handed frame turns the opposite way about the same named axis for the
    same positive angle, which is why an angle means nothing without the frame it
    was measured in.
    """
    angle = math.radians(angle_deg)
    if handedness == "left":
        angle = -angle
    c, s = math.cos(angle), math.sin(angle)
    if axis == "X":
        return [[1.0, 0.0, 0.0], [0.0, c, -s], [0.0, s, c]]
    if axis == "Y":
        return [[c, 0.0, s], [0.0, 1.0, 0.0], [-s, 0.0, c]]
    return [[c, -s, 0.0], [s, c, 0.0], [0.0, 0.0, 1.0]]


def _euler_to_matrix(angles_deg, order, handedness):
    """Intrinsic rotation: R = R_first . R_second . R_third, first leftmost."""
    matrix = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]]
    for letter, angle in zip(order.upper(), angles_deg):
        if letter not in "XYZ":
            return None
        matrix = _mat_mul(_elementary(letter, angle, handedness), matrix)
    return matrix


def _euler_signs(order, handedness):
    """The three +-1 factors in the Tait-Bryan inverse, read off the forward map.

    _euler_to_matrix applies order[0] first, so the product is
        R = R_p(A_p) . R_q(A_q) . R_r(A_r)
    with r = order[0] (innermost), q = order[1], p = order[2] (outermost). For
    distinct axes the column r of R is R_p R_q e_r, which works out to
        R[p][r] = eps       * sin(A_q)
        R[q][r] = eps_alpha * cos(A_q) sin(A_p)
        R[r][r] =             cos(A_q) cos(A_p)
    and row p is R_r^T R_q^T e_p, giving
        R[p][q] = eps_gamma * cos(A_q) sin(A_r)
        R[p][p] =             cos(A_q) cos(A_r)
    Each sign is therefore just one element of the forward map at a single
    90-degree probe, so nothing has to be transcribed correctly from a table of
    formulas, and the engine's handedness is absorbed by the probe instead of
    being assumed.
    """
    order = order.upper()
    axis_of = {"X": 0, "Y": 1, "Z": 2}
    r, q, p = (axis_of[ch] for ch in order)
    eps = _euler_to_matrix([0.0, 90.0, 0.0], order, handedness)[p][r]
    eps_alpha = _euler_to_matrix([0.0, 0.0, 90.0], order, handedness)[q][r]
    eps_gamma = _euler_to_matrix([90.0, 0.0, 0.0], order, handedness)[p][q]
    return p, q, r, round(eps), round(eps_alpha), round(eps_gamma)


def _matrix_to_euler(matrix, order, handedness):
    """Inverse of _euler_to_matrix, or None when the order is not Tait-Bryan.

    Returns the angles in the caller's own order sequence, so what comes back can
    be pasted straight into the engine that the order came from.
    """
    if len(order) != 3 or sorted(order.upper()) != ["X", "Y", "Z"]:
        return None, "not a Tait-Bryan order (axes must be X, Y and Z once each)"
    p, q, r, eps, eps_alpha, eps_gamma = _euler_signs(order, handedness)
    sin_beta = max(-1.0, min(1.0, eps * matrix[p][r]))
    middle = math.asin(sin_beta)
    gimbal = abs(math.cos(middle)) < 1e-9
    outer = math.atan2(eps_alpha * matrix[q][r], matrix[r][r])
    inner = math.atan2(eps_gamma * matrix[p][q], matrix[p][p]) if not gimbal else 0.0
    angles_in_caller_order = [math.degrees(inner), math.degrees(middle),
                              math.degrees(outer)]
    return angles_in_caller_order, (
        "gimbal lock: cos of the middle angle is zero, so the outer and inner "
        "angles are not separable and the inner one was set to zero" if gimbal
        else "ok")


def _perm_matrix(permutation):
    """The signed permutation as a plain list-of-lists."""
    return [list(row) for row in permutation]


@mcp.tool()
def convert_rotation_between_engines(
    rotation_json: str,
    from_engine: str,
    to_engine: str,
    component_order: str = "",
    euler_order: str = "",
) -> str:
    """
    Move a rotation between engine frames, and prove the answer came back.

    convert_coordinate_system_convention converts points and says in its own
    description that "winding order and quaternions do NOT travel with the
    numbers". This fills that gap. A quaternion moved from a left-handed frame to
    a right-handed one without conjugating the vector part stays unit-length and
    still rotates something, so nothing downstream can tell it is wrong; it just
    turns the other way.

    rotation_json is one of:
      {"quaternion": [...]}              in the source storage order
      {"euler_deg": [a, b, c]}           intrinsic, in the source order
      {"axis": [...], "angle_deg": n}    in the source frame
    Engines: unity, unreal, godot, opengl, gltf, blender.

    euler_order lists the axes from FIRST applied (innermost) to LAST applied
    (outermost), and euler_deg must be given in that same sequence. The angles
    come back in the same sequence you sent, so they can be pasted straight back
    into the engine the order came from.

    The rule applied is v' = det(M) * M * v with w unchanged, where M is the
    signed permutation between the two frames. Conjugating a rotation by a
    reflection maps the axis to det(M)*M*n at the same angle; omitting det(M) is
    the common mistake and it silently reverses the spin.

    Everything is verified rather than asserted. The result is converted back to
    the source frame and compared element-by-element with the input, and the
    extracted Euler angles are pushed back through the forward map. Both errors
    are reported; a round trip that does not close is stated as a failure instead
    of being quietly returned as a number.

    component_order overrides the engine's storage order ("wxyz" or "xyzw") when
    you know the caller disagrees with the default. euler_order likewise overrides
    the engine's intrinsic order. Both overrides are echoed back, because an
    override that is wrong still produces a clean-looking wrong answer.
    """
    from_engine = from_engine.strip().lower()
    to_engine = to_engine.strip().lower()
    for name in (from_engine, to_engine):
        if name not in ENGINE_CONVENTIONS:
            return _error(f"unknown engine {name!r}. Known: "
                          f"{sorted(ENGINE_CONVENTIONS)}.")
    source = ENGINE_CONVENTIONS[from_engine]
    target = ENGINE_CONVENTIONS[to_engine]
    rotation, problem = _parse_json(rotation_json, "rotation_json")
    if problem:
        return _error(problem)
    if not isinstance(rotation, dict):
        return _error('rotation_json must be an object, e.g. '
                      '{"quaternion": [0, 0.7071, 0, 0.7071]}.')

    warnings = []
    src_order = (euler_order.strip().upper() or source["euler_order"])
    tgt_order = (euler_order.strip().upper() or target["euler_order"])
    src_storage = component_order.strip().lower() or source["storage"]
    tgt_storage = component_order.strip().lower() or target["storage"]
    for value in (src_storage, tgt_storage):
        if value not in ("wxyz", "xyzw"):
            return _error("component_order must be 'wxyz' or 'xyzw'.")
    for value in (src_order, tgt_order):
        if sorted(value) != ["X", "Y", "Z"]:
            return _error(f"euler_order {value!r} must use X, Y and Z once each, "
                          "e.g. YXZ. Repeated-axis orders are not Tait-Bryan and "
                          "this tool does not invert them.")

    def to_wxyz(values, storage):
        if len(values) != 4 or not all(isinstance(v, (int, float))
                                       for v in values):
            return None, "a quaternion must be four numbers"
        if storage == "wxyz":
            return list(values), None
        return [values[3], values[0], values[1], values[2]], None

    def from_wxyz(quat, storage):
        if storage == "wxyz":
            return list(quat)
        return [quat[1], quat[2], quat[3], quat[0]]

    source_matrix = None
    interpreted_as = None
    if "quaternion" in rotation:
        quat, problem = to_wxyz(rotation["quaternion"], src_storage)
        if problem:
            return _error(problem)
        norm = math.sqrt(sum(v * v for v in quat))
        if norm < 1e-12:
            return _error("the quaternion has zero length, so it encodes no "
                          "rotation at all.")
        if abs(norm - 1.0) > 1e-3:
            warnings.append(f"the input quaternion has length {norm:.6f}, not 1. "
                            "It was normalised; a non-unit quaternion usually "
                            "means a component-order mistake, not a scaling.")
        quat = [v / norm for v in quat]
        source_matrix = _quat_to_matrix(quat)
        interpreted_as = (f"quaternion in {from_engine} storage order "
                          f"({src_storage})")
    elif "euler_deg" in rotation:
        angles = rotation["euler_deg"]
        if not isinstance(angles, list) or len(angles) != 3 or not all(
                isinstance(v, (int, float)) for v in angles):
            return _error("euler_deg must be three numbers, in the source "
                          f"order {src_order}.")
        source_matrix = _euler_to_matrix(angles, src_order,
                                         source["handedness"])
        interpreted_as = (f"intrinsic Euler {src_order} in {from_engine}'s own "
                          f"{source['handedness']}-handed frame")
        warnings.append(f"Euler angles were read as intrinsic {src_order} because "
                        f"that is {from_engine}'s documented default "
                        f"({source['euler_note']}). Pass euler_order explicitly "
                        "if your code uses another order.")
    elif "axis" in rotation and "angle_deg" in rotation:
        axis = rotation["axis"]
        if not isinstance(axis, list) or len(axis) != 3 or not all(
                isinstance(v, (int, float)) for v in axis):
            return _error("axis must be three numbers.")
        angle = float(rotation["angle_deg"])
        if source["handedness"] == "left":
            angle = -angle
            warnings.append(f"{from_engine} is left-handed, so a positive angle "
                            "turns the other way about the same named axis. The "
                            "angle was negated to build the matrix.")
        source_matrix = _axis_angle_to_matrix(axis, angle)
        if source_matrix is None:
            return _error("the rotation axis has zero length.")
        interpreted_as = f"axis-angle in {from_engine}'s frame"
    else:
        return _error('rotation_json needs one of "quaternion", "euler_deg", or '
                      '"axis" with "angle_deg".')

    source_perm = _perm_matrix(source["permutation"])
    target_perm = _perm_matrix(target["permutation"])
    canonical = _mat_mul(_mat_mul(source_perm, source_matrix),
                         _transpose(source_perm))
    target_matrix = _mat_mul(_mat_mul(_transpose(target_perm), canonical),
                             target_perm)

    canonical_quat = _matrix_to_quat(canonical)
    if canonical_quat[0] < 0:
        canonical_quat = [-v for v in canonical_quat]
    target_quat = _matrix_to_quat(target_matrix)
    if target_quat[0] < 0:
        target_quat = [-v for v in target_quat]

    # Two independent closings. The first asks whether the quaternion we emit
    # still describes the target matrix. The second walks all the way back to the
    # source frame and asks whether it reproduces the matrix we started from,
    # which is the only check that would notice a wrong signed permutation.
    back_target = _quat_to_matrix(target_quat)
    quaternion_round_trip_error = max(abs(back_target[i][j] - target_matrix[i][j])
                                      for i in range(3) for j in range(3))
    back_canonical = _mat_mul(_mat_mul(target_perm, back_target),
                              _transpose(target_perm))
    back_source = _mat_mul(_mat_mul(_transpose(source_perm), back_canonical),
                           source_perm)
    frame_round_trip_error = max(abs(source_matrix[i][j] - back_source[i][j])
                                 for i in range(3) for j in range(3))

    target_euler, euler_note = _matrix_to_euler(target_matrix, tgt_order,
                                                target["handedness"])
    euler_round_trip_error = None
    if target_euler is not None:
        rebuilt = _euler_to_matrix(target_euler, tgt_order,
                                   target["handedness"])
        euler_round_trip_error = max(abs(rebuilt[i][j] - target_matrix[i][j])
                                     for i in range(3) for j in range(3))

    handedness_changed = source["det"] != target["det"]
    if handedness_changed:
        warnings.append(
            f"{from_engine} is {source['handedness']}-handed and {to_engine} is "
            f"{target['handedness']}-handed, so triangle winding order flips. "
            "Reverse the index order of every triangle (or flip back-face "
            "culling) or half your meshes will render invisible. Positions and "
            "normals are handled by convert_coordinate_system_convention; this "
            "tool only carries the rotation.")
    if source["storage"] != target["storage"]:
        warnings.append(f"component storage differs: {from_engine} is "
                        f"{source['storage']}, {to_engine} is "
                        f"{target['storage']}. The emitted quaternion is already "
                        "reordered; do not reorder it again.")

    axis = None
    angle = None
    trace = max(-1.0, min(3.0, target_matrix[0][0] + target_matrix[1][1]
                          + target_matrix[2][2]))
    angle = math.degrees(math.acos(max(-1.0, min(1.0, (trace - 1.0) / 2.0))))
    if abs(angle) < 1e-9:
        axis = [0.0, 1.0, 0.0]
    elif abs(angle - 180.0) < 1e-6:
        axis = [math.sqrt(max(0.0, (target_matrix[i][i] + 1.0) / 2.0))
                for i in range(3)]
    else:
        scale = 1.0 / (2.0 * math.sin(math.radians(angle)))
        axis = [(target_matrix[k][j] - target_matrix[j][k]) * scale
                for j, k in ((2, 1), (0, 2), (1, 0))]

    # Gimbal lock makes the Euler decomposition non-unique, not wrong: at cos of
    # the middle angle equal to zero only the sum of the outer and inner angles is
    # determined, so the reconstruction cannot be expected to match element for
    # element. Letting that fail the whole result would bury the fact that the
    # quaternion and matrix are exact, so it is reported separately.
    euler_gimbal = bool(target_euler) and euler_note.startswith("gimbal")
    euler_ok = (euler_round_trip_error is None
                or euler_round_trip_error < 1e-9 or euler_gimbal)
    closed = (frame_round_trip_error < 1e-9
              and quaternion_round_trip_error < 1e-9)
    if not closed:
        warnings.append("ROUND TRIP DID NOT CLOSE. Do not use this result: the "
                        "numbers below are reported so the discrepancy can be "
                        "diagnosed.")
    elif not euler_ok:
        warnings.append("The quaternion and matrix round-trip exactly, but the "
                        "extracted Euler angles do not reproduce the matrix. "
                        "Prefer the quaternion.")

    return _json({
        "status": "OK" if closed else "UNVERIFIED",
        "interpreted_input_as": interpreted_as,
        "conventions": {
            "from": {k: source[k] for k in ("handedness", "up", "forward",
                                            "storage", "euler_order")},
            "to": {k: target[k] for k in ("handedness", "up", "forward",
                                          "storage", "euler_order")},
            "canonical_frame": "right-handed, +Y up, -Z forward (glTF/OpenGL)",
            "handedness_changed": handedness_changed,
        },
        "canonical_rotation": {
            "matrix": [[_num(v, 12) for v in row] for row in canonical],
            "quaternion_wxyz": [_num(v, 12) for v in canonical_quat],
            "note": "sign canonicalised to w >= 0; q and -q are the same rotation",
        },
        "in_target_engine": {
            "engine": to_engine,
            "matrix": [[_num(v, 12) for v in row] for row in target_matrix],
            "quaternion": [_num(v, 12) for v
                           in from_wxyz(target_quat, tgt_storage)],
            "quaternion_component_order": tgt_storage,
            "euler_deg": ([_num(v, 9) for v in target_euler]
                          if target_euler else None),
            "euler_order": tgt_order,
            "euler_note": euler_note,
            "axis": [_num(v, 12) for v in axis],
            "angle_deg": _num(angle, 9),
        },
        "verification": {
            "quaternion_round_trip_error": _num(quaternion_round_trip_error, 15),
            "frame_round_trip_error": _num(frame_round_trip_error, 15),
            "euler_round_trip_error": _num(euler_round_trip_error, 15),
            "euler_round_trip_meaningful": not euler_gimbal,
            "closed": closed,
            "meaning": "frame_round_trip_error converts the emitted answer back "
                       "to the source frame and compares it with the matrix that "
                       "came in, so a wrong signed permutation cannot hide.",
        },
        "warnings": warnings or ["none"],
    })


def _wrap_signed(angle, period):
    """Wrap into (-period/2, period/2]. Correct for negatives, unlike `if a > 360`."""
    return ((angle + period / 2.0) % period) - period / 2.0


def _broken_wrap(angle, period):
    """The idiom that survives code review: a single subtraction, no loop."""
    if angle > period:
        return angle - period
    return angle


@mcp.tool()
def check_angle_wrapping_integrity(
    angles_deg_json: str,
    targets_deg_json: str = "[]",
    unit: str = "deg",
    step_deg: float = 1.0,
    accumulations: int = 1000,
    lerp_alphas_json: str = "[0.25, 0.5, 0.75]",
) -> str:
    """
    Find the angle bugs that only appear when something crosses +-180.

    Every one of these produces a plausible number, so a test that only checks
    "is it a float" passes them all.

    DIFFERENCE. The heading difference between 359 and 1 is +2 degrees, not 358.
    A naive subtraction turns through the long way, which is why a turret spins
    all the way round to face a target two degrees away.

    WRAPPING. `if angle > 360: angle -= 360` never fires on a negative angle, and
    a single subtraction does nothing when one step moves more than a full turn.
    Both are compared against a real modulo here.

    INTERPOLATION. lerp(350, 10, 0.5) is 180 by the naive formula and 0 by the
    shortest arc. Half-way between two headings 20 degrees apart should not be on
    the opposite side of the circle.

    ACCUMULATION. Adding a step every frame and wrapping with the broken idiom
    drifts, and the drift stays invisible until the object is visibly wrong.

    angles_deg_json is the sequence to walk; targets_deg_json is an optional
    equal-length list to difference against. unit is 'deg' or 'rad'. The
    accumulation test adds step_deg `accumulations` times under each idiom.
    """
    angles, problem = _parse_json(angles_deg_json, "angles_deg_json")
    if problem:
        return _error(problem)
    if not isinstance(angles, list) or not all(isinstance(v, (int, float))
                                              for v in angles):
        return _error("angles_deg_json must be a JSON array of numbers.")
    targets, problem = _parse_json(targets_deg_json, "targets_deg_json")
    if problem:
        return _error(problem)
    if targets is None:
        targets = []
    if not isinstance(targets, list) or not all(isinstance(v, (int, float))
                                               for v in targets):
        return _error("targets_deg_json must be a JSON array of numbers.")
    if unit not in ("deg", "rad"):
        return _error("unit must be 'deg' or 'rad'.")
    period = 360.0 if unit == "deg" else 2.0 * math.pi
    if accumulations < 1 or accumulations > 2000000:
        return _error("accumulations must be between 1 and 2000000.")
    alphas, problem = _parse_json(lerp_alphas_json, "lerp_alphas_json")
    if problem:
        return _error(problem)
    if not isinstance(alphas, list) or not all(
            isinstance(a, (int, float)) and 0.0 <= a <= 1.0 for a in alphas):
        return _error("lerp_alphas_json must be a JSON array of numbers in "
                      "[0, 1].")
    if not angles:
        return _error("angles_deg_json is empty, so there is nothing to check.")
    reference = targets if len(targets) == len(angles) else None

    pairs = []
    long_way = 0
    for index in range(len(angles)):
        first = angles[index]
        second = (reference[index] if reference
                  else angles[(index + 1) % len(angles)])
        naive = second - first
        shortest = _wrap_signed(naive, period)
        takes_long = abs(abs(naive) - abs(shortest)) > 1e-9
        if takes_long:
            long_way += 1
        pairs.append({"from": _num(first, 9), "to": _num(second, 9),
                      "naive_difference": _num(naive, 9),
                      "shortest_difference": _num(shortest, 9),
                      "naive_takes_the_long_way": takes_long})

    wrap_rows = []
    wrap_failures = 0
    half = period / 2.0
    for angle in angles:
        broken = _broken_wrap(angle, period)
        out_of_range = not (-half - 1e-12 < broken <= half + 1e-12)
        if out_of_range:
            wrap_failures += 1
        wrap_rows.append({"input": _num(angle, 9),
                          "signed_wrap": _num(_wrap_signed(angle, period), 9),
                          "positive_wrap": _num(angle % period, 9),
                          "broken_single_subtraction": _num(broken, 9),
                          "broken_left_out_of_range": out_of_range})

    lerp_rows = []
    lerp_errors = []
    for index in range(len(angles)):
        first = angles[index]
        second = (reference[index] if reference
                  else angles[(index + 1) % len(angles)])
        for alpha in alphas:
            naive = first + (second - first) * alpha
            delta = _wrap_signed(second - first, period)
            shortest = _wrap_signed(first + delta * alpha, period)
            error = abs(_wrap_signed(naive - shortest, period))
            lerp_errors.append(error)
            lerp_rows.append({"from": _num(first, 9), "to": _num(second, 9),
                              "alpha": _num(alpha, 6),
                              "naive_lerp": _num(naive, 9),
                              "shortest_arc_lerp": _num(shortest, 9),
                              "angular_error": _num(error, 9)})

    unwrapped = 0.0
    broken_accumulated = 0.0
    correct_accumulated = 0.0
    broken_out_of_range_steps = 0
    for _step in range(accumulations):
        unwrapped += step_deg
        broken_accumulated = _broken_wrap(broken_accumulated + step_deg, period)
        correct_accumulated = _wrap_signed(correct_accumulated + step_deg,
                                           period)
        if not (-half - 1e-9 < broken_accumulated <= half + 1e-9):
            broken_out_of_range_steps += 1
    expected = _wrap_signed(step_deg * accumulations, period)
    broken_drift = abs(_wrap_signed(broken_accumulated - expected, period))
    correct_drift = abs(_wrap_signed(correct_accumulated - expected, period))

    worst_lerp = max(lerp_errors) if lerp_errors else 0.0
    findings = []
    if long_way:
        findings.append(f"{long_way} of {len(pairs)} differences take the long "
                        "way around; use the shortest-arc form")
    if wrap_failures:
        findings.append(f"the single-subtraction idiom leaves {wrap_failures} of "
                        f"{len(angles)} angles outside the principal range")
    if worst_lerp > 1e-9:
        findings.append(f"naive lerp is off by up to {_num(worst_lerp, 6)}; "
                        "interpolate the wrapped delta, not the raw values")
    if broken_out_of_range_steps:
        findings.append(f"the accumulate-and-wrap idiom is out of range on "
                        f"{broken_out_of_range_steps} of {accumulations} steps")

    return _json({
        "status": "OK",
        "inputs": {"count": len(angles), "unit": unit, "period": period,
                   "paired_against": "targets" if reference else "next element",
                   "step": step_deg, "accumulations": accumulations},
        "differences": {"pairs": pairs[:50], "pairs_total": len(pairs),
                        "long_way_around_count": long_way},
        "wrapping": {"rows": wrap_rows[:50], "rows_total": len(wrap_rows),
                     "broken_idiom_failures": wrap_failures},
        "interpolation": {"rows": lerp_rows[:60], "rows_total": len(lerp_rows),
                          "max_angular_error": _num(worst_lerp, 9)},
        "accumulation": {
            "expected_final": _num(expected, 9),
            "unwrapped_final": _num(unwrapped, 6),
            "broken_idiom_final": _num(broken_accumulated, 9),
            "correct_idiom_final": _num(correct_accumulated, 9),
            "broken_idiom_drift": _num(broken_drift, 9),
            "correct_idiom_drift": _num(correct_drift, 9),
            "broken_out_of_range_steps": broken_out_of_range_steps,
            "note": "correct_idiom_drift is float noise, not a bug; the broken "
                    "column is the one to look at",
        },
        "findings": findings or ["none: every idiom tested agrees with the "
                                 "principal-range wrap on this input"],
    })


def _as_float32(value):
    """Round-trip through a 32-bit float, so the error of the real bug shows up."""
    return struct.unpack("<f", struct.pack("<f", value))[0]


@mcp.tool()
def audit_float_accumulation_drift(
    term: str = "constant",
    n_terms: int = 100000,
    value: float = 0.1,
    seed: int = 1234,
    tile_size: float = 1.0,
    probe_positions_json: str = "[-0.5, -1.0, -1.5, 0.5, 1.5]",
) -> str:
    """
    Measure what accumulating a per-frame float actually costs, and where int()
    silently picks the wrong bucket.

    Two failures that never raise.

    DRIFT. `time += deltaTime` in a float32 accumulator loses ground on the clock
    it is supposed to be tracking, and after ten minutes the physics runs at the
    wrong rate. The error is small enough to dismiss and large enough to matter,
    so the only useful answer is a number: this sums the same series four ways --
    naive float64, Kahan compensated, math.fsum, and naive float32 -- and reports
    each error against the correctly rounded sum of the same float terms, plus the
    exponent the error grows at with N. Naive summation grows about like N*epsilon
    when the error is biased and like sqrt(N) when it is not; the exponent says
    which, and only one of those stops getting worse.

    BUCKETING. `int(x / tile)` truncates toward zero while `floor(x / tile)`
    rounds down, so at x = -0.5 with a tile size of 1 they return 0 and -1. Every
    tilemap, spatial hash and chunk loader has this branch, and it only misbehaves
    on the negative side of the origin, which is why it survives testing.

    terms: 'constant' (each term is `value`), 'harmonic' (1/k), 'sine'
    (sin(k*value)), 'uniform_noise' (seeded U[0, value)). The seed is echoed so a
    run reproduces exactly; every method is fed the identical sequence.
    """
    if term not in ("constant", "harmonic", "sine", "uniform_noise"):
        return _error(f"unknown term {term!r}. Choose 'constant', 'harmonic', "
                      f"'sine' or 'uniform_noise'.")
    if n_terms < 2 or n_terms > 2000000:
        return _error("n_terms must be between 2 and 2000000.")
    if tile_size <= 0:
        return _error("tile_size must be positive.")
    positions, problem = _parse_json(probe_positions_json,
                                     "probe_positions_json")
    if problem:
        return _error(problem)
    if positions is None:
        positions = []
    if not isinstance(positions, list) or not all(
            isinstance(v, (int, float)) for v in positions):
        return _error("probe_positions_json must be a JSON array of numbers.")

    def series(count):
        """Re-seeded every call, so each method is fed the identical sequence.

        A shared generator would advance between methods, and the comparison
        would then be between different series rather than between summations.
        """
        generator = random.Random(seed)
        for index in range(1, count + 1):
            if term == "constant":
                yield value
            elif term == "harmonic":
                yield 1.0 / index
            elif term == "sine":
                yield math.sin(index * value)
            else:
                yield generator.uniform(0.0, value)

    def naive_sum(count):
        total = 0.0
        for item in series(count):
            total += item
        return total

    def kahan_sum(count):
        total = 0.0
        compensation = 0.0
        for item in series(count):
            delta = item - compensation
            updated = total + delta
            compensation = (updated - total) - delta
            total = updated
        return total

    def float32_sum(count):
        total = 0.0
        for item in series(count):
            total = _as_float32(total + _as_float32(item))
        return total

    reference = math.fsum(series(n_terms))
    results = {}
    for name, computed in (("naive_float64", naive_sum(n_terms)),
                           ("kahan", kahan_sum(n_terms)),
                           ("math_fsum", reference),
                           ("naive_float32", float32_sum(n_terms))):
        error = abs(computed - reference)
        results[name] = {"value": _num(computed, 15),
                         "abs_error_vs_fsum": _num(error, 18),
                         "ulp_of_reference": (
                             None if error == 0 or reference == 0 else
                             round(error / math.ulp(reference), 3))}

    growth = []
    for divisor in (1, 10, 100):
        count = n_terms // divisor
        if count < 2:
            continue
        local_reference = math.fsum(series(count))
        error = abs(naive_sum(count) - local_reference)
        growth.append({"n": count, "naive_abs_error": _num(error, 18),
                       "reference": _num(local_reference, 12)})
    exponent = None
    usable = [row for row in growth if (row["naive_abs_error"] or 0) > 0]
    if len(usable) >= 2 and usable[0]["n"] != usable[-1]["n"]:
        first, last = usable[0], usable[-1]
        exponent = (math.log(last["naive_abs_error"] / first["naive_abs_error"])
                    / math.log(last["n"] / first["n"]))

    buckets = []
    mismatches = 0
    for position in positions:
        quotient = position / tile_size
        truncated = int(quotient)
        floored = math.floor(quotient)
        differs = truncated != floored
        if differs:
            mismatches += 1
        buckets.append({"position": _num(position, 9),
                        "quotient": _num(quotient, 12),
                        "int_truncates_to": truncated,
                        "floor_gives": floored, "differ": differs,
                        "note": ("int() rounds toward zero, so a negative "
                                 "coordinate lands in the tile on the other side "
                                 "of the origin" if differs else "agree")})

    findings = []
    naive_error = results["naive_float64"]["abs_error_vs_fsum"] or 0.0
    kahan_error = results["kahan"]["abs_error_vs_fsum"] or 0.0
    float32_error = results["naive_float32"]["abs_error_vs_fsum"] or 0.0
    if float32_error > max(naive_error * 100.0, 1e-9):
        findings.append("float32 accumulation error is %s, against %s for "
                        "float64. A float32 time accumulator is the usual cause "
                        "of a simulation drifting away from the clock over a long "
                        "session." % (_num(float32_error, 12),
                                      _num(naive_error, 12)))
    if kahan_error < naive_error:
        findings.append("Kahan summation cut the error from %s to %s for four "
                        "extra operations per term." % (_num(naive_error, 12),
                                                        _num(kahan_error, 12)))
    if exponent is not None and exponent > 0.75:
        findings.append("error grows about like N^%.2f, i.e. linearly: the "
                        "rounding error here is biased, so it keeps getting worse "
                        "for as long as the session runs." % exponent)
    if mismatches:
        findings.append("%d of %d probe positions land in a different bucket "
                        "under int() than under floor(). Use floor() for any "
                        "mapping from world space to a grid."
                        % (mismatches, len(positions)))

    return _json({
        "status": "OK",
        "inputs": {"term": term, "n_terms": n_terms, "value": value,
                   "seed": seed, "tile_size": tile_size},
        "reference_sum": _num(reference, 15),
        "reference_meaning": "math.fsum of the same float terms, i.e. the "
                             "correctly rounded sum. Accumulation error only; "
                             "representation error of the terms themselves is "
                             "excluded because no summation method can recover it.",
        "methods": results,
        "error_growth": {"samples": growth,
                         "measured_exponent": _num(exponent, 4),
                         "interpretation": (
                             "at least linear in N -- the rounding error is "
                             "biased, so it is unbounded"
                             if exponent is not None and exponent > 0.75 else
                             "about sqrt(N) -- an unbiased random walk"
                             if exponent is not None and exponent > 0.25 else
                             "not measurable on this series")},
        "grid_bucketing": {"rows": buckets, "mismatches": mismatches,
                           "rule": "int(x) truncates toward zero; floor(x) rounds "
                                   "down. They differ for every negative "
                                   "non-integer quotient."},
        "findings": findings or ["none: no method separated on this series and no "
                                 "probe position crossed the truncation trap"],
        "portability_notes": [
            "Summation ORDER is not guaranteed to match across compilers or SIMD "
            "builds, so a fixed-order reduction is required for lockstep or "
            "replay.",
            "sin/cos/exp/log are NOT bit-identical across libm implementations. "
            "Do not hash them into a save file or a determinism check.",
            "x87 keeps intermediates at 80 bits unless forced, so the same "
            "expression can produce a different low bit on a different target.",
            "float32 is fine for rendering positions and wrong for anything that "
            "accumulates.",
        ],
    })



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "game-physics")
if __name__ == "__main__":
    mcp.run(transport="stdio")
