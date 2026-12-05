"""
xr_tools.py -- head-mounted-display concerns.

Four things that only come up together when you are building for a headset: how
the two eyes project, what the controller bindings say, where a sound is relative
to the head, and whether you are hitting the frame budget.

build_stereoscopic_eye_projection_matrices came over from spatial_math's
constituency on purpose: off-axis projection is an interpupillary-distance and
convergence question, and the comfort limits that go with it, rather than a
general geometry one.

Removed in an earlier pass: profile_foveated_rendering_zones returned three
hardcoded zones regardless of the gaze coordinates it was given;
generate_lab_streaming_layer_lsl_marker sent nothing and reported
"BROADCAST_SIMULATED_SUCCESS", which would have silently lost every event offset
in an experiment; initialize_behavioral_telemetry_stream interpolated its
stream_name straight into a path, so '../evil' wrote outside the intended file.

Fixed: map_spatial_audio_hrtf_vectors reported delay_target_ear "LEFT" for
on-median-plane sources where the interaural time difference is zero. It now
reports NEITHER.
"""

import os
import json
import math

import numpy as np

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("xr-tools")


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


def _as_vector(values, length: int, label: str) -> np.ndarray:
    array = np.asarray(values, dtype=float)
    if array.shape != (length,):
        raise ValueError(
            f"{label} must be a {length}-element list, got shape {array.shape}."
        )
    if not np.all(np.isfinite(array)):
        raise ValueError(f"{label} contains NaN or Infinity.")
    return array


def _frustum_matrix(left, right, bottom, top, near, far) -> np.ndarray:
    """glFrustum-style matrix (OpenGL column-convention, row-major array)."""
    if right <= left or top <= bottom:
        raise ValueError("frustum bounds are inverted")
    return np.array([
        [2 * near / (right - left), 0.0, (right + left) / (right - left), 0.0],
        [0.0, 2 * near / (top - bottom), (top + bottom) / (top - bottom), 0.0],
        [0.0, 0.0, -(far + near) / (far - near),
         -2 * far * near / (far - near)],
        [0.0, 0.0, -1.0, 0.0],
    ], dtype=float)


@mcp.tool()
def build_stereoscopic_eye_projection_matrices(
    ipd_millimeters: float, fov_degrees: float, aspect_ratio: float,
    near_plane: float, far_plane: float, convergence_distance: float = 0.0,
) -> str:
    """
    Build the left/right off-axis projection matrices for a stereo camera rig.

    The matrices are asymmetric (off-axis), not a symmetric frustum plus a shift
    number you would have to convert yourself -- each one goes straight to the API.

    convergence_distance = 0 gives parallel (toe-in-free) eyes, which is what
    post-warp VR compositors want. A positive distance shifts each frustum so
    the convergence plane lands on the screen plane with no horizontal
    disparity, and reports the equivalent eye yaw for rigs that toe-in instead.
    """
    try:
        ipd = float(ipd_millimeters)
        fov = float(fov_degrees)
        aspect = float(aspect_ratio)
        near = float(near_plane)
        far = float(far_plane)
        convergence = float(convergence_distance)
    except (TypeError, ValueError) as exc:
        return _error(f"bad numeric argument -- {exc}")

    if not (10.0 <= ipd <= 100.0):
        return (_error(f"IPD of {ipd} mm is outside the human range (10-100 mm). "
                f"Typical adults are 54-74 mm; check your units."))
    if not (0.0 < fov < 180.0):
        return _error(f"fov_degrees must be between 0 and 180, got {fov}.")
    if aspect <= 0:
        return _error(f"aspect_ratio must be positive, got {aspect}.")
    if not (0.0 < near < far):
        return _error(f"need 0 < near_plane < far_plane (got {near}, {far}).")
    if convergence < 0:
        return _error("convergence_distance must be >= 0 (0 means parallel eyes).")
    if convergence > 0 and convergence <= near:
        return (_error("convergence_distance must be greater than near_plane, "
                "otherwise the frustum self-intersects."))

    half_ipd_metres = (ipd / 1000.0) / 2.0
    tan_half_fov = math.tan(math.radians(fov) / 2.0)
    top = near * tan_half_fov
    bottom = -top
    right_bound = top * aspect
    left_bound = -right_bound

    if convergence > 0:
        shift = half_ipd_metres * near / convergence
    else:
        shift = 0.0

    eyes = {}
    for eye, sign in (("left", 1.0), ("right", -1.0)):
        # Off-axis: slide the frustum by the eye offset projected to near plane.
        eye_shift = sign * (half_ipd_metres if convergence == 0 else shift)
        matrix = _frustum_matrix(left_bound + eye_shift, right_bound + eye_shift,
                                 bottom, top, near, far)
        horizontal_fov = math.degrees(
            math.atan2(right_bound + eye_shift, near)
            - math.atan2(left_bound + eye_shift, near)
        )
        eyes[eye] = {
            "camera_x_translation_metres": -sign * half_ipd_metres,
            "projection_matrix_row_major": matrix.tolist(),
            "horizontal_fov_degrees": round(horizontal_fov, 4),
            "near_plane_shift_metres": round(eye_shift, 9),
        }

    payload = {
        "ipd_millimeters": ipd,
        "vertical_fov_degrees": fov,
        "aspect_ratio": aspect,
        "near_plane": near, "far_plane": far,
        "eye_mode": ("converged" if convergence > 0 else "parallel"),
        "convergence_distance": convergence,
        "left_eye": eyes["left"],
        "right_eye": eyes["right"],
    }
    if convergence > 0:
        payload["equivalent_eye_yaw_degrees"] = round(
            math.degrees(math.atan2(half_ipd_metres, convergence)), 4
        )
        payload["angular_disparity_at_convergence_degrees"] = round(
            2.0 * math.degrees(math.atan2(half_ipd_metres, convergence)), 4
        )
        payload["angular_disparity_at_far_plane_degrees"] = round(
            2.0 * math.degrees(math.atan2(half_ipd_metres, far)), 4
        )
    if not (54.0 <= ipd <= 74.0):
        payload["ipd_note"] = ("Value is outside the typical adult range of "
                              "54-74 mm; verify it is a measured IPD in mm.")
    return json.dumps(payload, indent=2)


OPENXR_ACTION_TYPES = {
    "none", "bool", "float", "vector1f", "vector2f", "vector3f",
    "pose", "vibration", "tracker",
}


@mcp.tool()
def validate_openxr_action_manifest(manifest_file_path: str) -> str:
    """
    Audit an OpenXR .action_manifest / .actions file for real schema problems.

    The runtime rejects a bad action map at xrCreateActionSet time, which lands
    as an opaque XR_ERROR_* deep inside loader initialisation. This checks the
    things that actually break: missing action_sets, action names that do not
    start with '/', duplicate names, types outside the XrActionType enum, and
    interaction_profile bindings that point at actions that were never declared.
    """
    expanded_path = os.path.abspath(os.path.expanduser(manifest_file_path))
    if not os.path.isfile(expanded_path):
        return _error(f"manifest not found: '{expanded_path}'")

    try:
        with open(expanded_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        return _error(f"'{expanded_path}' is not valid JSON: {exc}")
    except OSError as exc:
        return _error(f"could not read manifest: {exc}")

    if not isinstance(data, dict):
        return _error("the action manifest root must be a JSON object.")

    errors, warnings = [], []

    action_sets = data.get("action_sets")
    if action_sets is None:
        errors.append("root object has no 'action_sets' array")
        action_sets = []
    elif not isinstance(action_sets, list):
        errors.append("'action_sets' must be an array")
        action_sets = []

    set_names = set()
    for index, action_set in enumerate(action_sets):
        if not isinstance(action_set, dict):
            errors.append(f"action_sets[{index}] is not an object")
            continue
        name = action_set.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"action_sets[{index}] has no 'name'")
            continue
        if not name.startswith("/"):
            errors.append(f"action_set '{name}' must start with '/'")
        if name in set_names:
            errors.append(f"duplicate action_set name '{name}'")
        set_names.add(name)
        if not action_set.get("localization"):
            warnings.append(f"action_set '{name}' has no 'localization' string")

    actions = data.get("actions")
    if actions is None:
        errors.append("root object has no 'actions' array")
        actions = []
    elif not isinstance(actions, list):
        errors.append("'actions' must be an array")
        actions = []

    action_names = set()
    for index, action in enumerate(actions):
        if not isinstance(action, dict):
            errors.append(f"actions[{index}] is not an object")
            continue
        name = action.get("name")
        label = name if isinstance(name, str) else f"actions[{index}]"
        if not isinstance(name, str) or not name:
            errors.append(f"actions[{index}] has no 'name'")
        else:
            if not name.startswith("/"):
                errors.append(f"action '{name}' must start with '/'")
            if name in action_names:
                errors.append(f"duplicate action name '{name}'")
            action_names.add(name)

        action_type = action.get("type")
        if action_type not in OPENXR_ACTION_TYPES:
            errors.append(
                f"action '{label}' has type {action_type!r}; expected one of "
                f"{sorted(OPENXR_ACTION_TYPES)}"
            )
        if action_type == "vibration" and action.get("sources") is not None:
            warnings.append(
                f"action '{label}' is a vibration (output) action but declares "
                f"'sources'; vibration bindings belong in 'suggested_bindings'"
            )

    # Bindings must resolve to declared actions.
    profiles = data.get("interaction_profile_outputs", [])
    if not isinstance(profiles, list):
        errors.append("'interaction_profile_outputs' must be an array if present")
        profiles = []
    for index, profile in enumerate(profiles):
        if not isinstance(profile, dict):
            continue
        for slot in ("sources", "suggested_bindings"):
            entries = profile.get(slot, []) or []
            if not isinstance(entries, list):
                errors.append(f"interaction_profile_outputs[{index}].{slot} "
                              f"must be an array")
                continue
            for entry in entries:
                if isinstance(entry, dict) and "action" in entry:
                    target = entry["action"]
                    if target not in action_names:
                        errors.append(
                            f"profile '{profile.get('profile', index)}' binds to "
                            f"undeclared action '{target}'"
                        )

    if not actions:
        warnings.append("no actions declared; the runtime will start but no "
                        "controller input will resolve")

    return json.dumps({
        "manifest": expanded_path,
        "action_set_count": len(action_sets),
        "action_count": len(actions),
        "declared_action_names": sorted(action_names)[:80],
        "compliant": not errors,
        "errors": errors[:60],
        "error_count": len(errors),
        "warnings": warnings[:30],
    }, indent=2)


@mcp.tool()
def map_spatial_audio_hrtf_vectors(
    listener_pos: list, listener_forward: list, sound_source_pos: list,
    listener_up: list = None, head_radius_meters: float = 0.0875,
    speed_of_sound: float = 343.0, reference_distance: float = 1.0,
    clamp_near_field: bool = True,
) -> str:
    """
    Azimuth, elevation, distance attenuation and Woodworth ITD for a sound.

    The azimuth sign convention is returned explicitly rather than buried in a
    boolean, because left/right flips are the most common spatial-audio bug and
    are invisible unless you print the convention.

    listener_up defaults to [0,1,0]; pass the camera's real up vector when the
    listener can roll, otherwise the side test degenerates and flips randomly.
    Elevation is reported too -- a source directly above the head has azimuth 0
    but must not be panned to the centre channel.

    Distance attenuation is gain = reference_distance / max(reference_distance,
    distance) with clamp_near_field=True (default), so a source closer than the
    reference is NOT amplified above unity. That is a real decision about a
    proximity cue, not a neutral default: set clamp_near_field=False for true
    inverse-distance rolloff, where gain exceeds 1.0 inside the reference range
    and you are responsible for headroom. The model used is named in the output.
    """
    try:
        listener = _as_vector(listener_pos, 3, "listener_pos")
        forward = _as_vector(listener_forward, 3, "listener_forward")
        source = _as_vector(sound_source_pos, 3, "sound_source_pos")
        up = (np.array([0.0, 1.0, 0.0]) if listener_up is None
              else _as_vector(listener_up, 3, "listener_up"))
        head_radius = float(head_radius_meters)
        sound_speed = float(speed_of_sound)
        reference = float(reference_distance)
    except (ValueError, TypeError) as exc:
        return _error(f"bad input -- {exc}")

    if reference <= 0:
        return _error(f"reference_distance must be > 0, got {reference}.")

    forward_length = float(np.linalg.norm(forward))
    if forward_length < 1e-9:
        return _error("listener_forward is a zero vector; the listener has no facing.")
    forward = forward / forward_length

    up = up - float(np.dot(up, forward)) * forward
    up_length = float(np.linalg.norm(up))
    if up_length < 1e-9:
        return (_error("listener_up is parallel to listener_forward; pick a "
                "different up vector (the listener is gimbal-locked)."))
    up = up / up_length
    right = np.cross(forward, up)

    delta = source - listener
    distance = float(np.linalg.norm(delta))
    if distance < 1e-6:
        return json.dumps({
            "warning": "source is at the listener position",
            "azimuth_degrees": 0.0, "elevation_degrees": 0.0,
            "distance_metres": 0.0, "gain_linear": 1.0, "itd_seconds": 0.0,
        }, indent=2)

    direction = delta / distance
    azimuth = math.degrees(math.atan2(float(np.dot(direction, right)),
                                      float(np.dot(direction, forward))))
    elevation = math.degrees(
        math.asin(max(-1.0, min(1.0, float(np.dot(direction, up)))))
    )

    # Woodworth sphere-head ITD: far-field approximation.
    angle_rad = math.radians(abs(azimuth))
    itd = (head_radius / sound_speed) * (angle_rad + math.sin(angle_rad))

    # Inverse distance from a reference range. Both the reference and the clamp
    # were hardcoded to one metre, which silently meant a source at 0.25 m was no
    # louder than one at 1 m -- a consequential thing to do to a proximity cue,
    # and invisible in the result. Both are arguments now, and the model used is
    # named in the output so a saved mix carries its own assumption.
    if clamp_near_field:
        gain = reference / max(reference, distance)
    else:
        gain = reference / max(distance, 1e-9)

    return json.dumps({
        "azimuth_degrees": round(azimuth, 4),
        "elevation_degrees": round(elevation, 4),
        "distance_metres": round(distance, 6),
        "side": "RIGHT" if azimuth > 0 else ("LEFT" if azimuth < 0 else "MEDIAN"),
        "azimuth_convention": ("0 = straight ahead, +90 = listener's RIGHT, "
                               "-90 = listener's LEFT"),
        "attenuation_model": (
            f"gain = {reference} / max({reference}, distance); clamped, so a "
            f"source nearer than {reference} m is not louder than one at it"
            if clamp_near_field else
            f"gain = {reference} / distance, unclamped; gain exceeds 1.0 inside "
            f"{reference} m and you own the headroom"
        ),
        "dsp_targets": {
            "gain_linear": round(gain, 6),
            "gain_decibels": round(20.0 * math.log10(gain), 4),
            "interaural_time_delay_seconds": round(itd, 9),
            "interaural_time_delay_milliseconds": round(itd * 1000.0, 4),
            "delay_target_ear": ("RIGHT" if azimuth > 1e-9 else
                                 "LEFT" if azimuth < -1e-9 else "NEITHER"),
        },
        "model_note": ("Woodworth spherical-head ITD with a "
                       f"{head_radius * 1000:.1f} mm head radius at "
                       f"{sound_speed} m/s; ignores the near field and pinna "
                       f"cues, so it is a panning delay, not a measured HRTF."),
    }, indent=2)


@mcp.tool()
def profile_frame_time_jitter(
    frame_deltas_ms_json: str, target_fps: float = 90.0,
    budget_ms_json: str = "",
) -> str:
    """
    Analyse a frame-pacing log: percentiles, jitter, long frames and hitches.

    Pass raw frame DELIVERY intervals in milliseconds. Mean FPS hides the
    problem: a 90 FPS average with one 40 ms spike feels worse than a steady
    75 FPS. Reports p50/p95/p99, the fraction of frames over budget, and the
    longest run of consecutive long frames, which is what a user perceives as a
    hitch rather than a blip.

    budget_ms_json optionally overrides the 1000/target_fps thresholds, e.g.
    '{"long_frame": 22.2, "drop": 33.3}'.
    """
    try:
        deltas = np.asarray(json.loads(frame_deltas_ms_json), dtype=float)
        target = float(target_fps)
    except json.JSONDecodeError as exc:
        return _error(f"frame_deltas_ms_json is not valid JSON: {exc}")
    except (TypeError, ValueError) as exc:
        return _error(f"bad input -- {exc}")

    if deltas.ndim != 1:
        return _error(f"frame deltas must be a flat array, got shape {deltas.shape}.")
    if deltas.size < 2:
        return _error("need at least 2 frame deltas to characterise pacing.")
    if not np.all(np.isfinite(deltas)):
        return _error("frame deltas contain NaN or Infinity.")
    if np.any(deltas <= 0):
        bad = int(np.argmax(deltas <= 0))
        return (_error(f"frame delta at index {bad} is {deltas[bad]} ms; deltas "
                f"must be positive. Did you log timestamps instead of intervals?"))
    if not (0 < target <= 1000):
        return _error(f"target_fps must be in (0, 1000], got {target}.")

    long_budget = 1000.0 / target * 1.5
    drop_budget = 1000.0 / target * 2.0
    if budget_ms_json.strip():
        try:
            overrides = json.loads(budget_ms_json)
        except json.JSONDecodeError as exc:
            return _error(f"budget_ms_json is not valid JSON: {exc}")
        if not isinstance(overrides, dict):
            return _error("budget_ms_json must be an object like {\"long_frame\": 22.2}.")
        long_budget = float(overrides.get("long_frame", long_budget))
        drop_budget = float(overrides.get("drop", drop_budget))
        if drop_budget < long_budget:
            return _error("'drop' budget must be >= 'long_frame' budget.")

    total = float(deltas.sum())
    long_mask = deltas > long_budget
    drop_mask = deltas > drop_budget

    longest_run = run = 0
    for is_long in long_mask:
        run = run + 1 if is_long else 0
        longest_run = max(longest_run, run)

    return json.dumps({
        "sample_count": int(deltas.size),
        "window_seconds": round(total / 1000.0, 4),
        "target_fps": target,
        "frame_budget_ms": round(1000.0 / target, 4),
        "long_frame_threshold_ms": round(long_budget, 4),
        "drop_threshold_ms": round(drop_budget, 4),
        "frame_time_ms": {
            "mean": round(float(deltas.mean()), 4),
            "median_p50": round(float(np.percentile(deltas, 50)), 4),
            "p95": round(float(np.percentile(deltas, 95)), 4),
            "p99": round(float(np.percentile(deltas, 99)), 4),
            "max": round(float(deltas.max()), 4),
            # Sample SD (ddof=1), matching every other spread in this project.
            # This tool alone reported the population SD, so a frame-time SD read
            # beside a behavioural one from data_analysis differed by a factor of
            # sqrt(n/(n-1)) with nothing saying so. The key now names the estimator
            # rather than leaving the reader to guess which of two SDs it is.
            "std_dev_sample": round(float(deltas.std(ddof=1)), 4),
        },
        "fps": {
            "effective_from_total_time": round(1000.0 / float(deltas.mean()), 3),
            "worst_from_p99": round(1000.0 / float(np.percentile(deltas, 99)), 3),
        },
        "long_frames": {
            "count": int(long_mask.sum()),
            "percent_of_frames": round(100.0 * float(long_mask.mean()), 3),
            "longest_consecutive_run": int(longest_run),
        },
        "dropped_frames": {
            "count": int(drop_mask.sum()),
            "percent_of_frames": round(100.0 * float(drop_mask.mean()), 3),
        },
        "verdict": (
            "STEADY" if int(drop_mask.sum()) == 0 and longest_run <= 1
            else "HITCHING" if longest_run >= 3
            else "MARGINAL"
        ),
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "xr-tools")
if __name__ == "__main__":
    mcp.run(transport="stdio")
