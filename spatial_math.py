"""
spatial_math.py -- engine-agnostic 2D/3D geometry and spatial algorithms.

Pure math with no asset files, no renderer and no game engine in sight. These
were previously split across game_tools and asset_shader_tools, which meant
answering "do these two boxes overlap?" and "what world point is under this
cursor?" required loading two servers.

Moved in: calculate_obb_separated_axis_collisions,
project_screen_to_3d_world_space and interpolate_catmull_rom_spline_path from
asset_shader_tools; generate_isometric_coordinate_matrix,
calculate_2d_pathfinding_waypoints,
raycast_3d_aabb_intersection and calculate_perspective_frustum_planes from
game_tools. compute_quaternion_rotations was deleted rather than moved: it
hardcoded a single ZYX convention and labelled it "the Unity/Unreal/OpenGL
camera convention", which is three different conventions; the replacement is
convert_rotation_between_engines in game_physics, which converts a rotation by
v' = det(M)·M·v and proves the answer by converting it back. build_stereoscopic_eye_projection_matrices went the other way, to
xr_tools, because off-axis projection is an IPD-and-convergence question rather
than a general geometry one.

Fixed in an earlier pass: the raycast returned a contact point behind the ray
origin when the origin started inside the box; the frustum tool reported six
planes while returning two rectangle sizes; the Catmull-Rom sampler duplicated a
point at every segment join and divided by zero on repeated control points; the
pathfinder was described as A* but was an unweighted BFS with an O(n) pop(0)
frontier.
"""

import json
import math
import heapq

import numpy as np

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("spatial-math")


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


def _vec3(values, label: str):
    """A 3-component vector. Identical to _as_vector(values, 3, label), which
    now lives in this same module -- kept as a named alias so the geometry
    tools read the way they were written."""
    return _as_vector(values, 3, label)


@mcp.tool()
def generate_isometric_coordinate_matrix(
    screen_x: float, screen_y: float,
    tile_width: float, tile_height: float,
    origin_x: float = 0.0, origin_y: float = 0.0,
) -> str:
    """
    Convert a screen pixel to isometric diamond tile indices (and back).

    Assumes the standard 2:1 diamond projection where tile (0,0) has its TOP
    vertex at (origin_x, origin_y):
        screen_x = (ix - iy) * tile_width  / 2
        screen_y = (ix + iy) * tile_height / 2

    Returns both the floored tile index and the exact fractional coordinate, so
    you can tell whether the cursor is near a tile edge before committing to a
    selection.
    """
    if tile_width <= 0 or tile_height <= 0:
        return _error("tile_width and tile_height must be positive.")

    half_w = tile_width / 2.0
    half_h = tile_height / 2.0
    local_x = float(screen_x) - float(origin_x)
    local_y = float(screen_y) - float(origin_y)

    iso_x = (local_x / half_w + local_y / half_h) / 2.0
    iso_y = (local_y / half_h - local_x / half_w) / 2.0

    tile_x, tile_y = math.floor(iso_x), math.floor(iso_y)

    # Round-trip check: reproject the chosen tile centre and report the residual.
    centre_screen_x = ((tile_x + 0.5) - (tile_y + 0.5)) * half_w + origin_x
    centre_screen_y = ((tile_x + 0.5) + (tile_y + 0.5)) * half_h + origin_y
    residual = math.hypot(screen_x - centre_screen_x, screen_y - centre_screen_y)

    return json.dumps({
        "screen_inputs": {"x": screen_x, "y": screen_y},
        "tile_dimensions": {"width": tile_width, "height": tile_height},
        "tile_index": {"x": tile_x, "y": tile_y},
        "exact_fractional_tile": {"x": round(iso_x, 6), "y": round(iso_y, 6)},
        "distance_from_tile_centre_pixels": round(residual, 3),
        "centre_of_selected_tile_screen": {
            "x": round(centre_screen_x, 3), "y": round(centre_screen_y, 3)
        },
    }, indent=2)


@mcp.tool()
def calculate_2d_pathfinding_waypoints(
    grid_matrix_json: str, start_coord: list, goal_coord: list,
    allow_diagonals: bool = True,
    weighted_cells_json: str = "",
) -> str:
    """
    Find the shortest path across a 2D grid with A* (heapq, admissible heuristic).

    Grid convention: 0 = walkable, anything else = blocked. Coordinates are
    [row, column]. Diagonal moves cost sqrt(2) and are refused when they would
    cut the corner between two blocked cells, which is what makes an agent
    visually clip through a wall junction.

    weighted_cells_json optionally adds terrain cost:
    '[[row, col, extra_cost], ...]' -- e.g. mud that costs 3 extra per entry.
    Returns the path, its true cost, and the explored-cell count so you can
    judge how expensive the search was on big maps.
    """
    try:
        grid = np.asarray(json.loads(grid_matrix_json))
    except json.JSONDecodeError as exc:
        return _error(f"grid_matrix_json is not valid JSON: {exc}")
    except ValueError as exc:
        return _error(f"grid_matrix_json must be a rectangular 2D array: {exc}")

    if grid.ndim != 2:
        return _error(f"grid must be 2D, got {grid.ndim}D with shape {grid.shape}.")
    rows, cols = grid.shape
    if rows < 2 or cols < 2:
        return _error(f"grid is too small to path across ({rows}x{cols}).")

    try:
        start = (int(start_coord[0]), int(start_coord[1]))
        goal = (int(goal_coord[0]), int(goal_coord[1]))
    except (TypeError, ValueError, IndexError):
        return _error("start_coord and goal_coord must be [row, column] pairs.")

    for label, point in (("start_coord", start), ("goal_coord", goal)):
        if not (0 <= point[0] < rows and 0 <= point[1] < cols):
            return _error(f"{label} {list(point)} is outside the grid "
                    f"({rows}x{cols}).")
        if grid[point] != 0:
            return _error(f"{label} {list(point)} sits on a blocked cell "
                    f"(value {grid[point]!r}); only 0 is walkable.")

    extra_costs = {}
    if weighted_cells_json.strip():
        try:
            entries = json.loads(weighted_cells_json)
        except json.JSONDecodeError as exc:
            return _error(f"weighted_cells_json is not valid JSON: {exc}")
        if not isinstance(entries, list):
            return _error("weighted_cells_json must be an array of [row, col, cost].")
        for entry in entries:
            try:
                row, col, cost = int(entry[0]), int(entry[1]), float(entry[2])
            except (TypeError, ValueError, IndexError):
                return _error(f"bad weighted cell entry {entry!r}; expected [row, col, cost].")
            if cost < 0:
                return _error(f"weighted cell ({row},{col}) has negative cost {cost}.")
            if 0 <= row < rows and 0 <= col < cols:
                extra_costs[(row, col)] = cost

    directions = [(-1, 0, 1.0), (1, 0, 1.0), (0, -1, 1.0), (0, 1, 1.0)]
    if allow_diagonals:
        directions += [(-1, -1, math.sqrt(2)), (-1, 1, math.sqrt(2)),
                       (1, -1, math.sqrt(2)), (1, 1, math.sqrt(2))]

    def heuristic(cell) -> float:
        dr, dc = abs(cell[0] - goal[0]), abs(cell[1] - goal[1])
        if not allow_diagonals:
            return float(dr + dc)
        # Octile distance: admissible and tighter than Euclidean here.
        return (math.sqrt(2) - 1.0) * min(dr, dc) + max(dr, dc)

    open_heap = [(heuristic(start), 0.0, start)]
    came_from = {}
    best_cost = {start: 0.0}
    explored = 0
    found = False

    while open_heap:
        _priority, cost, current = heapq.heappop(open_heap)
        if cost > best_cost.get(current, float("inf")) + 1e-12:
            continue  # stale queue entry
        explored += 1
        if current == goal:
            found = True
            break

        row, col = current
        for dr, dc, step_cost in directions:
            neighbour = (row + dr, col + dc)
            if not (0 <= neighbour[0] < rows and 0 <= neighbour[1] < cols):
                continue
            if grid[neighbour] != 0:
                continue
            if dr and dc:
                # No corner cutting: both orthogonal neighbours must be clear.
                if grid[row + dr, col] != 0 or grid[row, col + dc] != 0:
                    continue
            tentative = cost + step_cost + extra_costs.get(neighbour, 0.0)
            if tentative < best_cost.get(neighbour, float("inf")) - 1e-12:
                best_cost[neighbour] = tentative
                came_from[neighbour] = current
                heapq.heappush(open_heap,
                               (tentative + heuristic(neighbour), tentative, neighbour))

    if not found:
        return json.dumps({
            "status": "PATH_NOT_FOUND",
            "explored_cells": explored,
            "grid_dimensions": [rows, cols],
            "message": (f"No route from {list(start)} to {list(goal)}. The two "
                        f"cells are in separate connected components."),
        }, indent=2)

    path = [goal]
    while path[-1] != start:
        path.append(came_from[path[-1]])
    path.reverse()

    return json.dumps({
        "status": "WAYPOINTS_RESOLVED",
        "start": list(start),
        "goal": list(goal),
        "step_count": len(path) - 1,
        "path_cost": round(best_cost[goal], 6),
        "explored_cells": explored,
        "diagonals_allowed": allow_diagonals,
        "path_coordinates": [list(cell) for cell in path],
    }, indent=2)


@mcp.tool()
def raycast_3d_aabb_intersection(
    ray_origin: list, ray_direction: list,
    target_aabb_min: list, target_aabb_max: list,
    max_distance: float = 0.0,
) -> str:
    """
    Intersect a ray with an axis-aligned box using the slab method.

    Returns the entry and exit distances and world points, plus the face that
    was hit -- which is what you need for a surface normal on impact.

    max_distance > 0 rejects hits beyond that range (0 disables the limit).
    If the origin starts INSIDE the box the entry distance is reported as 0 with
    the origin as the contact point; the original returned a point behind the
    ray, which reads as a hit at negative distance.
    """
    try:
        origin = _as_vector(ray_origin, 3, "ray_origin")
        direction = _as_vector(ray_direction, 3, "ray_direction")
        box_min = _as_vector(target_aabb_min, 3, "target_aabb_min")
        box_max = _as_vector(target_aabb_max, 3, "target_aabb_max")
        limit = float(max_distance)
    except (ValueError, TypeError) as exc:
        return _error(f"bad input -- {exc}")

    if np.any(box_max < box_min):
        return _error("target_aabb_max is below target_aabb_min on at least "
                "one axis; swap the corners.")
    length = float(np.linalg.norm(direction))
    if length < 1e-12:
        return _error("ray_direction is a zero vector; a ray needs a direction.")
    direction = direction / length
    if limit < 0:
        return _error("max_distance must be >= 0 (0 means unlimited).")

    # inf for a zero component is the correct slab behaviour: it makes that axis
    # contribute nothing to tmin/tmax unless the origin is outside the slab.
    with np.errstate(divide="ignore", invalid="ignore"):
        inverse = 1.0 / direction
        t1 = (box_min - origin) * inverse
        t2 = (box_max - origin) * inverse

    entry_candidates = np.minimum(t1, t2)
    exit_candidates = np.maximum(t1, t2)

    # A ray parallel to a slab and outside it can never hit the box.
    parallel = np.isinf(inverse)
    parallel_outside = parallel & ((box_min > origin) | (box_max < origin))
    if np.any(parallel_outside):
        return json.dumps({
            "ray_intersection_found": False,
            "reason": ("ray is parallel to the "
                       f"{'XYZ'[int(np.argmax(parallel_outside))]} slab and "
                       "outside it, so it can never enter the box"),
        }, indent=2)

    # On a parallel axis the slab contributes no constraint. Replacing it with
    # -inf/+inf also removes the 0*inf = NaN that appears when the origin sits
    # exactly on a slab plane.
    entry_candidates = np.where(parallel, -np.inf, entry_candidates)
    exit_candidates = np.where(parallel, np.inf, exit_candidates)

    t_enter = float(np.max(entry_candidates))
    t_exit = float(np.min(exit_candidates))
    entry_axis = int(np.argmax(entry_candidates))
    exit_axis = int(np.argmax(exit_candidates))

    if t_exit < 0.0 or t_enter > t_exit:
        return json.dumps({
            "ray_intersection_found": False,
            "reason": "the ray misses the box",
            "t_enter": round(t_enter, 6), "t_exit": round(t_exit, 6),
        }, indent=2)

    inside = t_enter < 0.0
    t_hit = 0.0 if inside else t_enter
    if limit > 0 and t_hit > limit:
        return json.dumps({
            "ray_intersection_found": False,
            "reason": (f"box is at distance {t_hit:.4f}, beyond max_distance "
                       f"{limit}"),
        }, indent=2)

    if inside:
        normal = [0.0, 0.0, 0.0]
        normal[exit_axis] = -1.0 if direction[exit_axis] > 0 else 1.0
        face = "ORIGIN_INSIDE_BOX"
    else:
        normal = [0.0, 0.0, 0.0]
        normal[entry_axis] = -1.0 if direction[entry_axis] > 0 else 1.0
        face = ["-X", "+X", "-Y", "+Y", "-Z", "+Z"][
            entry_axis * 2 + (0 if direction[entry_axis] > 0 else 1)
        ]

    contact = origin + t_hit * direction
    return json.dumps({
        "ray_intersection_found": True,
        "origin_inside_box": inside,
        "entry_distance": round(t_hit, 6),
        "exit_distance": round(t_exit, 6),
        "contact_point_xyz": [float(v) for v in contact],
        "exit_point_xyz": [float(v) for v in (origin + t_exit * direction)],
        "surface_normal": normal,
        "hit_face": face,
        "direction_was_normalised": abs(length - 1.0) > 1e-9,
    }, indent=2)


def _perspective_matrix(fov_degrees: float, aspect: float,
                        near: float, far: float) -> np.ndarray:
    """Right-handed OpenGL-style perspective matrix (clip z in [-1, 1])."""
    focal = 1.0 / math.tan(math.radians(fov_degrees) / 2.0)
    return np.array([
        [focal / aspect, 0.0, 0.0, 0.0],
        [0.0, focal, 0.0, 0.0],
        [0.0, 0.0, (far + near) / (near - far),
         2.0 * far * near / (near - far)],
        [0.0, 0.0, -1.0, 0.0],
    ], dtype=float)


@mcp.tool()
def calculate_perspective_frustum_planes(
    fov_degrees: float, aspect_ratio: float,
    near_plane: float, far_plane: float,
    view_matrix_json: str = "",
) -> str:
    """
    Return the six real frustum planes (ax+by+cz+d=0, unit normal) plus corners.

    The original reported "culling_threshold_planes_count: 6" while returning
    only the near/far rectangle sizes -- no planes, so nothing could actually be
    culled with it.

    Pass a world->view matrix as a 4x4 row-major array to get planes in WORLD
    space, which is what bounding-sphere culling needs; leave it empty for
    view/camera space. Normals point INWARD, so a sphere is fully outside when
    dot(normal, centre) + radius < 0 for any single plane.
    """
    try:
        fov = float(fov_degrees)
        aspect = float(aspect_ratio)
        near = float(near_plane)
        far = float(far_plane)
    except (TypeError, ValueError):
        return _error("fov_degrees, aspect_ratio, near_plane and far_plane must be numbers.")

    if not (0.0 < fov < 180.0):
        return _error(f"fov_degrees must be strictly between 0 and 180, got {fov}.")
    if aspect <= 0:
        return _error(f"aspect_ratio must be positive, got {aspect}.")
    if not (0.0 < near < far):
        return _error(f"need 0 < near_plane < far_plane (got {near}, {far}).")

    view = np.eye(4)
    if view_matrix_json.strip():
        try:
            view = np.asarray(json.loads(view_matrix_json), dtype=float).reshape(4, 4)
        except (json.JSONDecodeError, ValueError) as exc:
            return _error("view_matrix_json must be a 4x4 row-major array "
                    f"mapping WORLD -> VIEW. {exc}")
        if not np.all(np.isfinite(view)):
            return _error("view_matrix_json contains NaN or Infinity.")

    projection = _perspective_matrix(fov, aspect, near, far)
    clip = projection @ view  # world (or view) -> clip

    # Gribb/Hartmann: the six planes are sums/differences of the clip rows.
    row_names = ["left", "right", "bottom", "top", "near", "far"]
    raw = [clip[3] + clip[0], clip[3] - clip[0],
           clip[3] + clip[1], clip[3] - clip[1],
           clip[3] + clip[2], clip[3] - clip[2]]

    planes = []
    for name, coefficients in zip(row_names, raw):
        magnitude = float(np.linalg.norm(coefficients[:3]))
        if magnitude < 1e-12:
            return _error(f"the '{name}' frustum plane degenerated; check the inputs.")
        normal = coefficients[:3] / magnitude
        planes.append({
            "name": name,
            "normal_inward": [float(v) for v in normal],
            "d": float(coefficients[3] / magnitude),
        })

    half_height_near = near * math.tan(math.radians(fov) / 2.0)
    half_width_near = half_height_near * aspect
    half_height_far = far * math.tan(math.radians(fov) / 2.0)
    half_width_far = half_height_far * aspect

    view_corners = [
        (-half_width_near, -half_height_near, -near),
        (half_width_near, -half_height_near, -near),
        (half_width_near, half_height_near, -near),
        (-half_width_near, half_height_near, -near),
        (-half_width_far, -half_height_far, -far),
        (half_width_far, -half_height_far, -far),
        (half_width_far, half_height_far, -far),
        (-half_width_far, half_height_far, -far),
    ]

    # View -> world is the inverse of the world -> view matrix.
    try:
        to_world = np.linalg.inv(view)
    except np.linalg.LinAlgError:
        return _error("view_matrix_json is singular and cannot be inverted.")

    world_corners = [
        (to_world @ np.array([*corner, 1.0]))[:3] for corner in view_corners
    ]

    return json.dumps({
        "parameters": {"fov_degrees": fov, "aspect": aspect,
                       "near": near, "far": far},
        "space": "world" if view_matrix_json.strip() else "view",
        "plane_convention": ("inward unit normals; a sphere is fully outside "
                             "when dot(n, c) + radius < 0 on any plane"),
        "planes": planes,
        "near_plane_size": {"width": round(2 * half_width_near, 6),
                            "height": round(2 * half_height_near, 6)},
        "far_plane_size": {"width": round(2 * half_width_far, 6),
                           "height": round(2 * half_height_far, 6)},
        "corners_view_space": [[round(float(v), 6) for v in c] for c in view_corners],
        "corners_world_space": [[round(float(v), 6) for v in c] for c in world_corners],
        "projection_matrix_row_major": projection.tolist(),
    }, indent=2)


@mcp.tool()
def calculate_obb_separated_axis_collisions(
    obb1_center: list, obb1_extents: list, obb1_axes_json: str,
    obb2_center: list, obb2_extents: list, obb2_axes_json: str,
) -> str:
    """
    Test two oriented bounding boxes for intersection using the SAT (15 axes).

    extents are HALF-sizes. axes are the three column basis vectors of each box
    as a 3x3 array, e.g. [[x0,x1,x2],[y0,y1,y2],[z0,z1,z2]] -- pass identity
    [[1,0,0],[0,1,0],[0,0,1]] for an axis-aligned box.

    Returns collision_detected plus, when they are apart, which axis separates
    them and by how much -- useful for pushing a hitbox out rather than just
    knowing it collided.
    """
    try:
        c1, e1 = _vec3(obb1_center, "obb1_center"), _vec3(obb1_extents, "obb1_extents")
        c2, e2 = _vec3(obb2_center, "obb2_center"), _vec3(obb2_extents, "obb2_extents")
        a1 = np.asarray(json.loads(obb1_axes_json), dtype=float).reshape(3, 3)
        a2 = np.asarray(json.loads(obb2_axes_json), dtype=float).reshape(3, 3)
    except (json.JSONDecodeError, ValueError) as exc:
        return _error(f"bad input -- {exc}")

    if not (np.all(np.isfinite(a1)) and np.all(np.isfinite(a2))):
        return _error("an axes matrix contains NaN or Infinity.")
    if np.any(e1 <= 0) or np.any(e2 <= 0):
        return _error("extents must be strictly positive half-sizes.")

    for label, axes in (("obb1_axes_json", a1), ("obb2_axes_json", a2)):
        for column in range(3):
            length = np.linalg.norm(axes[:, column])
            if length < 1e-6:
                return _error(f"{label} column {column} is a zero vector.")
            if abs(length - 1.0) > 1e-3:
                # "length" alone is ambiguous: a column of a 3x3 matrix has a
                # length (3) and a magnitude (this number), and the reader who
                # takes it as the element count concludes the array is the wrong
                # shape rather than simply not normalised.
                return _error(f"{label} column {column} has magnitude "
                        f"{length:.4f}, not 1.0; axes must be unit vectors "
                        f"(scale extents instead).")

    # Translation from box 1 to box 2, expressed in world space.
    t = c2 - c1
    # Rotation of box 2 relative to box 1. The epsilon is Gottschalk's standard
    # guard for the degenerate near-parallel cross-product axes.
    r = np.abs(a1.T @ a2) + 1e-6
    r_abs = np.abs(r)

    def report_separated(axis_name: str, separation: float):
        return json.dumps({
            "collision_detected": False,
            "separating_axis": axis_name,
            "gap_along_axis": round(float(separation), 6),
        }, indent=2)

    for i in range(3):
        projection = e1[i] + float(np.sum(e2 * r_abs[i, :]))
        distance = abs(float(np.dot(t, a1[:, i])))
        if distance > projection:
            return report_separated(f"box1_face_axis_{i}", distance - projection)

    for i in range(3):
        projection = float(np.sum(e1 * r_abs[:, i])) + e2[i]
        distance = abs(float(np.dot(t, a2[:, i])))
        if distance > projection:
            return report_separated(f"box2_face_axis_{i}", distance - projection)

    for i in range(3):
        for j in range(3):
            projection = (e1[(i + 1) % 3] * r_abs[(i + 2) % 3, j]
                          + e1[(i + 2) % 3] * r_abs[(i + 1) % 3, j]
                          + e2[(j + 1) % 3] * r_abs[i, (j + 2) % 3]
                          + e2[(j + 2) % 3] * r_abs[i, (j + 1) % 3])
            distance = abs(t[(i + 2) % 3] * a1[(i + 1) % 3, i]
                           - t[(i + 1) % 3] * a1[(i + 2) % 3, i])
            if distance > projection:
                return report_separated(f"cross_axis_b1_{i}_xb2_{j}",
                                        distance - projection)

    return json.dumps({
        "collision_detected": True,
        "message": "No separating axis found across the 15 SAT candidates; "
                   "the boxes overlap.",
    }, indent=2)


@mcp.tool()
def project_screen_to_3d_world_space(
    screen_x: float, screen_y: float,
    screen_width: float, screen_height: float,
    inv_view_projection_matrix_json: str,
    ndc_z_zero_to_one: bool = False,
) -> str:
    """
    Unproject a 2D viewport pixel into a world-space ray (origin + direction).

    Standard picking maths. Pass the inverse of your combined view*projection
    matrix -- the same one your shader uniform is derived from. Set
    ndc_z_zero_to_one=True for WebGPU/D3D/Vulkan (clip z in [0,1]); leave it
    False for OpenGL (clip z in [-1,1]). Getting this wrong tilts every pick
    ray, which is why the original silently assumed -1.

    screen_y is measured from the TOP of the viewport (window coordinates).
    """
    if screen_width <= 0 or screen_height <= 0:
        return _error("screen_width and screen_height must be positive.")

    try:
        inv_vp = np.asarray(
            json.loads(inv_view_projection_matrix_json), dtype=float
        ).reshape(4, 4)
    except (json.JSONDecodeError, ValueError) as exc:
        return _error(f"inv_view_projection_matrix_json must be a 4x4 array -- {exc}")
    if not np.all(np.isfinite(inv_vp)):
        return _error("the inverse view-projection matrix contains NaN or Infinity.")

    nx = (2.0 * float(screen_x)) / float(screen_width) - 1.0
    ny = 1.0 - (2.0 * float(screen_y)) / float(screen_height)
    near_z, far_z = (0.0, 1.0) if ndc_z_zero_to_one else (-1.0, 1.0)

    near_world = inv_vp @ np.array([nx, ny, near_z, 1.0])
    far_world = inv_vp @ np.array([nx, ny, far_z, 1.0])

    # Guard the homogeneous divide without inventing a direction: a zero w means
    # the point sits at infinity, which is a caller error, not something to
    # paper over with an epsilon.
    if abs(near_world[3]) < 1e-9 or abs(far_world[3]) < 1e-9:
        return _error("homogeneous w collapsed to ~0 for one of the clip "
                "points. Check that the matrix really is the INVERSE of "
                "view*projection and is not singular.")

    near_point = near_world[:3] / near_world[3]
    far_point = far_world[:3] / far_world[3]

    direction = far_point - near_point
    length = float(np.linalg.norm(direction))
    if length < 1e-12:
        return _error("near and far points unproject to the same position -- "
                "the matrix is degenerate (zero scale or flattened projection).")

    return json.dumps({
        "ray_origin_xyz": [float(v) for v in near_point],
        "ray_direction_normalized_xyz": [float(v) for v in direction / length],
        "near_point_xyz": [float(v) for v in near_point],
        "far_point_xyz": [float(v) for v in far_point],
        "ndc_convention": "z in [0,1]" if ndc_z_zero_to_one else "z in [-1,1]",
    }, indent=2)


@mcp.tool()
def interpolate_catmull_rom_spline_path(
    control_points_json: str, alpha: float = 0.5, total_samples: int = 100
) -> str:
    """
    Sample a smooth curve through 2D/3D waypoints using a non-uniform Catmull-Rom.

    alpha=0.5 is centripetal (no self-intersections or velocity spikes through
    sharp corners), alpha=0 is uniform, alpha=1.0 is chordal. Good for camera
    rails and replayed pointer paths.

    Returns the sampled coordinates plus cumulative arc length at each sample,
    so you can drive the path at constant speed instead of constant parameter.
    """
    try:
        parsed = json.loads(control_points_json)
    except (json.JSONDecodeError, TypeError) as exc:
        return _error(f"control_points_json is not valid JSON: {exc}")
    try:
        points = np.asarray(parsed, dtype=float)
    except (ValueError, TypeError) as exc:
        # Ragged waypoints -- [[0,0],[1,1,1],[2,2]] -- arrive at numpy as an
        # inhomogeneous sequence and raise ValueError, which used to escape the
        # function as a transport error. Mixing 2D and 3D control points is a
        # plausible authoring mistake rather than a hostile input, and every
        # sibling here already refuses its own ragged argument (see
        # grid_matrix_json), so the refusal is the convention being matched.
        return _error("control_points_json must be a rectangular array of "
                      f"[x,y] or [x,y,z] points: {exc}")

    if points.ndim != 2 or points.shape[1] not in (2, 3):
        return _error("control_points_json must be an array of [x,y] or "
                f"[x,y,z] points, got shape {points.shape}.")
    if not np.all(np.isfinite(points)):
        return _error("control points contain NaN or Infinity.")
    if points.shape[0] < 4:
        return _error("a Catmull-Rom segment needs 4 control points, "
                f"got {points.shape[0]}.")

    alpha = min(max(float(alpha), 0.0), 1.0)
    total_samples = max(4, min(int(total_samples), 20000))

    def knot_delta(previous: np.ndarray, current: np.ndarray) -> float:
        distance = float(np.linalg.norm(current - previous))
        # Repeated points would collapse the knot span and divide by zero.
        return max(distance, 1e-6) ** alpha

    segments = points.shape[0] - 3
    per_segment = max(2, int(round(total_samples / segments)))

    samples = []
    for i in range(segments):
        p0, p1, p2, p3 = points[i:i + 4]
        t0 = 0.0
        t1 = t0 + knot_delta(p0, p1)
        t2 = t1 + knot_delta(p1, p2)
        t3 = t2 + knot_delta(p2, p3)

        spans = (t1 - t0, t2 - t1, t3 - t2, t2 - t0, t3 - t1)
        if min(spans) < 1e-9:
            return _error(f"degenerate knot span in segment {i}; remove "
                    f"duplicate consecutive control points.")

        # Emit the join point only once, and close the final segment on the
        # last control point so the curve actually reaches its endpoint.
        last = (i == segments - 1)
        steps = per_segment + 1 if last else per_segment
        for t in np.linspace(t1, t2, steps, endpoint=last):
            a1 = ((t1 - t) / (t1 - t0)) * p0 + ((t - t0) / (t1 - t0)) * p1
            a2 = ((t2 - t) / (t2 - t1)) * p1 + ((t - t1) / (t2 - t1)) * p2
            a3 = ((t3 - t) / (t3 - t2)) * p2 + ((t - t2) / (t3 - t2)) * p3
            b1 = ((t2 - t) / (t2 - t0)) * a1 + ((t - t0) / (t2 - t0)) * a2
            b2 = ((t3 - t) / (t3 - t1)) * a2 + ((t - t1) / (t3 - t1)) * a3
            point = ((t2 - t) / (t2 - t1)) * b1 + ((t - t1) / (t2 - t1)) * b2
            samples.append([float(v) for v in point])

    arc_lengths = [0.0]
    for index in range(1, len(samples)):
        step = float(np.linalg.norm(
            np.asarray(samples[index]) - np.asarray(samples[index - 1])
        ))
        arc_lengths.append(arc_lengths[-1] + step)

    return json.dumps({
        "control_point_count": int(points.shape[0]),
        "dimension": int(points.shape[1]),
        "alpha": alpha,
        "sample_count": len(samples),
        "total_arc_length": round(arc_lengths[-1], 6),
        "coordinates": samples,
        "cumulative_arc_length": [round(v, 6) for v in arc_lengths],
    }, indent=2)


# Each convention is its three basis axes expressed in one canonical frame: a
# right-handed, Y-up, X-to-the-right world whose +Z points back at the viewer.
# The tuples are the X, Y and Z axes as columns, so det(basis) is +1 for a
# right-handed system and -1 for a left-handed one.
COORDINATE_SYSTEMS = {
    "gltf": {
        "axes": ((1, 0, 0), (0, 1, 0), (0, 0, 1)),
        "description": "right-handed, Y up, forward is -Z",
    },
    "opengl": {
        "axes": ((1, 0, 0), (0, 1, 0), (0, 0, 1)),
        "description": "right-handed, Y up, forward is -Z",
    },
    "unity": {
        "axes": ((1, 0, 0), (0, 1, 0), (0, 0, -1)),
        "description": "left-handed, Y up, forward is +Z",
    },
    "unreal": {
        "axes": ((0, 0, -1), (1, 0, 0), (0, 1, 0)),
        "description": "left-handed, Z up, forward is +X",
    },
    "blender": {
        "axes": ((1, 0, 0), (0, 0, -1), (0, 1, 0)),
        "description": "right-handed, Z up, forward is -Y",
    },
    "ros": {
        "axes": ((0, 0, -1), (-1, 0, 0), (0, 1, 0)),
        "description": "right-handed, X forward, Y left, Z up (REP 103)",
    },
    "opencv": {
        "axes": ((1, 0, 0), (0, -1, 0), (0, 0, -1)),
        "description": "right-handed, Y down, Z forward (camera frame)",
    },
}


@mcp.tool()
def convert_coordinate_system_convention(
    points_json: str, source_system: str, target_system: str
) -> str:
    """
    Convert points between 3D coordinate conventions (up axis and handedness).

    Moving geometry or a camera between tools silently flips an axis and nothing
    downstream warns you: meshes mirror, back-face culling eats the wrong faces,
    and rotations run backwards. This applies the exact signed permutation
    between two conventions and returns the matrix so you can bake it into an
    exporter.

    systems: 'gltf' and 'opengl' (RH, Y up, -Z forward), 'unity' (LH, Y up, +Z
    forward), 'unreal' (LH, Z up, +X forward), 'blender' (RH, Z up, -Y forward),
    'ros' (RH, X forward, Y left, Z up), 'opencv' (RH, Y down, Z forward).

    Positions, directions and normals all take the same 3x3, because the mapping
    is a pure signed permutation with no translation or scale. Read the warnings:
    winding order and quaternions do NOT travel with the numbers.
    """
    source_key = source_system.strip().lower()
    target_key = target_system.strip().lower()
    known = sorted(COORDINATE_SYSTEMS)
    for label, value, key in (("source_system", source_system, source_key),
                              ("target_system", target_system, target_key)):
        if key not in COORDINATE_SYSTEMS:
            return json.dumps({
                "error": f"Unknown {label} '{value}'. Choose from {known}."
            })

    try:
        raw = json.loads(points_json)
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"points_json is not valid JSON: {exc}"})

    single = (isinstance(raw, list) and len(raw) == 3
              and not isinstance(raw[0], (list, tuple)))
    rows = [raw] if single else raw
    if not isinstance(rows, list) or not rows:
        return json.dumps({
            "error": "points_json must be [x, y, z] or [[x, y, z], ...]."
        })
    if not all(isinstance(row, (list, tuple)) for row in rows):
        # Stops '[1, 2]' being read as two 1-D points and reported as a
        # shape error on "point 1".
        return json.dumps({
            "error": "points_json must be [x, y, z] or [[x, y, z], ...]; "
                     f"got {raw!r}."
        })

    try:
        vectors = np.vstack([
            _as_vector(point, 3, f"point {index + 1}")
            for index, point in enumerate(rows)
        ])
    except (ValueError, TypeError) as exc:
        return json.dumps({"error": str(exc)})

    source_basis = np.array(
        COORDINATE_SYSTEMS[source_key]["axes"], dtype=float).T
    target_basis = np.array(
        COORDINATE_SYSTEMS[target_key]["axes"], dtype=float).T

    # A convention's basis is orthonormal, so its inverse is its transpose and
    # source -> canonical -> target collapses to a single 3x3.
    matrix = target_basis.T @ source_basis
    converted = vectors @ matrix.T

    if not np.allclose(matrix @ matrix.T, np.eye(3), atol=1e-12):
        return json.dumps({
            "error": "Internal error: the computed mapping is not orthogonal; "
                     "the convention table is corrupt."
        })

    source_det = int(round(float(np.linalg.det(source_basis))))
    target_det = int(round(float(np.linalg.det(target_basis))))
    handedness_changed = source_det != target_det

    names = ("X", "Y", "Z")
    axis_mapping = []
    for index, axis in enumerate(names):
        row = matrix[index]
        origin = int(np.argmax(np.abs(row)))
        axis_mapping.append(
            f"{target_key}.{axis} = {'-' if row[origin] < 0 else ''}"
            f"{source_key}.{names[origin]}"
        )

    warnings = []
    if handedness_changed:
        warnings = [
            f"Handedness changes: {source_key} is "
            f"{'right' if source_det > 0 else 'left'}-handed, {target_key} is "
            f"{'right' if target_det > 0 else 'left'}-handed.",
            "Triangle winding: reverse your index-buffer order or flip the "
            "front-face test. Converting vertices alone makes back-face culling "
            "discard the faces you meant to draw.",
            "Quaternions: a reflection reverses rotation sense, so reordering "
            "components is not enough. For q = (w, v) use (w, -(M @ v)) with M "
            "the conversion matrix above -- scalar part unchanged, vector part "
            "negated AFTER conversion.",
            "Cross products flip sign. A normal or angular velocity computed as "
            "cross(a, b) upstream must be recomputed, not converted.",
        ]
    elif source_key != target_key:
        warnings = [
            "Handedness is preserved, so winding and quaternion component order "
            "carry over unchanged; only the axis labels move."
        ]

    def as_list(array):
        return [round(float(value), 9) for value in array]

    return json.dumps({
        "source": {"system": source_key, "handedness":
                   "right" if source_det > 0 else "left",
                   "convention": COORDINATE_SYSTEMS[source_key]["description"]},
        "target": {"system": target_key, "handedness":
                   "right" if target_det > 0 else "left",
                   "convention": COORDINATE_SYSTEMS[target_key]["description"]},
        "handedness_changed": bool(handedness_changed),
        "axis_mapping": axis_mapping,
        "conversion_matrix": [[int(round(v)) for v in row] for row in matrix],
        "input_points": as_list(vectors[0]) if single else
                        [as_list(row) for row in vectors],
        "converted_points": as_list(converted[0]) if single else
                            [as_list(row) for row in converted],
        "warnings": warnings,
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "spatial-math")
if __name__ == "__main__":
    mcp.run(transport="stdio")
