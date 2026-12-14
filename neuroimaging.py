"""
neuroimaging.py -- look inside a brain image or a FreeSurfer surface.

Coordinate and label lookups, header inspection, and a structural pass over a
BIDS tree. The numerical work that used to sit alongside these -- hypothesis
testing and connectivity graph metrics -- moved to data_analysis.py, which is
domain-agnostic and does not drag nibabel in with it.

Removed in an earlier pass: run_hpc_job_array and monitor_hpc_job_status never
contacted a scheduler and returned a fabricated "Job Array Submitted
Successfully" with an invented Job ID; query_openneuro_dataset swallowed every
exception and returned a hardcoded "0 subjects". Submit and monitor jobs with
run_commands (sbatch / squeue / bjobs).

Fixed: coordinate lookups treated MNI millimetres as array indices, so every
label came from the wrong location -- they now invert the image affine to reach a
true voxel index. They also assumed the three numbers handed in shared the atlas's
world space, which is a guess whenever the coordinates were read off some other
image; source_image_path now names that image and the lookup is refused rather than
answered when the two spaces disagree. Surface mapping compared FreeSurfer surface
vertices (surface RAS) against MNI 152 coordinates as if the two spaces were
identical and reported a meaningless distance. run_local_surface_based_stats
returned numpy scalars, which json.dumps() rejects outright, so it could never
return a success.
"""

import os
import json

import numpy as np
import nibabel as nib

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import _mcp_config  # noqa: E402
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("neuroimaging")


# FreeSurfer's fsaverage surfaces are built in MNI152/305 space, which is what
# makes a nearest-vertex lookup against them meaningful for MNI coordinates.
SUPPORTED_SURFACES = (
    "fsaverage", "fsaverage5", "fsaverage6", "fsaverage_symmetric"
)


# Past this distance the requested point is almost certainly inside the cortex
# or in subcortical tissue, where "nearest surface vertex" is not an answer.
MAX_SURFACE_DISTANCE_MM = 12.0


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


def _subjects_dir():
    """The FreeSurfer subjects directory, or "" when nobody configured one.

    SUBJECTS_DIR wins over servers.neuroimaging.subjects_dir in mcp_config.json,
    per the workspace precedence rule. The config key exists because an MCP server
    is launched by a client whose environment nobody controls from the shell, so
    "export SUBJECTS_DIR first" is not always an instruction that can be followed.
    """
    from_env = (os.environ.get("SUBJECTS_DIR") or "").strip()
    if from_env:
        return from_env
    cfg, _source, error = _mcp_config.load()
    if error:
        return ""
    return str(_mcp_config.get(
        cfg, "servers.neuroimaging.subjects_dir", "") or "").strip()


def _subjects_dir_or_error():
    """Resolve the FreeSurfer subjects directory, or return an actionable error."""
    subjects_dir = _subjects_dir()
    if not subjects_dir:
        return None, (
            "Error: no FreeSurfer subjects directory is configured. Set the "
            "SUBJECTS_DIR environment variable, or servers.neuroimaging."
            "subjects_dir in mcp_config.json. Alternatively fetch the surface you "
            "need with neuromaps: fetch_surface_data(subjects_dir, 'fsaverage', "
            "'inflated')."
        )
    if not os.path.isdir(subjects_dir):
        origin = ("SUBJECTS_DIR" if (os.environ.get("SUBJECTS_DIR") or "").strip()
                  else "mcp_config.json")
        return None, (
            f"Error: the configured subjects directory does not exist: "
            f"'{subjects_dir}' (read from {origin})"
        )
    return subjects_dir, None


def _mni_to_voxel(nii, mni_point):
    """Convert a real-world (MNI) point to an integer voxel index."""
    voxel = np.linalg.inv(nii.affine) @ np.append(
        np.asarray(mni_point, float), 1.0
    )
    return np.round(voxel[:3]).astype(int)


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


@mcp.tool()
def convert_mni152_to_surface_fsaverage(
    mni_x: float, mni_y: float, mni_z: float,
    surface_space: str = "fsaverage",
    hemi: str = "both",
) -> str:
    """
    Map an MNI 152 point to the nearest vertex on a FreeSurfer surface.

    Uses the fact that fsaverage surfaces live in MNI152/305 space, so the
    closest vertex by Euclidean distance is a reasonable quick lookup. For
    publication-grade surface projections use FreeSurfer's `mri_vol2surf`,
    which respects the full cortical surface and sulcal depth.

    Requires $SUBJECTS_DIR to contain <surface_space>/surf/{lh,rh}.inflated.
    """
    if surface_space not in SUPPORTED_SURFACES:
        return json.dumps({
            "error": f"Unsupported surface_space '{surface_space}'. "
                     f"Choose from {list(SUPPORTED_SURFACES)}."
        })

    hemi = hemi.lower().strip()
    if hemi not in ("lh", "rh", "both"):
        return json.dumps({"error": "hemi must be 'lh', 'rh' or 'both'."})

    subjects_dir, err = _subjects_dir_or_error()
    if err:
        return json.dumps({"error": err})

    surf_dir = os.path.join(subjects_dir, surface_space, "surf")
    if not os.path.isdir(surf_dir):
        return json.dumps({
            "error": f"No surface directory at '{surf_dir}'. Populate it with "
                     f"`recon-all -subjid {surface_space} -all` or neuromaps' "
                     f"fetch_surface_data()."
        })

    target = np.array([float(mni_x), float(mni_y), float(mni_z)])
    hemispheres = ["lh", "rh"] if hemi == "both" else [hemi]

    try:
        results = []
        for current_hemi in hemispheres:
            gifti_path = os.path.join(surf_dir, f"{current_hemi}.inflated")
            if not os.path.isfile(gifti_path):
                results.append({
                    "hemisphere": current_hemi,
                    "error": f"surface file not found: '{gifti_path}'",
                })
                continue

            coords = nib.load(gifti_path).agg_data().coordinates
            if coords is None or len(coords) == 0:
                results.append({
                    "hemisphere": current_hemi,
                    "error": "surface contained no vertex coordinates",
                })
                continue

            distances = np.linalg.norm(coords - target, axis=1)
            best = int(np.argmin(distances))
            nearest_mm = float(distances[best])

            entry = {
                "hemisphere": current_hemi,
                "vertex_index": best,
                "surface_ras": [round(float(v), 2) for v in coords[best]],
                "distance_mm": round(nearest_mm, 2),
                "surface_file": gifti_path,
            }
            if nearest_mm > MAX_SURFACE_DISTANCE_MM:
                entry["warning"] = (
                    f"Nearest vertex is {nearest_mm:.1f} mm from the requested "
                    f"point, which is probably not on this surface (deep "
                    f"cortex, subcortical nuclei, or the wrong space)."
                )
            results.append(entry)

        return json.dumps({
            "requested_mni": [target[0], target[1], target[2]],
            "surface_space": surface_space,
            "method": "nearest-vertex on inflated surface (approximation)",
            "results": results,
        }, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"Surface projection failed: {exc}"})


def _affine_orientation(affine) -> str:
    """Which way each voxel axis runs in world coordinates, e.g. 'R-A-S'.

    A point in the wrong coordinate space still lands inside the volume and
    returns a perfectly real label, so the mismatch cannot be detected from the
    numbers -- that limit is stated in _domain_review.txt rather than papered
    over. What CAN be shown is the atlas's own axis directions: a caller who
    expects RAS+ and is handed an LPS volume sees it here, before querying a
    single point and getting a confident wrong answer.
    """
    # NIfTI world coordinates are RAS+, and each affine column gives the world
    # direction of its INCREASING voxel index. So an identity affine steps
    # +x=Right, +y=Anterior, +z=Superior. Getting this backwards would tell a
    # caller an LPS volume is RAS and send every label in the wrong hemisphere.
    names = {(0, 1): "R", (0, -1): "L", (1, 1): "A", (1, -1): "P",
             (2, 1): "S", (2, -1): "I"}
    letters = []
    for axis in range(3):
        column = np.asarray(affine, dtype=float)[:3, axis]
        dominant = int(np.argmax(np.abs(column)))
        letters.append(names[(dominant, 1 if column[dominant] >= 0 else -1)])
    return "-".join(letters)


def _world_bounding_box(nii):
    """The volume's eight corners mapped into world millimetres, as (min, max).

    Two images in the SAME world space can have completely different affines -- a
    2 mm MNI volume and a 1 mm MNI atlas differ only in grid -- so affines cannot
    be compared matrix to matrix to decide whether two images share a space. What
    CAN be compared is which way each volume's axes run and where each sits in the
    world, and a coordinate that genuinely came out of an image has to fall inside
    that image's own box.
    """
    grid = np.array(nii.shape[:3], dtype=float)
    corners = np.array([[i, j, k, 1.0]
                        for i in (0.0, max(grid[0] - 1.0, 0.0))
                        for j in (0.0, max(grid[1] - 1.0, 0.0))
                        for k in (0.0, max(grid[2] - 1.0, 0.0))], dtype=float)
    world = (np.asarray(nii.affine, dtype=float) @ corners.T).T[:, :3]
    return world.min(axis=0), world.max(axis=0)


def _grid_agreement(atlas_img, source_img):
    """Whether two volumes sit on the same voxel grid, and how far apart if not.

    Returns (atlas_grid, source_grid, shapes_match, max_corner_displacement_mm).

    Same shape AND same affine is the strongest thing that can be established about
    two images from their headers alone. Both then map voxel to world through the
    SAME function, so a coordinate transfers between them exactly no matter what that
    world space is called. The standing caveat -- that an affine cannot reveal
    whether the world is MNI or scanner -- simply does not apply, because a transfer
    between two volumes needs only that they agree with EACH OTHER.

    Same shape with DIFFERENT affines is the opposite case and the dangerous one:
    two 91x109x91 volumes that look exactly interchangeable and are not registered at
    all. Dimensions alone are never evidence of a shared space, which is why the
    affine has to be compared whenever the shapes allow it to be compared.

    Different shapes make the affines incomparable point for point -- a 2 mm volume
    and a 1 mm volume can share a world space exactly -- so no displacement is
    reported rather than a meaningless one.
    """
    atlas_grid = tuple(int(s) for s in atlas_img.shape[:3])
    source_grid = tuple(int(s) for s in source_img.shape[:3])
    if atlas_grid != source_grid:
        return atlas_grid, source_grid, False, None
    corners = np.array([[i, j, k, 1.0]
                        for i in (0.0, max(atlas_grid[0] - 1.0, 0.0))
                        for j in (0.0, max(atlas_grid[1] - 1.0, 0.0))
                        for k in (0.0, max(atlas_grid[2] - 1.0, 0.0))],
                       dtype=float)
    diff = (np.asarray(atlas_img.affine, dtype=float)
            - np.asarray(source_img.affine, dtype=float))
    displacement = np.linalg.norm((diff @ corners.T).T[:, :3], axis=1)
    return atlas_grid, source_grid, True, float(displacement.max())


def _lookup_rule(atlas_kind: str, radius: int) -> str:
    """Say in the payload what the neighbourhood number actually is.

    The statistic has to follow the atlas kind, so a single hardcoded sentence
    would be wrong for one of them. Naming it in the result means a saved answer
    cannot be read back as a vote when it was a mean.
    """
    if radius == 0:
        return ("single nearest voxel (round to nearest, half to even); this "
                "atlas holds region ids" if atlas_kind == "label" else
                "single nearest voxel (round to nearest, half to even); this "
                "atlas holds probabilities, so there is no label to return")
    if atlas_kind == "label":
        return (f"majority vote over a cube of radius {radius} voxels; a tie is "
                f"reported rather than resolved")
    if atlas_kind == "multi_class_probability":
        return (f"mean class probability over a cube of radius {radius} voxels; "
                f"a vote is meaningless on probabilities")
    return (f"mean probability over a cube of radius {radius} voxels, which is "
            f"the partial-volume estimate; a vote is meaningless on probabilities")


@mcp.tool()
def query_atlas_labels_from_coordinates(
    atlas_file_path: str, coordinates_json: str,
    neighbourhood_radius_voxels: int = 0,
    source_image_path: str = "",
    coordinate_format: str = "world",
    space_tolerance_mm: float = 2.0,
) -> str:
    """
    Read the atlas label at one or more MNI coordinates.

    coordinates_json is '[x, y, z]' or '[[x, y, z], ...]'. The atlas NIfTI's own
    affine is inverted to reach the voxel, so any resolution works (1 mm, 2 mm,
    0.7 mm...). atlas_kind says which of two very different volumes you handed it,
    and the shape of the answer follows from that.

    LABEL atlases (integer region ids, or floats holding only whole numbers)
    return label_value plus voxels_with_label, enough to tell a real region from a
    one-voxel partial volume.

    CONTINUOUS atlases (SPM tissue-probability and atrophy maps, values 0-1) hold
    a probability per voxel, not a region id, so there is no label to return and
    the payload gives probability instead. Truncating one of these to an int used
    to yield 0 -- readable as "background" -- for every voxel of exactly the maps
    this description tells you to pass.

    MULTI_CLASS atlases (4-D, e.g. an SPM TPM's tissue classes) return every
    class's probability at the point plus the strongest class.

    A map whose values are only 0.0 and 1.0 cannot be told apart from a two-label
    atlas by its values, so it is read as a label atlas. atlas_kind and atlas_dtype
    in every result state which reading was taken; check them once per atlas.

    neighbourhood_radius_voxels=0 (default) reads the single nearest voxel, which
    is close to a coin flip within a voxel width of a boundary. Above 0 the
    statistic depends on the atlas kind, because voting is only defined over
    labels:
      label       majority vote over the cube of side 2r+1, reporting the full
                  mixture and an explicit tie_between rather than a silent
                  tie-break by label order.
      continuous  MEAN probability over that cube, plus min and max for the
                  spread. Averaging probabilities is defensible; voting on them
                  is not.
    label_value is always the answer under whichever rule ran, and for label
    atlases centre_voxel_label shows whether the vote overrode the single voxel.

    WHERE THE COORDINATES CAME FROM. With no source_image_path the three numbers
    are taken as millimetres in the atlas's own world space and NOTHING about that
    is tested -- space_check in every result says so outright, so an unchecked
    lookup cannot be mistaken for a checked one. Coordinates usually come off an
    image, and that image can be passed, which turns the assumption into something
    testable:

      coordinate_format='world' (default) the numbers are millimetres in the source
          image's world space, handed straight to the atlas. That is only valid if
          both images share a world space, so the tool REFUSES when the two volumes
          point different ways -- R-A-S against L-P-S is a hemisphere flip, not a
          rounding difference -- and refuses when a point falls outside the source
          image's own bounding box, since a coordinate read out of an image is
          inside it.

      coordinate_format='source_voxel' the numbers are voxel indices in the source
          image. They are carried through the source affine into world millimetres
          and then into the atlas, so no shared-space assumption is made at all.
          This is the safe path when the source may be in acquisition space.

    SAME DIMENSIONS. If source and atlas share a shape AND their affines agree to
    within space_tolerance_mm, grid_match is 'identical' and space_check.strength is
    'exact': the two volumes then use one voxel-to-world map, so coordinates transfer
    between them exactly and it stops mattering whether that world is MNI or scanner.
    Same shape with affines that DISAGREE is the dangerous case -- two 91x109x91
    volumes that look interchangeable and are not registered at all -- and in 'world'
    mode it is refused, reporting max_affine_displacement_mm. Matching shapes are
    never on their own evidence of a shared space. Different shapes make the affines
    incomparable, since a 2 mm and a 1 mm volume can share a world space exactly, so
    strength stays 'partial' there.

    Refusing is deliberate. A label read in the wrong space is confident, plausible
    and entirely the wrong region, which is worse than no answer. space_tolerance_mm
    allows for rounding in the containment test and is echoed back.

    What still cannot be detected: that an image whose affine says RAS+ is really in
    MNI rather than scanner space. An affine is a voxel-to-world map, not a statement
    of which convention the world was defined to be. atlas_axis_directions is
    reported so you can see it, not so that it can be proven.

    Works on any label atlas: Hammers, JHU-White Matter, AAL, or the
    neurodegeneration atrophy maps from SPM's anatomy folder (pass e.g.
    '<spm>/tpm/Neurodegeneration Atrophy/Hippocampus_Sclerosis.nii' directly --
    there is no need for a tool that hardcodes that list).
    """
    expanded_path = os.path.abspath(os.path.expanduser(atlas_file_path))
    if not os.path.isfile(expanded_path):
        return json.dumps({
            "error": f"Atlas file not found: '{expanded_path}'"
        })

    try:
        radius = int(neighbourhood_radius_voxels)
    except (TypeError, ValueError):
        return json.dumps({
            "error": "neighbourhood_radius_voxels must be an integer >= 0."
        })
    if not 0 <= radius <= 8:
        return json.dumps({
            "error": f"neighbourhood_radius_voxels must be between 0 and 8 "
                     f"(a radius of 8 already votes over 4913 voxels), got {radius}."
        })

    # A bad enum must be refused, not defaulted: silently reading millimetres as
    # voxel indices, or the reverse, is exactly the wrong-location failure this
    # whole check exists to catch.
    fmt = str(coordinate_format).strip().lower()
    if fmt not in ("world", "source_voxel"):
        return json.dumps({
            "error": "coordinate_format must be 'world' (millimetres in the source "
                     f"image's space) or 'source_voxel' (voxel indices in it); "
                     f"got '{coordinate_format}'.",
        })
    try:
        tolerance = float(space_tolerance_mm)
    except (TypeError, ValueError):
        return json.dumps({"error": "space_tolerance_mm must be a number of millimetres."})
    if not tolerance >= 0:
        return json.dumps({"error": "space_tolerance_mm must be a non-negative number."})

    source_expanded = None
    if source_image_path and str(source_image_path).strip():
        source_expanded = os.path.abspath(
            os.path.expanduser(str(source_image_path).strip()))
        if not os.path.isfile(source_expanded):
            return json.dumps({"error": f"Source image not found: '{source_expanded}'"})
    if fmt == "source_voxel" and source_expanded is None:
        return json.dumps({
            "error": "coordinate_format='source_voxel' needs source_image_path: "
                     "voxel indices mean nothing without the image that defines them.",
        })

    try:
        points = json.loads(coordinates_json)
    except json.JSONDecodeError as exc:
        return json.dumps({
            "error": f"coordinates_json is not valid JSON: {exc}"
        })

    if isinstance(points, list) and points and not isinstance(
        points[0], (list, tuple)
    ):
        points = [points]

    if not isinstance(points, list) or not points:
        return json.dumps({
            "error": "coordinates_json must be [x, y, z] or [[x, y, z], ...]."
        })

    try:
        atlas_img = nib.load(expanded_path)
        data = np.asarray(atlas_img.dataobj)

        # Two different things get called an atlas. One holds integer region ids;
        # the other holds a continuous probability per voxel. int() on a
        # probability of 0.73 is 0, so reading the second like the first returned
        # "background" for every voxel -- silently, and for exactly the SPM maps
        # this tool advertises. Classify first, then answer the question the atlas
        # can actually answer.
        if data.ndim > 3 and int(data.shape[3]) > 1:
            atlas_kind = "multi_class_probability"
        elif np.issubdtype(data.dtype, np.integer) or data.dtype == np.bool_:
            atlas_kind = "label"
        else:
            try:
                whole_numbers = bool(np.all(np.mod(data, 1.0) == 0.0))
            except (TypeError, ValueError):
                whole_numbers = False
            atlas_kind = "label" if whole_numbers else "continuous_probability"

        counts = {}
        if atlas_kind == "label":
            # Round to integers BEFORE counting. Counting the raw array and then
            # keying it by int(label) collapsed distinct labels onto one dict
            # entry, so voxels_with_label reported whichever label the dict
            # comprehension wrote last rather than the true total.
            label_volume = (data if np.issubdtype(data.dtype, np.integer)
                            else np.rint(data))
            label_volume = np.asarray(label_volume, dtype=np.int64)
            seen, seen_counts = np.unique(label_volume, return_counts=True)
            counts = {int(lbl): int(cnt)
                      for lbl, cnt in zip(seen, seen_counts)}

        # ---- has the caller said where the coordinates came from? ----------
        atlas_axes = _affine_orientation(atlas_img.affine)
        space_check = {
            "verified": False,
            "strength": "none",
            "coordinate_format": fmt,
            "atlas_axis_directions": atlas_axes,
            "assumption": (
                "no source_image_path was given, so the numbers were treated as "
                "millimetres in the atlas's own world space and nothing about that "
                "was tested"),
        }
        source_img = None
        if source_expanded:
            source_img = nib.load(source_expanded)
            source_axes = _affine_orientation(source_img.affine)
            source_lo, source_hi = _world_bounding_box(source_img)
            atlas_grid, source_grid, shapes_match, disp_mm = _grid_agreement(
                atlas_img, source_img)
            if not shapes_match:
                grid_match = "different_shape"
            elif disp_mm <= tolerance:
                grid_match = "identical"
            else:
                grid_match = "same_shape_different_affine"
            space_check.update({
                "source_image": source_expanded,
                "source_axis_directions": source_axes,
                "atlas_shape": list(atlas_grid),
                "source_shape": list(source_grid),
                "grid_match": grid_match,
                "max_affine_displacement_mm": (None if disp_mm is None
                                               else round(disp_mm, 6)),
                "tolerance_mm": tolerance,
            })
            if fmt == "world" and source_axes != atlas_axes:
                return json.dumps({
                    "error": (
                        "Refused: the source image and the atlas point different "
                        f"ways in the world ({source_axes} against {atlas_axes}), so "
                        "millimetres read out of the source are not millimetres in "
                        "the atlas's space. Passing them through would flip a "
                        "hemisphere or invert an axis and still return a plausible "
                        "label. Pass coordinate_format='source_voxel' with voxel "
                        "indices, which is carried through both affines, or resample "
                        "one volume into the other's space first."),
                    "source_axis_directions": source_axes,
                    "atlas_axis_directions": atlas_axes,
                })
            if fmt == "world" and grid_match == "same_shape_different_affine":
                return json.dumps({
                    "error": (
                        "Refused: the source image and the atlas have the SAME voxel "
                        f"dimensions {list(atlas_grid)} but their affines disagree by "
                        f"{round(disp_mm, 3)} mm, more than the {tolerance} mm "
                        "allowance, so the two volumes are not on the same grid even "
                        "though they look interchangeable. Matching dimensions are "
                        "not evidence of a shared space -- a native-space volume and "
                        "a template volume routinely share a shape and share nothing "
                        "else -- so millimetres read out of one are not millimetres "
                        "in the other, and passing them through would return a "
                        "plausible label for the wrong spot. Pass "
                        "coordinate_format='source_voxel' to have the numbers carried "
                        "through both affines, raise space_tolerance_mm if the "
                        "disagreement is header noise, or resample one volume into "
                        "the other's space."),
                    "atlas_shape": list(atlas_grid),
                    "source_shape": list(source_grid),
                    "max_affine_displacement_mm": round(disp_mm, 3),
                    "atlas_axis_directions": atlas_axes,
                    "source_axis_directions": source_axes,
                    "tolerance_mm": tolerance,
                })
            if fmt == "world":
                offenders = []
                for pidx, ppoint in enumerate(points, 1):
                    if not isinstance(ppoint, (list, tuple)) or len(ppoint) != 3:
                        continue
                    try:
                        pvec = np.asarray(ppoint, dtype=float)
                    except (TypeError, ValueError):
                        continue
                    # Report how far outside the box the point really is, and use
                    # the tolerance only to decide. Folding the tolerance into the
                    # reported figure would make 'mm_outside_source_image' mean
                    # 'mm outside beyond the allowance', which is not what it says.
                    excess = float(np.max(np.maximum(
                        source_lo - pvec, pvec - source_hi)))
                    if excess > tolerance:
                        offenders.append({
                            "point": pidx,
                            "coordinate": [float(c) for c in pvec],
                            "mm_outside_source_image": round(excess, 3),
                        })
                if offenders:
                    return json.dumps({
                        "error": (
                            f"Refused: {len(offenders)} of {len(points)} "
                            "coordinate(s) fall outside the source image's own "
                            "bounding box, so they cannot have come out of that "
                            "image in its world space. Either the numbers are in a "
                            "different space, or they are voxel indices and belong "
                            "with coordinate_format='source_voxel'."),
                        "points_outside_source_image": offenders,
                        "source_bounding_box_min": [round(float(c), 3)
                                                    for c in source_lo],
                        "source_bounding_box_max": [round(float(c), 3)
                                                    for c in source_hi],
                        "tolerance_mm": tolerance,
                    })
            space_check["verified"] = True
            if grid_match == "identical":
                # The one case that is proof rather than evidence. Identical grids
                # means one voxel-to-world map shared by both volumes, so a
                # coordinate transfers exactly whatever that world is called -- the
                # MNI-or-scanner question stops mattering for a transfer.
                space_check["strength"] = "exact"
                space_check["assumption"] = (
                    "the two volumes share a voxel grid and their affines agree to "
                    f"within {tolerance} mm, so coordinates transfer between them "
                    "exactly. That holds whatever the shared world space is called: "
                    "both volumes use the same voxel-to-world map, which is all a "
                    "transfer between them needs")
            else:
                space_check["strength"] = "partial"
                space_check["assumption"] = (
                    "voxel indices were carried source voxel -> source world -> atlas "
                    "voxel through both affines, so no shared-space assumption was "
                    "made" if fmt == "source_voxel" else
                    "the volumes point the same way and every point lay inside the "
                    "source image's own box, and their shapes differ so their affines "
                    "cannot be compared point for point. That is consistent with a "
                    "shared world space but does not prove one: an affine cannot "
                    "reveal which convention the world was defined to be")

        resolved = []
        for idx, point in enumerate(points, 1):
            if len(point) != 3:
                resolved.append({
                    "point": idx, "error": "expected 3 coordinates"
                })
                continue

            if source_img is not None and fmt == "source_voxel":
                world_point = (np.asarray(source_img.affine, dtype=float)
                               @ np.append(np.asarray(point, float), 1.0))[:3]
            else:
                world_point = np.asarray(point, dtype=float)

            vox = _mni_to_voxel(atlas_img, world_point)
            shape = np.array(data.shape[:3])
            if np.any(vox < 0) or np.any(vox >= shape):
                resolved.append({
                    "point": idx,
                    "world_mm": [float(c) for c in world_point],
                    "error": f"voxel {vox.tolist()} is outside the atlas "
                             f"volume {shape.tolist()}",
                })
                continue

            raw = data[vox[0], vox[1], vox[2]]
            base = {
                "point": idx,
                "world_mm": [float(c) for c in world_point],
                "voxel": vox.tolist(),
            }
            if source_img is not None and fmt == "source_voxel":
                base["source_voxel"] = [float(c) for c in point]

            if atlas_kind == "continuous_probability":
                entry = dict(base,
                             probability=round(float(raw), 6),
                             label_value="NOT_APPLICABLE_PROBABILITY_ATLAS")
                if radius > 0:
                    lo = np.maximum(vox - radius, 0)
                    hi = np.minimum(vox + radius + 1, shape)
                    block = np.asarray(
                        data[lo[0]:hi[0], lo[1]:hi[1], lo[2]:hi[2]],
                        dtype=np.float64)
                    entry["neighbourhood"] = {
                        "radius_voxels": radius,
                        "voxels_considered": int(block.size),
                        "mean_probability": round(float(block.mean()), 6),
                        "min_probability": round(float(block.min()), 6),
                        "max_probability": round(float(block.max()), 6),
                    }
                resolved.append(entry)
                continue

            if atlas_kind == "multi_class_probability":
                values = [float(v) for v in np.asarray(raw).ravel()]
                strongest = int(np.argmax(values))
                entry = dict(
                    base,
                    label_value="NOT_APPLICABLE_MULTI_CLASS",
                    class_probabilities=[round(v, 6) for v in values],
                    strongest_class=strongest,
                    strongest_class_probability=round(values[strongest], 6),
                )
                if radius > 0:
                    lo = np.maximum(vox - radius, 0)
                    hi = np.minimum(vox + radius + 1, shape)
                    block = np.asarray(
                        data[lo[0]:hi[0], lo[1]:hi[1], lo[2]:hi[2]],
                        dtype=np.float64)
                    classes = int(block.shape[-1])
                    means = block.reshape(-1, classes).mean(axis=0)
                    entry["neighbourhood"] = {
                        "radius_voxels": radius,
                        "voxels_considered": int(block.size // classes),
                        "mean_class_probabilities":
                            [round(float(m), 6) for m in means],
                    }
                resolved.append(entry)
                continue

            centre_label = int(label_volume[vox[0], vox[1], vox[2]])
            entry = dict(base,
                         label_value=centre_label,
                         centre_voxel_label=centre_label,
                         voxels_with_label=counts.get(centre_label, 0))

            if radius > 0:
                lo = np.maximum(vox - radius, 0)
                hi = np.minimum(vox + radius + 1, shape)
                block = label_volume[lo[0]:hi[0], lo[1]:hi[1], lo[2]:hi[2]]
                here_labels, here_counts = np.unique(block, return_counts=True)
                top = int(here_counts.max())
                # A tie is reported, not broken. Picking the lowest label would
                # turn "this point sits on a boundary" into a confident answer.
                tied = sorted(int(lbl) for lbl, cnt in zip(here_labels, here_counts)
                              if int(cnt) == top)
                winner = tied[0]
                entry["label_value"] = winner
                entry["voxels_with_label"] = counts.get(winner, 0)
                entry["neighbourhood"] = {
                    "radius_voxels": radius,
                    "voxels_considered": int(block.size),
                    "majority_share": round(top / float(block.size), 4),
                    "label_mixture": {
                        str(int(lbl)): int(cnt)
                        for lbl, cnt in zip(here_labels, here_counts)
                    },
                    "tie_between": tied if len(tied) > 1 else "NONE",
                    "overrode_centre_voxel": bool(winner != centre_label),
                }
            resolved.append(entry)

        return json.dumps({
            "atlas_file": expanded_path,
            "atlas_shape": [int(s) for s in data.shape[:3]],
            "atlas_kind": atlas_kind,
            "atlas_dtype": str(data.dtype),
            "atlas_axis_directions": atlas_axes,
            "space_check": space_check,
            "lookup_rule": _lookup_rule(atlas_kind, radius),
            "query_count": len(resolved),
            "results": resolved,
        }, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"Atlas query failed: {exc}"})


@mcp.tool()
def parse_neuro_metadata(file_path: str) -> str:
    """
    Read shape, dtype, voxel spacing and units from a NIfTI (.nii/.nii.gz).

    Loads only the header, so it is instant on multi-gigabyte 4D volumes.
    """
    expanded_path = os.path.abspath(os.path.expanduser(file_path))
    if not os.path.isfile(expanded_path):
        return _error(f"file '{expanded_path}' not found.")

    if not expanded_path.endswith((".nii", ".nii.gz")):
        return _error(f"unsupported extension for '{file_path}' (NIfTI only).")

    try:
        img = nib.load(expanded_path)
        hdr = img.header
        return json.dumps({
            "file": expanded_path,
            "format": "NIfTI",
            "shape": [int(d) for d in img.shape],
            "data_type": str(hdr.get_data_dtype()),
            "voxel_sizes_mm": [round(float(x), 6) for x in hdr.get_zooms()],
            "xyzt_units": [u.decode() if isinstance(u, bytes) else str(u)
                           for u in hdr.get_xyzt_units()],
            "affine": [[round(float(v), 4) for v in row] for row in hdr.get_best_affine()],
        }, indent=2)
    except Exception as exc:
        return _error(f"metadata parsing failed: {exc}")


@mcp.tool()
def validate_bids_dataset_structure(bids_root_dir: str) -> str:
    """
    Run a fast structural sanity check on a BIDS dataset.

    Checks dataset_description.json exists and carries Name + BIDSVersion, and
    that sub-<label> directories are present. This is NOT a replacement for the
    BIDS validator: it does not check file-level suffixes, sidecar JSONs or
    entity ordering. For a real validation run
    `npx bids-validator@latest <dataset>` with `run_commands`.
    """
    expanded_root = os.path.abspath(os.path.expanduser(bids_root_dir))
    if not os.path.isdir(expanded_root):
        return _error(f"directory not found: '{expanded_root}'")

    issues = []
    desc_path = os.path.join(expanded_root, "dataset_description.json")
    if not os.path.exists(desc_path):
        issues.append("Missing mandatory root file: dataset_description.json")
    else:
        try:
            with open(desc_path, "r", encoding="utf-8") as handle:
                desc = json.load(handle)
            missing = [k for k in ("Name", "BIDSVersion") if k not in desc]
            if missing:
                issues.append(
                    "dataset_description.json missing required keys: "
                    + ", ".join(missing)
                )
        except Exception as exc:
            issues.append(f"dataset_description.json is unreadable: {exc}")

    sub_dirs = sorted(
        d for d in os.listdir(expanded_root)
        if os.path.isdir(os.path.join(expanded_root, d)) and d.startswith("sub-")
    )
    if not sub_dirs:
        issues.append("No 'sub-<label>' directories found at root level.")

    empty_subjects = [
        s for s in sub_dirs
        if not os.listdir(os.path.join(expanded_root, s))
    ]
    if empty_subjects:
        issues.append(
            "Subject directories with no sessions: "
            + ", ".join(empty_subjects[:10])
        )

    # A subject folder can be non-empty and still hold no data: an empty anat/
    # directory, or a session containing only .json sidecars. The old check
    # asked only whether the directory had entries, so exactly that case --
    # the one that means "this subject's scan never arrived" -- reported PASSED.
    DATA_SUFFIXES = (".nii", ".nii.gz", ".mgh", ".mgz", ".nrrd", ".set",
                     ".eeg", ".vhdr", ".edf", ".bdf", ".pts", ".tsv",
                     ".bids", ".mrc", ".rec")
    subjects = []
    no_data = []
    for subject in sub_dirs:
        subject_path = os.path.join(expanded_root, subject)
        total = data_files = 0
        for _base, _dirnames, filenames in os.walk(subject_path):
            for filename in filenames:
                total += 1
                lowered = filename.lower()
                # A DICOM instance is conventionally stored with no extension
                # at all, so "not a sidecar" counts as data here.
                if lowered.endswith(DATA_SUFFIXES) or "." not in filename:
                    data_files += 1
        subjects.append({"label": subject, "files": total,
                         "data_files": data_files})
        if data_files == 0:
            no_data.append(subject)
    if no_data:
        issues.append(
            "Subject directories with no imaging data files (sidecars or "
            "empty session folders only): " + ", ".join(no_data[:10])
        )

    return json.dumps({
        "inspected_root": expanded_root,
        "structural_check": "PASSED" if not issues else "FAILED",
        "note": "Structural check only -- run `npx bids-validator` for full "
                "BIDS compliance.",
        "detected_subject_count": len(sub_dirs),
        # The count alone cannot be checked against anything. Naming the
        # subjects is what makes "3" a claim someone can verify.
        "subjects": subjects,
        "subjects_without_data": no_data or "NONE",
        "issues": issues if issues else "NONE",
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "neuroimaging")
if __name__ == "__main__":
    mcp.run(transport="stdio")
