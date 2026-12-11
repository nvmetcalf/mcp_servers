"""
graphics_assets.py -- real asset files on disk: compile, inspect, validate, emit.

Everything here opens a file or a compiler and reports what it actually found.
The grouping rule is "I have a shader, model, atlas or texture in front of me".

Moved in: compile_shader_with_glslang, audit_shader_uniform_binding_maps and
extract_gltf_node_hierarchy_outline from asset_shader_tools;
verify_sprite_atlas_clipping_bounds and synthesize_procedural_noise_texture from
game_tools. The pure geometry left for spatial_math.py.

Removed in an earlier pass, all of it fabricated: toggle_websocket_telemetry_broadcast
bound no socket yet reported "TELEMETRY_STREAM_ACTIVE";
synthesize_procedural_sprite_atlas never opened an image and ignored its output
path; profile_gpu_instruction_complexity counted characters and called it GPU
cost; convert_image_to_ktx2_basis_texture turned a missing binary into a fake
success payload.

Fixed: the .glb reader consumed a 20-byte header when the glTF binary header is
12 bytes, so the extra 8 bytes ate the JSON chunk header and every valid .glb
failed to parse; verify_sprite_atlas_clipping_bounds claimed to test rects
"inside real pixel arrays" but only checked w>0 and h>0; and
synthesize_procedural_noise_texture reseated the global numpy RNG from
time.time() while claiming to be deterministic.
"""

import os
import re
import json
import struct
import zlib
import shutil
import tempfile
import subprocess
from urllib.parse import unquote

import numpy as np

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("graphics-assets")


STAGE_EXTENSIONS = {"vertex": "vert", "fragment": "frag",
                    "compute": "comp", "geometry": "geom"}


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

@mcp.tool()
def compile_shader_with_glslang(
    shader_stage: str, shader_code_string: str, target_vulkan: bool = False
) -> str:
    """
    Compile a GLSL/ESSL shader with glslangValidator and return its diagnostics.

    This is the real compiler, not a lint -- it catches type errors, bad
    swizzles, missing precision qualifiers and layout conflicts. If
    glslangValidator is not on PATH you get a clear message plus a few cheap
    structural checks, explicitly labelled as NOT a compile.

    shader_stage: 'vertex' | 'fragment' | 'compute' | 'geometry'.
    """
    stage = shader_stage.lower().strip()
    if stage not in STAGE_EXTENSIONS:
        return _error(f"shader_stage must be one of "
                f"{sorted(STAGE_EXTENSIONS)}, got '{shader_stage}'.")
    if not shader_code_string.strip():
        return _error("shader_code_string is empty.")

    binary = shutil.which("glslangValidator") or shutil.which("glslang")
    if binary is None:
        structural = []
        if "main(" not in shader_code_string:
            structural.append("no main() entry point")
        if stage == "fragment" and "precision" not in shader_code_string:
            structural.append("fragment shader has no `precision <T> float;`")
        if shader_code_string.count("{") != shader_code_string.count("}"):
            structural.append("unbalanced braces")
        return json.dumps({
            "status": "COMPILER_NOT_AVAILABLE",
            "structural_checks": structural or ["nothing obvious wrong"],
            "warning": "These are string checks, not a compilation. Install "
                       "glslang (Vulkan SDK, `brew install glslang`, or "
                       "`vcpkg install glslang`) for real validation.",
        }, indent=2)

    command = [binary]
    if target_vulkan:
        command.append("-V")

    with tempfile.TemporaryDirectory() as tmpdir:
        source = os.path.join(tmpdir, f"shader.{STAGE_EXTENSIONS[stage]}")
        with open(source, "w", encoding="utf-8") as handle:
            handle.write(shader_code_string)
        command.append(source)

        try:
            result = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace",
                timeout=60, cwd=tmpdir,
            )
        except subprocess.TimeoutExpired:
            return _error("glslangValidator timed out after 60s.")

        output = (result.stdout or "").strip()
        # glslang prints the temp directory into every diagnostic; strip it so
        # the caller does not chase a path that no longer exists.
        output = output.replace(tmpdir, "<shader-build>")

        if result.returncode == 0 and "ERROR" not in output:
            return json.dumps({
                "status": "COMPILED",
                "shader_stage": stage,
                "target_vulkan": target_vulkan,
                "diagnostics": output or "clean",
            }, indent=2)

        return json.dumps({
            "status": "COMPILE_FAILED",
            "shader_stage": stage,
            "return_code": result.returncode,
            "diagnostics": output.splitlines()[:40],
        }, indent=2)


# WGSL: @group(0) @binding(1) var<uniform> params: Params;
WGSL_BINDING = re.compile(
    r"@group\(\s*(\d+)\s*\)\s*@binding\(\s*(\d+)\s*\)\s*"
    r"var(?:<\s*([^>]*?)\s*>)?\s*([A-Za-z_]\w*)\s*(?::\s*([A-Za-z_]\w*))?",
    re.MULTILINE,
)


# GLSL: layout(std140, binding = 2) uniform CameraBlock { ... } camera;
GLSL_NAMED_BLOCK = re.compile(
    r"layout\s*\(([^)]*)\)\s*(uniform|in|out)\s+([A-Za-z_]\w*)\s*\{[^}]*\}\s*"
    r"([A-Za-z_]\w*)?",
    re.MULTILINE,
)


def _binding_from_layout(qualifiers: str):
    group = re.search(r"group\s*=\s*(\d+)", qualifiers)
    binding = re.search(r"binding\s*=\s*(\d+)", qualifiers)
    return (
        int(group.group(1)) if group else None,
        int(binding.group(1)) if binding else None,
    )


@mcp.tool()
def audit_shader_uniform_binding_maps(
    shader_code_string: str, expected_bindings_json: str = ""
) -> str:
    """
    List every resource binding in a WGSL or GLSL shader and flag conflicts.

    Catches the two mistakes that give a silently blank draw call instead of a
    compile error: two resources sharing a (group, binding) pair, and a binding
    the pipeline layout does not declare. Pass expected_bindings_json as
    '[{"group":0,"binding":1}, ...]' for the missing/extra diff; leave it empty
    for a plain inventory.
    """
    if not shader_code_string.strip():
        return _error("shader_code_string is empty.")

    declared = []

    for match in WGSL_BINDING.finditer(shader_code_string):
        group, binding, address_space, name, resource_type = match.groups()
        declared.append({
            "group": int(group), "binding": int(binding),
            "name": name, "type": resource_type or "(inferred)",
            "address_space": address_space or "(none)", "language": "wgsl",
        })

    for match in GLSL_NAMED_BLOCK.finditer(shader_code_string):
        qualifiers, kind, block_name, instance = match.groups()
        group, binding = _binding_from_layout(qualifiers)
        declared.append({
            "group": group, "binding": binding,
            "name": instance or block_name, "type": block_name,
            "address_space": kind, "language": "glsl",
        })

    if not declared:
        return json.dumps({
            "bindings": [],
            "note": "No @group/@binding (WGSL) or layout(binding=N) (GLSL) "
                    "declarations found. Legacy `uniform mat4 u_mvp;` without "
                    "explicit layout qualifiers has no binding map to audit -- "
                    "the driver assigns those.",
        }, indent=2)

    seen, duplicates = {}, []
    for entry in declared:
        if entry["binding"] is None:
            continue
        key = (entry["group"], entry["binding"])
        if key in seen:
            duplicates.append({
                "group": key[0], "binding": key[1],
                "first": seen[key], "second": entry["name"],
            })
        else:
            seen[key] = entry["name"]

    payload = {
        "binding_count": len(declared),
        "bindings": declared,
        # A caller that only checks for a verdict should not have to know that
        # "no conflicts" is spelled as the string "NONE" in another field.
        "has_conflicts": bool(duplicates),
        "conflict_count": len(duplicates),
        "duplicate_bindings": duplicates or "NONE",
    }
    if any(e["binding"] is None for e in declared):
        payload["warning"] = ("Some declarations carry no explicit binding "
                             "number; the driver assigns those and they can "
                             "collide with the ones you set.")

    if expected_bindings_json.strip():
        try:
            expected = json.loads(expected_bindings_json)
        except json.JSONDecodeError as exc:
            return _error(f"expected_bindings_json is not valid JSON: {exc}")
        if not isinstance(expected, list):
            return _error("expected_bindings_json must be a JSON array.")

        wanted = set()
        for entry in expected:
            if not isinstance(entry, dict) or entry.get("binding") is None:
                continue
            wanted.add((int(entry.get("group", 0)), int(entry["binding"])))
        actual = {k for k in seen if k[1] is not None}
        payload["pipeline_layout_diff"] = {
            "in_shader_only": sorted(actual - wanted),
            "in_pipeline_only": sorted(wanted - actual),
            "matched": sorted(actual & wanted),
        }

    return json.dumps(payload, indent=2)


def _read_gltf_json(path: str):
    """Return (data, error) for the JSON chunk of a .gltf or .glb file."""
    if path.lower().endswith(".glb"):
        with open(path, "rb") as handle:
            header = handle.read(12)
            if len(header) < 12 or header[:4] != b"glTF":
                return None, "not a glTF binary (.glb) file."
            version, total_length = struct.unpack("<II", header[4:12])
            if version != 2:
                return None, f"only glTF 2.0 is supported (found {version})."
            actual_length = os.path.getsize(path)
            if total_length != actual_length:
                return None, (f".glb header declares {total_length} bytes "
                              f"but the file is {actual_length} bytes; the "
                              f"container is truncated or the header is stale.")
            chunk_header = handle.read(8)
            if len(chunk_header) < 8:
                return None, ".glb is truncated before the first chunk."
            chunk_length, chunk_type = struct.unpack("<I4s", chunk_header)
            if chunk_type != b"JSON":
                return None, "first .glb chunk is not the JSON chunk."
            blob = handle.read(chunk_length)
            if len(blob) < chunk_length:
                return None, ".glb JSON chunk is truncated."
            try:
                # The JSON chunk is space-padded to a 4-byte boundary.
                return json.loads(blob.rstrip(b" \x00").decode("utf-8")), None
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, f".glb JSON chunk is unreadable: {exc}"

    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle), None
    except json.JSONDecodeError as exc:
        return None, (f"'{path}' is not valid JSON. A binary glTF must "
                      f"end in .glb: {exc}")


@mcp.tool()
def extract_gltf_node_hierarchy_outline(
    gltf_file_path: str, max_nodes: int = 200
) -> str:
    """
    Summarise a .gltf or .glb model: node tree, meshes, materials, animations.

    glTF files run to hundreds of kilobytes of base64 buffers and accessor
    tables; this returns the part you actually need to reason about a model, so
    you can decide what to inspect further without reading the whole thing.

    Reports the parent/child tree with depth, which nodes carry meshes or skins,
    mesh primitive material indices, animation channel targets, and any node
    with a non-identity transform.
    """
    expanded_path = os.path.abspath(os.path.expanduser(gltf_file_path))
    if not os.path.isfile(expanded_path):
        return _error(f"model not found: '{expanded_path}'")

    data, err = _read_gltf_json(expanded_path)
    if err:
        # The helper reports a bare message; this boundary wraps it, matching the
        # _error() calls either side of it.
        return _error(err)
    if not isinstance(data, dict):
        return _error("glTF JSON root is not an object.")

    max_nodes = max(1, min(int(max_nodes), 2000))
    nodes = data.get("nodes", []) or []
    meshes = data.get("meshes", []) or []
    skins = data.get("skins", []) or []
    materials = data.get("materials", []) or []
    animations_raw = data.get("animations", []) or []

    # child -> parent, so we can find roots and compute depth.
    parent_of = {}
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        for child in node.get("children", []) or []:
            try:
                parent_of[int(child)] = index
            except (TypeError, ValueError):
                continue

    def depth_of(index: int) -> int:
        depth, current, guard = 0, index, 0
        while current in parent_of and guard < 10000:
            current = parent_of[current]
            depth += 1
            guard += 1
        return depth

    outline = []
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        entry = {
            "index": index,
            "name": node.get("name", f"node_{index}"),
            "depth": depth_of(index),
            "children": node.get("children", []),
        }
        if "mesh" in node:
            try:
                mesh_index = int(node["mesh"])
            except (TypeError, ValueError):
                mesh_index = -1
            mesh = meshes[mesh_index] if 0 <= mesh_index < len(meshes) else {}
            entry["mesh"] = {
                "index": mesh_index,
                "name": mesh.get("name", f"mesh_{mesh_index}"),
                "primitives": len(mesh.get("primitives", []) or []),
                "materials": sorted({
                    int(p["material"])
                    for p in (mesh.get("primitives") or [])
                    if isinstance(p, dict) and "material" in p
                }),
            }
        if "skin" in node:
            try:
                skin_index = int(node["skin"])
            except (TypeError, ValueError):
                skin_index = -1
            skin = skins[skin_index] if 0 <= skin_index < len(skins) else {}
            entry["skin"] = {"index": skin_index,
                             "joints": len(skin.get("joints", []) or [])}
        transforms = {key: node[key] for key in
                      ("translation", "rotation", "scale", "matrix", "weights")
                      if key in node}
        if transforms:
            entry["transform"] = transforms
        outline.append(entry)

    material_summary = [
        {
            "index": i,
            "name": m.get("name", f"material_{i}"),
            "double_sided": bool(m.get("doubleSided", False)),
            "alpha_mode": m.get("alphaMode", "OPAQUE"),
            "has_base_color_texture": bool(
                (m.get("pbrMetallicRoughness") or {}).get("baseColorTexture")
            ),
            "has_normal_texture": bool(m.get("normalTexture")),
            "has_emissive_texture": bool(m.get("emissiveTexture")),
        }
        for i, m in enumerate(materials) if isinstance(m, dict)
    ]

    animations = []
    for i, anim in enumerate(animations_raw):
        if not isinstance(anim, dict):
            continue
        targets = set()
        for channel in anim.get("channels", []) or []:
            target = (channel or {}).get("target") or {}
            node_index = target.get("node")
            if node_index is None:
                continue
            node_index = int(node_index)
            name = (nodes[node_index].get("name", str(node_index))
                    if 0 <= node_index < len(nodes) else str(node_index))
            targets.add(f"{name}:{target.get('path')}")
        animations.append({
            "index": i,
            "name": anim.get("name", f"animation_{i}"),
            "channels": len(anim.get("channels", []) or []),
            "targeted_nodes": sorted(targets)[:20],
        })

    return json.dumps({
        "model": expanded_path,
        "format": "glb" if expanded_path.lower().endswith(".glb") else "gltf",
        "asset": data.get("asset", {}),
        "totals": {
            "nodes": len(nodes),
            "meshes": len(meshes),
            "materials": len(materials),
            "animations": len(animations_raw),
            "skins": len(skins),
            "images": len(data.get("images", []) or []),
            "buffers": len(data.get("buffers", []) or []),
        },
        "root_nodes": [i for i in range(len(nodes)) if i not in parent_of],
        "nodes": outline[:max_nodes],
        "nodes_truncated": len(outline) > max_nodes,
        "materials": material_summary[:60],
        "animations": animations[:40],
    }, indent=2)


def _rects_overlap(a: dict, b: dict) -> bool:
    """Half-open rect overlap; a rotated frame swaps w/h on disk."""
    aw = a["h"] if a.get("rotated") else a["w"]
    ah = a["w"] if a.get("rotated") else a["h"]
    bw = b["h"] if b.get("rotated") else b["w"]
    bh = b["w"] if b.get("rotated") else b["h"]
    return (a["x"] < b["x"] + bw and b["x"] < a["x"] + aw
            and a["y"] < b["y"] + bh and b["y"] < a["y"] + ah)


def _parse_atlas_frames(data: dict):
    """Normalise TexturePacker/Aseprite hash and array layouts to a list."""
    frames = data.get("frames")
    normalised = []
    if isinstance(frames, dict):
        for name, entry in frames.items():
            if not isinstance(entry, dict):
                continue
            rect = entry.get("frame") or entry.get("rect") or {}
            normalised.append({
                "name": entry.get("filename", name),
                "x": int(rect.get("x", 0)), "y": int(rect.get("y", 0)),
                "w": int(rect.get("w", rect.get("width", 0))),
                "h": int(rect.get("h", rect.get("height", 0))),
                "rotated": bool(entry.get("rotated", False)),
                "trimmed": bool(entry.get("trimmed", False)),
            })
    elif isinstance(frames, list):
        for index, entry in enumerate(frames):
            if not isinstance(entry, dict):
                continue
            rect = entry.get("frame") or entry.get("rect") or {}
            normalised.append({
                "name": entry.get("filename", f"frame_{index}"),
                "x": int(rect.get("x", 0)), "y": int(rect.get("y", 0)),
                "w": int(rect.get("w", rect.get("width", 0))),
                "h": int(rect.get("h", rect.get("height", 0))),
                "rotated": bool(entry.get("rotated", False)),
                "trimmed": bool(entry.get("trimmed", False)),
            })
    return normalised


def _parse_starling_atlas(text: str):
    """Parse a Starling/Sparrow XML atlas without pulling in an XML schema."""
    image = re.search(r'TextureAtlas[^>]*imagePath="([^"]+)"', text)
    frames = []
    for match in re.finditer(r"<SubTexture\b([^>]*?)/?>", text):
        attrs = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', match.group(1)))
        try:
            frames.append({
                "name": attrs.get("name", f"frame_{len(frames)}"),
                "x": int(float(attrs.get("x", 0))),
                "y": int(float(attrs.get("y", 0))),
                "w": int(float(attrs.get("width", 0))),
                "h": int(float(attrs.get("height", 0))),
                "rotated": attrs.get("rotated", "false").lower() == "true",
                "trimmed": "frameX" in attrs,
            })
        except ValueError:
            continue
    return frames, (image.group(1) if image else None)


def _read_png_dimensions(path: str):
    """Return (width, height) from a PNG or JPEG header without decoding it."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(64 * 1024)
    except OSError:
        return None

    if head[:8] == b"\x89PNG\r\n\x1a\n" and len(head) >= 24:
        width, height = struct.unpack(">II", head[16:24])
        return (int(width), int(height))

    if head[:2] == b"\xff\xd8":
        # Walk the JPEG marker chain to the start-of-frame segment.
        index = 2
        while index + 9 < len(head):
            if head[index] != 0xFF:
                index += 1
                continue
            marker = head[index + 1]
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7 or marker == 0xFF:
                index += 2
                continue
            if marker == 0xDD:  # DNL, no payload
                index += 4
                continue
            segment_length = struct.unpack(">H", head[index + 2:index + 4])[0]
            # SOF0..SOF15, skipping the DHT/JPG/DAC markers inside that range.
            if marker in (0xC4, 0xC8, 0xCC) or not (0xC0 <= marker <= 0xCF):
                index += 2 + segment_length
                continue
            height, width = struct.unpack(">HH", head[index + 5:index + 9])
            return (int(width), int(height))
    return None


@mcp.tool()
def verify_sprite_atlas_clipping_bounds(
    atlas_manifest_path: str, atlas_image_path: str = ""
) -> str:
    """
    Validate a sprite atlas manifest against the real image it indexes.

    Accepts TexturePacker / Aseprite JSON (hash or array layout) and Starling
    XML. Reports frames with non-positive size, frames that run past the atlas
    edge, and frames that overlap each other -- the three mistakes that produce
    a sprite bleeding its neighbour's pixels instead of an error message.

    If atlas_image_path is empty the tool resolves meta.image (JSON) or
    TextureAtlas@imagePath (XML) relative to the manifest, and reads the PNG
    header directly, so the bounds check is against real pixel dimensions
    rather than the manifest's self-reported size. Pass an explicit path when
    the manifest's own image reference is stale.
    """
    expanded_path = os.path.abspath(os.path.expanduser(atlas_manifest_path))
    if not os.path.isfile(expanded_path):
        return _error(f"manifest not found: '{expanded_path}'")

    try:
        with open(expanded_path, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.read()
    except OSError as exc:
        return _error(f"could not read manifest: {exc}")

    manifest_dir = os.path.dirname(expanded_path)
    declared_image = None
    declared_size = None

    if content.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            return _error(f"'{expanded_path}' looks like JSON but failed to parse: {exc}")
        if not isinstance(data, dict):
            return _error("atlas manifest JSON root must be an object.")
        frames = _parse_atlas_frames(data)
        meta = data.get("meta") or {}
        declared_image = meta.get("image")
        size = meta.get("size") or {}
        if "w" in size and "h" in size:
            declared_size = (int(size["w"]), int(size["h"]))
    elif "<TextureAtlas" in content:
        frames, declared_image = _parse_starling_atlas(content)
    else:
        return _error("unrecognised manifest format. Expected TexturePacker/"
                "Aseprite JSON with a top-level 'frames' object, or Starling "
                "XML with a <TextureAtlas> root.")

    if not frames:
        return _error("no frames found. JSON manifests need a 'frames' object "
                "or array; XML needs <SubTexture name= x= y= width= height=>.")

    # Resolve the image: explicit argument wins, then the manifest's own field.
    image_path = None
    if atlas_image_path.strip():
        image_path = os.path.abspath(os.path.expanduser(atlas_image_path))
    elif declared_image:
        image_path = os.path.abspath(os.path.join(manifest_dir, declared_image))

    image_size = None
    image_note = "no image resolved; bounds checked against manifest meta.size only"
    if image_path:
        if not os.path.isfile(image_path):
            image_note = f"referenced image is missing: {image_path}"
        else:
            image_size = _read_png_dimensions(image_path)
            if image_size:
                image_note = f"image pixel size read from {os.path.basename(image_path)}"
            else:
                image_note = (f"could not read pixel dimensions from {image_path} "
                              f"(only PNG is decoded; pass atlas_image_path or "
                              f"rely on meta.size)")

    reference_size = image_size or declared_size

    issues = []
    for frame in frames:
        if frame["w"] <= 0 or frame["h"] <= 0:
            issues.append({
                "frame": frame["name"],
                "problem": f"non-positive size {frame['w']}x{frame['h']}",
            })
        if frame["x"] < 0 or frame["y"] < 0:
            issues.append({
                "frame": frame["name"],
                "problem": f"negative origin ({frame['x']},{frame['y']})",
            })
        if reference_size:
            width, height = reference_size
            on_disk_w = frame["h"] if frame["rotated"] else frame["w"]
            on_disk_h = frame["w"] if frame["rotated"] else frame["h"]
            if frame["x"] + on_disk_w > width or frame["y"] + on_disk_h > height:
                issues.append({
                    "frame": frame["name"],
                    "problem": (
                        f"rect ({frame['x']},{frame['y']},{on_disk_w}x{on_disk_h})"
                        f" exceeds atlas bounds {width}x{height}"
                        + (" (rotated frame: w/h swapped)" if frame["rotated"] else "")
                    ),
                })

    overlaps = []
    for i in range(len(frames)):
        for j in range(i + 1, len(frames)):
            if _rects_overlap(frames[i], frames[j]):
                overlaps.append([frames[i]["name"], frames[j]["name"]])

    payload = {
        "manifest": expanded_path,
        "frame_count": len(frames),
        "atlas_pixel_size": (
            {"w": reference_size[0], "h": reference_size[1]}
            if reference_size else "UNKNOWN"
        ),
        "size_source": ("image file" if image_size else
                        "manifest meta.size" if declared_size else "none"),
        "image_note": image_note,
        "bounds_valid": not issues,
        "issues": issues[:60],
        "issue_count": len(issues),
        "overlapping_frame_pairs": overlaps[:40],
        "overlap_count": len(overlaps),
    }
    if not reference_size:
        payload["warning"] = ("No pixel dimensions available, so out-of-bounds "
                              "frames were not checked. Overlap and size checks "
                              "still ran.")
    return json.dumps(payload, indent=2)


def _value_noise(rng: np.random.Generator, height: int, width: int,
                 cells_x: int, cells_y: int) -> np.ndarray:
    """Seamless-in-one-direction value noise with smoothstep interpolation."""
    lattice = rng.random((cells_y + 1, cells_x + 1))

    ys = np.linspace(0.0, cells_y, height, endpoint=False)
    xs = np.linspace(0.0, cells_x, width, endpoint=False)
    y0 = np.floor(ys).astype(int)
    x0 = np.floor(xs).astype(int)
    fy = ys - y0
    fx = xs - x0
    sy = (fy * fy * (3.0 - 2.0 * fy))[:, None]
    sx = (fx * fx * (3.0 - 2.0 * fx))[None, :]

    top = lattice[np.ix_(y0, x0)] * (1 - sx) + lattice[np.ix_(y0, x0 + 1)] * sx
    bottom = (lattice[np.ix_(y0 + 1, x0)] * (1 - sx)
              + lattice[np.ix_(y0 + 1, x0 + 1)] * sx)
    return top * (1 - sy) + bottom * sy


def _write_grayscale_png(path: str, grid: np.ndarray) -> None:
    """Write an 8-bit grayscale PNG using only the standard library.

    Pillow is not a guaranteed dependency here, and a heightmap that refuses to
    save because an imaging library is missing is useless. zlib and struct are
    always present, and a single-scanline non-interlaced grayscale PNG is short
    enough to emit directly.
    """
    height, width = grid.shape
    raw = b"".join(
        b"\x00" + row.tobytes()
        for row in (grid * 255.0 + 0.5).astype(np.uint8)
    )

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    with open(path, "wb") as handle:
        handle.write(b"\x89PNG\r\n\x1a\n")
        handle.write(chunk(b"IHDR", header))
        handle.write(chunk(b"IDAT", zlib.compress(raw, 9)))
        handle.write(chunk(b"IEND", b""))


DEFAULT_NOISE_PNG = "noise_map.png"


def _configured_output(key, requested, built_in_default):
    """Where a tool writes: explicit argument first, then tool_outputs.<key>
    from rag_config.json, then this server's built-in default.

    Guarded function-local import: rag_config.json belongs to rag-tools and
    this server must boot without it, so a missing or broken config falls back
    to exactly the path used before the key existed. A relative configured
    value resolves against paths.workspace_root, NOT the process working
    directory -- the built-in default is CWD-relative and scatters when a
    client launches the server from elsewhere.
    """
    text = (requested or "").strip()
    if text:
        return text
    try:
        import _rag_config
        return _rag_config.configured_path("tool_outputs." + key,
                                           built_in_default)
    except Exception:  # noqa: BLE001 - rag config is optional here; the built-in fallback is the point
        return built_in_default


@mcp.tool()
def synthesize_procedural_noise_texture(
    width: int, height: int, octaves: int = 4, persistence: float = 0.5,
    lacunarity: float = 2.0, base_frequency: float = 4.0,
    seed: int = 1337, output_path: str = "",
) -> str:
    """
    Write a deterministic fBm value-noise map to disk (PNG, NPY, CSV or JSON).

    output_path empty (the default) uses tool_outputs.noise_png from
    rag_config.json when set, else noise_map.png.

    The original claimed "deterministic" while calling
    np.random.seed(int(time.time()) % 10000) -- different output every run, and
    it reseeded the process-wide NumPy RNG, corrupting reproducibility for every
    other tool in the server. This version takes an explicit seed and uses a
    private numpy.random.Generator, so the same arguments always give the same
    bytes and nothing else is disturbed.

    base_frequency is the number of noise cells across the width at octave 0.
    Output format follows the file extension: .png, .npy, .csv or .json. PNG
    uses Pillow when it is installed and falls back to a built-in zlib writer
    when it is not, so a heightmap never fails just because an imaging library
    is missing.
    """
    output_path = _configured_output("noise_png", output_path,
                                     DEFAULT_NOISE_PNG)
    try:
        width, height = int(width), int(height)
        octaves = int(octaves)
        persistence = float(persistence)
        lacunarity = float(lacunarity)
        base_frequency = float(base_frequency)
        seed = int(seed)
    except (TypeError, ValueError) as exc:
        return _error(f"bad numeric argument -- {exc}")

    if not (2 <= width <= 8192 and 2 <= height <= 8192):
        return _error(f"width and height must be between 2 and 8192 (got {width}x{height}).")
    if not (1 <= octaves <= 12):
        return _error(f"octaves must be between 1 and 12, got {octaves}.")
    if not (0.0 < persistence <= 1.0):
        return _error(f"persistence must be in (0, 1], got {persistence}.")
    if lacunarity <= 1.0:
        return _error(f"lacunarity must be greater than 1.0, got {lacunarity}.")
    if base_frequency < 1.0:
        return _error(f"base_frequency must be at least 1.0, got {base_frequency}.")

    rng = np.random.default_rng(seed)
    grid = np.zeros((height, width), dtype=float)
    amplitude = 1.0
    amplitude_total = 0.0

    for octave in range(octaves):
        scale = base_frequency * (lacunarity ** octave)
        cells_x = max(1, int(round(scale)))
        cells_y = max(1, int(round(scale * height / width)))
        grid += amplitude * _value_noise(rng, height, width, cells_x, cells_y)
        amplitude_total += amplitude
        amplitude *= persistence

    grid /= amplitude_total
    low, high = float(grid.min()), float(grid.max())
    if high - low > 1e-9:
        grid = (grid - low) / (high - low)
    else:
        grid = np.full_like(grid, 0.5)

    expanded_path = os.path.abspath(os.path.expanduser(output_path))
    parent = os.path.dirname(expanded_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    extension = os.path.splitext(expanded_path)[1].lower()
    writer = extension.lstrip(".") or "json"
    try:
        if extension == ".png":
            try:
                from PIL import Image
                Image.fromarray((grid * 255.0 + 0.5).astype(np.uint8), mode="L") \
                    .save(expanded_path)
                writer = "Pillow"
            except ImportError:
                _write_grayscale_png(expanded_path, grid)
                writer = "built-in stdlib writer"
        elif extension == ".npy":
            np.save(expanded_path, grid)
        elif extension == ".csv":
            np.savetxt(expanded_path, grid, delimiter=",", fmt="%.6f")
        elif extension in (".json", ".txt", ""):
            if extension == "":
                expanded_path += ".json"
            with open(expanded_path, "w", encoding="utf-8") as handle:
                json.dump(grid.tolist(), handle)
        else:
            return _error(f"unsupported extension '{extension}'. "
                    f"Use .png, .npy, .csv or .json.")
    except OSError as exc:
        return _error(f"could not write '{expanded_path}': {exc}")

    return json.dumps({
        "saved_absolute_path": expanded_path,
        "dimensions": [width, height],
        "octaves": octaves,
        "persistence": persistence,
        "lacunarity": lacunarity,
        "base_frequency": base_frequency,
        "seed": seed,
        "written_by": writer,
        "value_range": [0.0, 1.0],
        "mean": round(float(grid.mean()), 6),
        "standard_deviation": round(float(grid.std()), 6),
        "reproducible": True,
    }, indent=2)


PNG_COLOR_TYPES = {
    0: ("grayscale", 1), 2: ("truecolor", 3), 3: ("indexed", 1),
    4: ("grayscale+alpha", 2), 6: ("truecolor+alpha", 4),
}


def _sniff_image_mime(path: str):
    """Identify an image from its magic bytes, or None if unrecognised."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(16)
    except OSError:
        return None
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if head[:2] == b"\xff\xd8":
        return "image/jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head[:2] == b"BM":
        return "image/bmp"
    return None


def _read_png_full(path: str):
    """Parse a PNG IHDR chunk: dimensions, bit depth, colour type, interlace."""
    with open(path, "rb") as handle:
        head = handle.read(33)
    if len(head) < 33 or head[:8] != b"\x89PNG\r\n\x1a\n":
        return None, "truncated or missing PNG signature"
    if head[12:16] != b"IHDR":
        return None, f"first chunk is {head[12:16]!r}, not IHDR"
    width, height, depth, color_type, compression, filter_type, interlace = \
        struct.unpack(">IIBBBBB", head[16:29])
    name, channels = PNG_COLOR_TYPES.get(
        color_type, (f"unknown colour type {color_type}", None))
    return {
        "width": int(width), "height": int(height),
        "bit_depth": int(depth),
        "color_type": name,
        "channels": channels,
        "alpha": color_type in (4, 6),
        "palette_transparency_possible": color_type == 3,
        "interlaced": bool(interlace),
        "spec_violations": [
            label for label, value in
            (("compression", compression), ("filter", filter_type))
            if value != 0
        ],
    }, None


def _read_jpeg_full(path: str):
    """Walk the JPEG marker chain to the first start-of-frame segment."""
    with open(path, "rb") as handle:
        head = handle.read(256 * 1024)
    if head[:2] != b"\xff\xd8":
        return None, "missing SOI marker"
    index = 2
    while index + 9 < len(head):
        if head[index] != 0xFF:
            index += 1
            continue
        marker = head[index + 1]
        if marker in (0x01, 0xD8, 0xD9, 0xFF) or 0xD0 <= marker <= 0xD7:
            index += 2
            continue
        if marker == 0xDD:  # DNL carries no payload
            index += 4
            continue
        segment_length = struct.unpack(">H", head[index + 2:index + 4])[0]
        if marker in (0xC4, 0xC8, 0xCC) or not (0xC0 <= marker <= 0xCF):
            index += 2 + segment_length
            continue
        precision = head[index + 4]
        height, width = struct.unpack(">HH", head[index + 5:index + 9])
        components = head[index + 9]
        return {
            "width": int(width), "height": int(height),
            "bit_depth": int(precision),
            "color_type": {1: "grayscale", 3: "YCbCr",
                           4: "CMYK"}.get(components,
                                           f"{components} components"),
            "channels": int(components),
            "alpha": False,
            "interlaced": None,
            "spec_violations": [],
        }, None
    return None, "no start-of-frame segment found in the first 256 KB"


def _read_webp_full(path: str):
    """Decode WebP canvas size from a VP8X, VP8L or lossy VP8 chunk."""
    with open(path, "rb") as handle:
        head = handle.read(64)
    if len(head) < 30 or head[:4] != b"RIFF" or head[8:12] != b"WEBP":
        return None, "missing RIFF....WEBP header"
    fourcc = head[12:16]
    if fourcc == b"VP8X":
        flags = head[20]
        return {
            "width": int.from_bytes(head[24:27], "little") + 1,
            "height": int.from_bytes(head[27:30], "little") + 1,
            "bit_depth": 8, "color_type": "sRGB",
            "channels": 4 if flags & 0x10 else 3,
            "alpha": bool(flags & 0x10), "interlaced": False,
            "variant": "extended", "spec_violations": [],
        }, None
    if fourcc == b"VP8L":
        if head[20] != 0x2F:
            return None, "VP8L chunk is missing its 0x2F signature byte"
        bits = int.from_bytes(head[21:25], "little")
        return {
            "width": (bits & 0x3FFF) + 1,
            "height": ((bits >> 14) & 0x3FFF) + 1,
            "bit_depth": 8, "color_type": "lossless RGBA",
            "channels": 4 if (bits >> 28) & 1 else 3,
            "alpha": bool((bits >> 28) & 1), "interlaced": False,
            "variant": "lossless", "spec_violations": [],
        }, None
    if fourcc == b"VP8 ":
        if head[23:26] != b"\x9d\x01\x2a":
            return None, ("VP8 chunk is not a keyframe, or the frame tag is "
                          "malformed; only keyframes carry dimensions")
        width = int.from_bytes(head[26:28], "little") & 0x3FFF
        height = int.from_bytes(head[28:30], "little") & 0x3FFF
        return {
            "width": width, "height": height, "bit_depth": 8,
            "color_type": "YCbCr 4:2:0", "channels": 3, "alpha": False,
            "interlaced": False, "variant": "lossy", "spec_violations": [],
        }, None
    return None, f"first WebP chunk is {fourcc!r}; expected VP8, VP8L or VP8X"


@mcp.tool()
def inspect_image_file(image_path: str) -> str:
    """
    Read an image's real dimensions and pixel format from its header only.

    Never decodes pixels, so it is instant and memory-flat even on a 16-bit 8K
    texture. Use it to confirm a generated texture came out the size you asked
    for, to check whether a sprite sheet really has an alpha channel before you
    rely on transparency, or to catch a file whose extension disagrees with what
    it actually is -- which is exactly the magic-number error a loader throws.

    Supports PNG, JPEG, GIF, BMP and WebP. TIFF, EXR, HDR and DDS are reported
    as unsupported rather than guessed at.
    """
    expanded_path = os.path.abspath(os.path.expanduser(image_path))
    if not os.path.isfile(expanded_path):
        return _error(f"image not found: '{expanded_path}'")

    file_size = os.path.getsize(expanded_path)
    if file_size < 30:
        return _error(f"'{expanded_path}' is only {file_size} bytes, too small "
                f"for any supported image format.")

    with open(expanded_path, "rb") as handle:
        magic = handle.read(12)

    sniffed = _sniff_image_mime(expanded_path)
    if sniffed is None:
        if magic[:4] in (b"II*\x00", b"MM\x00*"):
            return _error("TIFF is not supported by this tool. Use Pillow "
                    "(`Image.open(path).size`) via run_commands.")
        for label, prefix in (("OpenEXR", b"\x76\x2f\x31\x01"),
                              ("Radiance HDR", b"#?RADIANCE"),
                              ("DirectDraw surface (DDS)", b"DDS ")):
            if magic.startswith(prefix):
                return _error(f"{label} is not supported by this tool; it "
                        f"needs a codec rather than a header read.")
        return _error(f"unrecognised image format "
                f"(first bytes: {magic.hex()}).")

    readers = {
        "image/png": _read_png_full,
        "image/jpeg": _read_jpeg_full,
        "image/webp": _read_webp_full,
    }
    reader = readers.get(sniffed)
    if reader:
        info, err = reader(expanded_path)
        if err:
            return _error(f"{sniffed} header could not be parsed: {err}")
    elif sniffed == "image/gif":
        with open(expanded_path, "rb") as handle:
            head = handle.read(13)
        width, height = struct.unpack("<HH", head[6:10])
        info, err = {
            "width": int(width), "height": int(height), "bit_depth": None,
            "color_type": "indexed palette",
            "channels": 3 + (1 if head[10] & 0x80 else 0),
            "alpha": bool(head[10] & 0x80), "interlaced": bool(head[10] & 0x40),
            "variant": head[:6].decode("ascii"), "spec_violations": [],
        }, None
    else:  # BMP
        with open(expanded_path, "rb") as handle:
            head = handle.read(30)
        if len(head) < 30:
            return _error("BMP header is truncated.")
        width, height = struct.unpack("<ii", head[18:26])
        bpp = struct.unpack("<H", head[28:30])[0]
        info, err = {
            "width": abs(width), "height": abs(height), "bit_depth": int(bpp),
            "color_type": "uncompressed bitmap",
            "channels": max(1, bpp // 8), "alpha": bpp in (16, 32),
            "interlaced": False,
            "variant": "top-down" if height < 0 else "bottom-up",
            "spec_violations": [],
        }, None

    extension = os.path.splitext(expanded_path)[1].lower().lstrip(".")
    accepted_extensions = {
        "image/png": {"png"}, "image/jpeg": {"jpg", "jpeg"},
        "image/gif": {"gif"}, "image/webp": {"webp"}, "image/bmp": {"bmp"},
    }[sniffed]
    mismatch = extension not in accepted_extensions

    return json.dumps({
        "file": expanded_path,
        "detected_format": sniffed,
        "file_size_bytes": file_size,
        "extension_matches_content": bool(not mismatch),
        "dimensions": {"width": info["width"], "height": info["height"]},
        "megapixels": round(info["width"] * info["height"] / 1e6, 4),
        "power_of_two_dimensions": bool(
            info["width"] and info["height"]
            and not (info["width"] & (info["width"] - 1))
            and not (info["height"] & (info["height"] - 1))
        ),
        "bit_depth_per_channel": info.get("bit_depth"),
        "color_type": info["color_type"],
        "channels": info["channels"],
        "alpha_channel": bool(info["alpha"]),
        "interlaced": info.get("interlaced"),
        "variant": info.get("variant"),
        "notes": ([
            "Indexed PNG: transparency is only present if a tRNS chunk exists; "
            "this tool does not scan for it."
        ] if info.get("palette_transparency_possible") else []) + ([
            f"Extension says '.{extension}' but the content is {sniffed}. A "
            f"loader that trusts the extension will fail."
        ] if mismatch else []) + ([
            f"Non-conformant PNG fields: {', '.join(info['spec_violations'])} "
            f"must be 0 per the spec."
        ] if info.get("spec_violations") else []) or ["OK"],
    }, indent=2)


OK_RESOURCE_STATUSES = ("OK", "OK_DATA_URI", "OK_EMBEDDED", "OK_BIN_CHUNK")


def _check_gltf_resource(base_dir: str, kind: str, index: int, entry: dict,
                         is_glb: bool) -> dict:
    """Resolve one glTF buffer/image reference and report what is wrong."""
    uri = entry.get("uri")
    declared = entry.get("byteLength")
    record = {"kind": kind, "index": index, "name": entry.get("name"),
              "uri": uri, "status": "OK", "problems": []}

    if uri is None:
        if kind == "buffer" and index == 0 and is_glb:
            record["status"] = "OK_BIN_CHUNK"
            record["note"] = "data lives in this .glb's own BIN chunk"
        elif kind == "image" and entry.get("bufferView") is not None:
            record["status"] = "OK_EMBEDDED"
            record["note"] = ("image is stored in a bufferView, which needs "
                              "EXT_texture_webp / EXT_image_avif support")
        else:
            record["problems"].append(
                "no uri and no bufferView, so there is nothing to load")
        return record

    if str(uri).startswith("data:"):
        comma = uri.find(",")
        payload = uri[comma + 1:] if comma >= 0 else ""
        encoded = ";base64" in uri[:comma]
        record["status"] = "OK_DATA_URI"
        record["approx_bytes"] = len(payload) * 3 // 4 if encoded \
            else len(payload)
        record["mime_type_in_uri"] = uri[5:comma] if comma > 5 else "?"
        if isinstance(declared, int) and encoded \
                and abs(record["approx_bytes"] - declared) > 3:
            record["problems"].append(
                f"declares byteLength {declared} but the base64 payload decodes "
                f"to about {record['approx_bytes']} bytes")
        return record

    if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", str(uri)):
        record["problems"].append(
            f"absolute remote URI '{uri}'; almost no loader fetches these")
        return record

    if "\\" in str(uri):
        record["problems"].append(
            "URI contains a backslash; the spec requires forward slashes")

    target = os.path.normpath(
        os.path.join(base_dir, unquote(str(uri).replace("\\", "/"))))
    record["resolved_path"] = target
    try:
        if os.path.commonpath([base_dir, target]) != base_dir:
            record["note"] = ("resolves outside the model directory; legal, but "
                              "it breaks the moment the folder moves")
    except ValueError:
        pass  # different drive letters on Windows; nothing to compare

    if not os.path.isfile(target):
        record["status"] = "MISSING_FILE"
        record["problems"].append("resolved path does not exist")
        return record

    actual = os.path.getsize(target)
    record["actual_bytes"] = actual
    if isinstance(declared, int):
        if actual != declared:
            record["problems"].append(
                f"declares byteLength {declared} but the file is {actual} "
                f"bytes ({actual - declared:+d})")
        elif declared % 4 != 0:
            record["problems"].append(
                f"byteLength {declared} is not a multiple of 4, which the spec "
                f"requires for accessor alignment")

    expected_mime = entry.get("mimeType")
    if expected_mime:
        sniffed = _sniff_image_mime(target)
        record["sniffed_mime_type"] = sniffed or "unrecognised"
        if sniffed and sniffed != expected_mime:
            record["problems"].append(
                f"mimeType says {expected_mime} but the file's magic bytes say "
                f"{sniffed}")
    return record


@mcp.tool()
def validate_gltf_external_references(gltf_file_path: str) -> str:
    """
    Check that every buffer and image a .gltf points at actually resolves.

    A JSON .gltf keeps its vertex data and textures in sibling files, and those
    references break constantly: an asset gets moved, an exporter writes a
    Windows backslash, a .bin is left out of the archive. The engine then fails
    with a generic "failed to parse glTF", or worse, loads and renders nothing.

    For each buffer and image this resolves the URI against the model's own
    directory, compares the declared byteLength with the file that is really
    there, checks the 4-byte alignment the spec requires, and confirms the
    declared mimeType against the file's magic bytes. A .glb is checked too --
    an external URI inside one is a spec violation, since a .glb must be
    self-contained.

    References and declared sizes only. Accessor ranges, bufferView strides and
    schema validity are NOT checked; run `gltf-transform validate` for that.
    """
    expanded_path = os.path.abspath(os.path.expanduser(gltf_file_path))
    if not os.path.isfile(expanded_path):
        return _error(f"model not found: '{expanded_path}'")

    is_glb = expanded_path.lower().endswith(".glb")
    data, err = _read_gltf_json(expanded_path)
    if err:
        # The helper reports a bare message; this boundary wraps it, matching the
        # _error() calls either side of it.
        return _error(err)
    if not isinstance(data, dict):
        return _error("glTF JSON root is not an object.")

    base_dir = os.path.dirname(expanded_path)
    checked = []

    for index, buffer in enumerate(data.get("buffers") or []):
        if not isinstance(buffer, dict):
            continue
        record = _check_gltf_resource(base_dir, "buffer", index, buffer, is_glb)
        if is_glb and buffer.get("uri") \
                and not str(buffer["uri"]).startswith("data:"):
            record["problems"].append(
                "a .glb must be self-contained; an external buffer URI is a "
                "spec violation")
        checked.append(record)

    for index, image in enumerate(data.get("images") or []):
        if isinstance(image, dict):
            checked.append(
                _check_gltf_resource(base_dir, "image", index, image, is_glb))

    for record in checked:
        if record["problems"]:
            record["status"] = "BROKEN"
        else:
            record.pop("problems")

    broken = [r for r in checked if r["status"] not in OK_RESOURCE_STATUSES]

    return json.dumps({
        "model": expanded_path,
        "container": "glb" if is_glb else "gltf",
        "base_directory": base_dir,
        "resources_checked": len(checked),
        "resources_broken": len(broken),
        "valid": not broken,
        "resources": checked,
        "note": (
            "Checks that referenced files exist, are the declared size, are "
            "4-byte aligned, and match their declared mimeType. Does not "
            "validate accessor bounds or glTF schema -- use gltf-transform "
            "validate for that."
        ),
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "graphics-assets")
if __name__ == "__main__":
    mcp.run(transport="stdio")
