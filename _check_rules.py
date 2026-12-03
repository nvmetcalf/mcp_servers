"""Fail if clinerules.txt names a tool that is not registered.

This gate catches the failure mode this project had before: rules that instruct the
model to call tools which do not exist. A rules file is the highest-leverage
document in the repository and the easiest to leave behind when a tool is renamed,
because nothing executes it.

How a backticked name is judged:

  exact match on a registered tool            -> resolved
  exact match on a sanctioned non-tool name   -> ignored (native tools, params)
  near-miss of a registered tool              -> FAIL, with the suggestion
  anything else                               -> ignored

Sanctioned non-tool names are DERIVED from the registry -- every parameter name of
every tool is a legitimate thing for the rules to name in backticks -- rather than
hand-listed. A hand-listed allowlist is where a stale tool name goes to hide, and
the previous version of this gate carried ~150 entries that nobody could audit.

STATED LIMIT: a wholly invented name that is not near any real tool cannot be
caught. Response fields, parameter names and Python identifiers are backticked too,
so "is backticked" does not imply "is a tool"; the only available signal for a
fabricated name is similarity to a real one. A name invented to look nothing like a
tool passes here and must be caught by reading.

The detector runs on a synthetic typo first. A scanner that matches nothing prints a
clean rules file, which is the exact opposite of the truth.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

# Backticked single tokens. Anything with a space, dot or slash is prose, a path or
# a file name, and not a candidate tool name.
TOKEN = re.compile(r"`([a-z][a-z0-9_]{2,})`")

# Cline's own tools. They are real and callable but live in no registry.
NATIVE_TOOLS = frozenset((
    "read_files", "search_codebase", "run_commands", "editor", "fetch_web_content",
))

# Module names and response fields the rules discuss. Only needed to suppress a
# false near-miss, since an unrecognised name that resembles no tool is ignored.
# If this list ever grows past a handful of entries, check whether the name is
# really a parameter that the registry already knows about.
PROSE = frozenset((
    "guarded_get", "exec_guard", "extractall", "allow_pickle", "allow_redirects",
    "import_others_shards", "read_scope", "sync_on_read", "all_tools_reachable",
    "servers_blocked_from_importing", "all_servers_answering", "root_cause",
    "handshake_completed", "stderr_truncated", "stderr_lines_total",
    "accounting_exact", "max_columns_detected", "symbol_bindings",
    "handedness_changed", "matched_by", "matched_work", "usable_pdf_paths",
    "usable_pdf_urls", "declared_content_length", "bytes_received",
    "input_was_symmetric", "ci_small_sample_caution", "ci_method", "sd_basis",
    "recommended_test", "atlas_kind", "atlas_dtype", "space_check", "grid_match",
    "centre_voxel_label", "voxels_with_label", "atlas_axis_directions",
    "max_affine_displacement_mm", "ocr_needed", "effect_size", "caveats",
    "mcp_servers", "entry_point", "always_allow", "disabled",
))


def sanctioned(registry) -> set:
    """Native tools + every parameter name of every registered tool."""
    names = set(NATIVE_TOOLS) | set(PROSE)
    for server in (registry.get("servers") or {}).values():
        for tool in (server.get("tools") or {}).values():
            names.update((tool.get("parameters") or {}).keys())
            names.update(tool.get("required_parameters") or [])
    return names


def main() -> int:
    gate = gl.main_gate("_check_rules.py")
    gate.run_selftest(gl.selftest_near_miss)

    registry_path = _workspace.registry_path()
    if not os.path.isfile(registry_path):
        gate.abort("registry missing: %s" % gl.rel(registry_path))
    try:
        registry = gl.load_json(registry_path)
    except ValueError as exc:
        gate.abort("registry is not valid JSON: %s" % exc)

    tools = set()
    for server in (registry.get("servers") or {}).values():
        tools.update((server.get("tools") or {}).keys())
    if not tools:
        gate.abort("registry declares zero tools; refusing to certify the rules")
    allowed = sanctioned(registry)

    rules_path = _workspace.rules_path()
    if not os.path.isfile(rules_path):
        gate.abort("rules file missing: %s" % gl.rel(rules_path))
    tokens = set(TOKEN.findall(gl.read_text(rules_path)))
    if not tokens:
        gate.abort("no backticked identifiers found in clinerules.txt; the "
                   "detector matched nothing, so a clean result would be meaningless")

    resolved = set()
    for token in sorted(tokens):
        if token in tools:
            resolved.add(token)
        elif token in allowed:
            continue
        else:
            suggestion = gl.near_miss(token, tools)
            if suggestion:
                gate.fail("clinerules.txt names `%s`, which is not registered; "
                          "closest real tool is `%s`" % (token, suggestion))

    gate.summary("every tool named in clinerules.txt exists (%d tool names in the "
                 "registry, %d backticked identifiers resolved)"
                 % (len(tools), len(resolved)))
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())
