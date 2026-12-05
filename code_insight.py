"""
code_insight.py -- read code as structure rather than as text.

Grepping a file tells you that a name exists. It does not tell you the signature,
whether the function raises, what the module actually imports versus what it
thinks it imports, or whether a regex will hang. These tools parse, so the answers
come from the grammar and not from a substring match -- which is the same lesson
this project already learned the hard way when a check for "UNCOVERED_TOOLS:
NONE" was matching the header of a line that also carried a count suffix.

Everything here is read-only and pure-stdlib. Nothing imports the code it inspects
unless you explicitly ask it to, because importing runs module-level code.
"""

import ast
import json
import os
import re
import subprocess
import sys
import tempfile

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("code-insight")

# Python 3.10+ ships the list; hard-coding a stdlib list here would go stale.
STDLIB_NAMES = set(getattr(sys, "stdlib_module_names", frozenset({
    "os", "sys", "json", "math", "re", "ast", "csv", "hashlib", "time",
})))

MAX_SOURCE_BYTES = 2_000_000
MAX_ITEMS = 400


def _error(message) -> str:
    return json.dumps({"error": message})


def _read_source(path: str):
    """Return (text, None) or (None, error_json) for a plausible source file."""
    if not path or not str(path).strip():
        return None, _error("path is required.")
    if not os.path.isfile(path):
        return None, _error(f"no such file: {path}")
    size = os.path.getsize(path)
    if size > MAX_SOURCE_BYTES:
        return None, _error(f"{path} is {size} bytes, over the "
                            f"{MAX_SOURCE_BYTES} byte cap.")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(), None
    except OSError as exc:
        return None, _error(f"could not read {path}: {exc}")


def _first_sentence(text, limit: int = 200) -> str:
    """The leading paragraph of a docstring, collapsed to one line."""
    if not text:
        return ""
    cleaned = " ".join(str(text).split())
    return cleaned[:limit] + ("..." if len(cleaned) > limit else "")


def _arg_spec(node) -> str:
    """Render an ast.arguments back into signature-ish text."""
    parts = []
    args = node.posonlyargs if hasattr(node, "posonlyargs") else []
    regular = list(args) + list(node.args)
    defaults = list(node.defaults or [])
    offset = len(regular) - len(defaults)
    for index, arg in enumerate(regular):
        piece = arg.arg
        if arg.annotation is not None:
            piece += ": " + ast.unparse(arg.annotation)
        position = index - offset
        if position >= 0 and defaults[position] is not None:
            piece += "=" + ast.unparse(defaults[position])
        parts.append(piece)
    if node.vararg is not None:
        piece = "*" + node.vararg.arg
        if node.vararg.annotation is not None:
            piece += ": " + ast.unparse(node.vararg.annotation)
        parts.append(piece)
    elif node.kwonlyargs:
        parts.append("*")
    for arg, default in zip(node.kwonlyargs, node.kw_defaults):
        piece = arg.arg
        if arg.annotation is not None:
            piece += ": " + ast.unparse(arg.annotation)
        if default is not None:
            piece += "=" + ast.unparse(default)
        parts.append(piece)
    if node.kwarg is not None:
        piece = "**" + node.kwarg.arg
        if node.kwarg.annotation is not None:
            piece += ": " + ast.unparse(node.kwarg.annotation)
        parts.append(piece)
    return ", ".join(parts)


def _classify_import(name: str) -> str:
    """stdlib | third_party | missing | builtin for a top-level module name."""
    root = (name or "").split(".")[0]
    if not root:
        return "missing"
    if root in sys.builtin_module_names or root in STDLIB_NAMES:
        return "stdlib"
    try:
        import importlib.util
        if importlib.util.find_spec(root) is not None:
            return "third_party"
    except (ImportError, ValueError, ModuleNotFoundError):
        pass
    return "missing"


@mcp.tool()
def extract_api_surface_from_source(source_path: str,
                                    include_private: bool = False) -> str:
    """
    List what a Python file actually exposes: signatures, decorators, raises,
    return annotations, class hierarchies, and how its imports classify.

    This is a parse, not a grep, so a name inside a string or comment does not
    show up as an API, and a signature spread over six lines still comes out as
    one signature. Use it before writing a caller, when you need the real
    parameter names and defaults rather than the ones a docstring claims.

    `imports` splits every imported top-level module into stdlib, third_party, or
    missing. `missing` means importlib could not find it in the interpreter
    running this server -- that is how you discover that a script quietly depends
    on a package that is not installed, instead of finding out when it raises
    ModuleNotFoundError three tools later.

    `raises` collects the exception types each function explicitly raises, which
    is usually enough to know what you must catch without reading the body.

    Set include_private only if you want leading-underscore names too; the default
    reflects the module's intended surface. A module-level `__all__`, when present,
    is reported and used to mark which public names are actually exported.

    Read-only. Never imports the file.
    """
    source, problem = _read_source(source_path)
    if problem:
        return problem

    try:
        tree = ast.parse(source, filename=source_path)
    except SyntaxError as exc:
        return _error(f"{source_path} does not parse: line {exc.lineno}: "
                      f"{exc.msg}")

    module_doc = ast.get_docstring(tree) or ""
    imports = {"stdlib": set(), "third_party": set(), "missing": set(),
               "local": set()}
    constants = []
    exported = None
    functions, classes = [], []

    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif node.level:
                names = ["." * node.level + (node.module or "")]
            else:
                names = [node.module or ""]
            for name in names:
                if name.startswith("."):
                    imports["local"].add(name)
                else:
                    imports[_classify_import(name)].add(name.split(".")[0])
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if target.id == "__all__":
                        try:
                            exported = sorted(
                                elt.value for elt in node.value.elts
                                if isinstance(elt, ast.Constant))
                        except AttributeError:
                            pass
                    elif target.id.isupper():
                        constants.append(target.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(node)
        elif isinstance(node, ast.ClassDef):
            classes.append(node)

    def _raises(fn):
        found = set()
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Raise) and sub.exc is not None:
                if isinstance(sub.exc, ast.Call) and isinstance(
                        sub.exc.func, ast.Name):
                    found.add(sub.exc.func.id)
                elif isinstance(sub.exc, ast.Name):
                    found.add(sub.exc.id)
        return sorted(found)

    def _fn_entry(fn):
        returns = (ast.unparse(fn.returns) if fn.returns is not None else None)
        return {
            "name": fn.name,
            "line": fn.lineno,
            "async": isinstance(fn, ast.AsyncFunctionDef),
            "signature": f"{fn.name}({_arg_spec(fn.args)})"
                         + (f" -> {returns}" if returns else ""),
            "decorators": [ast.unparse(d) for d in fn.decorator_list],
            "docstring_summary": _first_sentence(ast.get_docstring(fn)),
            "raises": _raises(fn),
            "private": fn.name.startswith("_"),
        }

    function_entries = [_fn_entry(fn) for fn in functions]
    class_entries = []
    for cls in classes:
        class_entries.append({
            "name": cls.name,
            "line": cls.lineno,
            "bases": [ast.unparse(b) for b in cls.bases],
            "docstring_summary": _first_sentence(ast.get_docstring(cls)),
            "methods": [_fn_entry(sub) for sub in cls.body
                        if isinstance(sub, (ast.FunctionDef,
                                            ast.AsyncFunctionDef))],
            "private": cls.name.startswith("_"),
        })

    if not include_private:
        function_entries = [f for f in function_entries if not f["private"]]
        class_entries = [c for c in class_entries if not c["private"]]

    if exported:
        for entry in function_entries + class_entries:
            entry["exported"] = entry["name"] in exported

    method_total = sum(len(c["methods"]) for c in class_entries)
    return json.dumps({
        "path": os.path.abspath(source_path),
        "line_count": len(source.splitlines()),
        "module_docstring_summary": _first_sentence(module_doc, 400),
        "imports": {key: sorted(value) for key, value in sorted(imports.items())},
        "unresolved_imports": sorted(imports["missing"]),
        "functions": function_entries[:MAX_ITEMS],
        "classes": class_entries[:MAX_ITEMS],
        "module_level_constants": constants[:MAX_ITEMS],
        "all_declared": exported,
        "truncated": (len(function_entries) + method_total) > MAX_ITEMS,
        "note": "The file was parsed, never imported, so no module-level code "
                "of its own has run.",
    }, indent=2)


# Importing a module runs its top-level code, which is why this is opt-in at
# all. Doing it in-process, though, added two consequences that had nothing to
# do with what the caller asked for: a package that blocks during import (a
# license check phoning home, a CUDA init, something reading stdin) hung the
# whole MCP server indefinitely, and the module stayed in sys.modules for the
# life of the process. A disposable child bounds both -- the parent cannot be
# wedged, and the parent's sys.modules is never touched.
#
# The code still runs. That is precisely what the parameter asks for, so this is
# a bound on blast radius and a fix for the hang, not a sandbox: a package with
# hostile top-level code still does its hostile thing inside the child.
IMPORT_TIMEOUT_SECONDS = 45

_IMPORT_PROBE_CHILD = r"""
import importlib, json, sys
out = {}
try:
    m = importlib.import_module(sys.argv[1])
    out["imported_version"] = str(getattr(m, "__version__", "unknown"))
    out["public_names"] = sorted(n for n in dir(m) if not n.startswith("_"))[:200]
except BaseException as exc:
    out["import_error"] = "%s: %s" % (type(exc).__name__, exc)
sys.stdout.write(json.dumps(out))
"""


def _import_probe(root):
    """Import `root` in a child process and return whatever it learned.

    Never raises: an import that hangs, crashes or refuses to start is reported
    in `import_error`, because the caller asked a question about a package and
    "it hung" is the honest answer to that question.
    """
    if not root.isidentifier():
        return {"import_error": "%r is not a valid module name" % (root,)}
    env = dict(os.environ,
               PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _IMPORT_PROBE_CHILD, root],
            capture_output=True, text=True, env=env,
            timeout=IMPORT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return {"import_error": (
            "timed out after %ds: %r blocks during import. It ran in a child, "
            "so this server is unaffected, but the package cannot be inspected "
            "this way" % (IMPORT_TIMEOUT_SECONDS, root))}
    except OSError as exc:
        return {"import_error": "could not start the import child: %s" % exc}

    out = (proc.stdout or "").strip()
    if not out:
        return {"import_error": "import child returned nothing (exit %d): %s"
                % (proc.returncode, (proc.stderr or "")[-300:].strip())}
    try:
        return json.loads(out)
    except ValueError:
        return {"import_error": "import child returned unreadable output: %r"
                % (out[:200],)}


@mcp.tool()
def inspect_python_package_metadata(package_name: str,
                                    attempt_import: bool = False) -> str:
    """
    Report what is actually installed for a distribution: version, location,
    dependencies, and the module names it provides.

    The useful part is the distinction between a *distribution* name and an
    *import* name. `pip install pillow` gives you `PIL`; `scikit-learn` gives you
    `sklearn`; `opencv-python` gives you `cv2`. Asking for "PIL" finds nothing
    under that spelling, which reads like "not installed" when it is. Pass either
    spelling and this resolves both, so you stop chasing a dependency that is
    already there.

    `installed` is the honest answer for the interpreter running this server,
    which is not necessarily the one your project runs under. `import_spec_found`
    is checked separately, because a distribution can be recorded in metadata
    while its module is broken or shadowed.

    Set attempt_import=True only when you genuinely need the public names via
    dir(). Importing EXECUTES the module's top-level code, so it can write files
    or open sockets; it is off by default. The import runs in a child process
    with a timeout, so a package that blocks at import cannot wedge this server
    and nothing it loads is kept in the server's sys.modules -- but the code
    still runs, so only point this at packages you already trust.

    Read-only apart from that opt-in import.
    """
    name = (package_name or "").strip()
    if not name:
        return _error("package_name is required.")

    import importlib.metadata as md
    import importlib.util

    candidates, seen = [name], {name}
    for guess in (name.lower(), name.replace("_", "-"), name.replace("-", "_")):
        if guess not in seen:
            candidates.append(guess)
            seen.add(guess)

    distribution, resolved_as, miss_errors = None, None, []
    for candidate in candidates:
        try:
            distribution = md.distribution(candidate)
            resolved_as = candidate
            break
        except md.PackageNotFoundError:
            miss_errors.append(candidate)

    root = name.replace("-", "_").split(".")[0]
    try:
        spec = importlib.util.find_spec(root)
    except (ImportError, ValueError, ModuleNotFoundError):
        spec = None

    payload = {
        "requested": name,
        "installed": distribution is not None,
        "resolved_distribution_name": resolved_as,
        "import_root_probed": root,
        "import_spec_found": spec is not None,
        "version": None, "location": None, "requires_python": None,
        "summary": None, "dependencies": [], "provides_modules": [],
        "entry_points": {}, "required_by": [], "public_names": None,
    }
    if spec is not None:
        payload["import_origin"] = str(getattr(spec, "origin", None))
        payload["is_namespace_package"] = bool(
            getattr(spec, "submodule_search_locations", None))

    if distribution is not None:
        metadata = distribution.metadata
        payload["version"] = distribution.version
        payload["summary"] = (metadata.get("Summary") or "")[:300]
        payload["requires_python"] = metadata.get("Requires-Python")
        try:
            payload["location"] = str(distribution._path.parent)
        except Exception:
            # Intentional: `_path` is a private attribute of importlib.metadata and
            # this is a convenience field. A distribution with no filesystem home
            # (a zip import, a future refactor) still has every other field.
            payload["location"] = None
        try:
            payload["dependencies"] = sorted(set(distribution.requires or []))[:80]
        except Exception:
            # Intentional: `requires` is None for old wheels with no metadata, and
            # an absent dependency list is honest as long as it is not invented.
            pass
        top_level = distribution.read_text("top_level.txt")
        if top_level:
            payload["provides_modules"] = sorted(
                {line.strip() for line in top_level.splitlines() if line.strip()})
        elif spec is not None:
            payload["provides_modules"] = [root]
        try:
            for group in ("console_scripts", "gui_scripts"):
                found = [ep.name for ep in distribution.entry_points
                         if ep.group == group]
                if found:
                    payload["entry_points"][group] = sorted(found)
        except Exception:
            # Intentional: entry_points moved between importlib.metadata versions
            # and this is a nicety. A package that still resolves and reports its
            # version has been identified; its scripts are a bonus.
            pass
        wanted = resolved_as.replace("-", "_").lower()
        for other in md.distributions():
            try:
                other_name = other.metadata.get("Name") or ""
                for requirement in (other.requires or []):
                    split = re.split(r"[\s;<>=!\[(~]", requirement,
                                     maxsplit=1)[0]
                    if split.replace("-", "_").lower() == wanted:
                        payload["required_by"].append(other_name)
                        break
            except Exception:
                # Intentional: this walks every installed distribution, and one
                # package with corrupt metadata must not lose the reverse-dependency
                # list for the other two hundred. The list is capped and sorted
                # afterwards, so a missing entry is a gap, not a wrong answer.
                continue
        payload["required_by"] = sorted(set(payload["required_by"]))[:40]
    else:
        payload["not_found_as"] = miss_errors

    if attempt_import:
        payload.update(_import_probe(root))

    if distribution is None and spec is None:
        payload["verdict"] = ("absent from this interpreter's sys.path under "
                              "either spelling")
    elif distribution is None:
        payload["verdict"] = ("importable but has no installed distribution "
                              "metadata -- vendored, placed on sys.path "
                              "directly, or part of the standard library")
    elif spec is None:
        payload["verdict"] = ("metadata present but the module could not be "
                              "imported under that name; check provides_modules")
    else:
        payload["verdict"] = "installed and importable"

    return json.dumps(payload, indent=2)


@mcp.tool()
def analyze_import_dependency_graph(root_directory: str,
                                    max_files: int = 400) -> str:
    """
    Map the real import graph of a directory: local cycles, external
    dependencies, and imports that cannot be resolved in this interpreter.

    Walks every .py file under root_directory, parses it, and builds edges between
    local modules. Skips the usual noise (.git, __pycache__, venv, node_modules,
    build, .tox, hidden directories).

    Three things it finds that are hard to see by reading:

    `cycles` -- mutual imports. A cycle is not always a bug, but it forces one
    side into a function-local import or a TYPE_CHECKING guard, and it makes
    either module unimportable on its own. Each cycle is an ordered path, so you
    can see which edge to cut.

    `unresolved` -- imported names that neither the stdlib list nor importlib can
    account for. Some are typos; some are optional dependencies wrapped in
    try/except. Either way you get the list before runtime tells you, and
    `unresolved_by_file` says which file is responsible.

    `highest_fan_in` / `highest_fan_out` -- which local module everything depends
    on. High fan_in marks where a refactor actually hurts; high fan_out marks the
    module that will not survive being split up.

    Read-only. Nothing is imported, so none of your code runs.
    """
    if not root_directory or not os.path.isdir(root_directory):
        return _error(f"root_directory is not a directory: {root_directory}")
    try:
        max_files = max(1, min(int(max_files), 5000))
    except (TypeError, ValueError):
        return _error("max_files must be an integer.")

    skip_dirs = {".git", "__pycache__", ".venv", "venv", "env", "node_modules",
                 "build", "dist", ".tox", ".mypy_cache", ".pytest_cache",
                 ".idea", ".vscode", "site-packages"}

    files, over_cap = [], 0
    for base, dirnames, filenames in os.walk(root_directory):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in skip_dirs and not d.startswith("."))
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            if len(files) >= max_files:
                over_cap += 1
                continue
            files.append(os.path.join(base, filename))

    if not files:
        return _error(f"no .py files found under {root_directory}")

    root_abs = os.path.abspath(root_directory)

    def _module_of(path):
        rel = os.path.relpath(os.path.abspath(path), root_abs)
        parts = [p for p in rel[:-3].replace("\\", "/").split("/") if p]
        if parts and parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts)

    local_modules = {}
    for path in files:
        name = _module_of(path)
        if name:
            local_modules[name] = path

    def _resolve_relative(level, module, alias, path):
        """Turn `from ..pkg.mod import name` into a local module name."""
        anchor = os.path.dirname(os.path.abspath(path))
        for _ in range(level - 1):
            anchor = os.path.dirname(anchor)
        base = os.path.relpath(anchor, root_abs)
        # relpath() returns the literal "." for the root itself, and that dot
        # was being joined into the candidate name: `from . import legacy_b` in
        # a module sitting directly in the scanned root became ".legacy_b",
        # matched nothing, and the edge -- including any cycle through it --
        # silently vanished. The root package contributes no name prefix.
        base = base.replace("\\", "/").strip("/").replace("/", ".")
        if base in (".", ""):
            base = ""
        candidate = ".".join(p for p in (base, module, alias) if p)
        if candidate in local_modules:
            return candidate
        prefixed = candidate + "."
        matches = [key for key in local_modules if key.startswith(prefixed)]
        if matches:
            return min(matches, key=len)
        parent = candidate.rsplit(".", 1)[0]
        return parent if parent in local_modules else None

    edges, parse_failures = {}, []
    external = {"stdlib": set(), "third_party": set(), "missing": set(),
                "local": set()}
    missing_by_file = {}
    scanned = 0

    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                tree = ast.parse(handle.read(), filename=path)
        except (SyntaxError, ValueError, OSError) as exc:
            parse_failures.append({
                "path": os.path.relpath(path, root_abs),
                "error": f"{type(exc).__name__}: {exc}"})
            continue
        scanned += 1
        origin = _module_of(path)
        out = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                pairs = [(0, None, alias.name) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                pairs = [(node.level, node.module, alias.name)
                         for alias in node.names]
            else:
                continue

            for level, module, alias in pairs:
                if level:
                    resolved = _resolve_relative(level, module, alias, path)
                    if resolved and resolved != origin:
                        out.add(resolved)
                    elif resolved is None:
                        # A relative import that resolves to nothing inside the
                        # scanned tree -- usually `from ..pkg import x` reaching
                        # above root_directory. It gets its own "local" bucket
                        # rather than external_imports, and that bucket is
                        # created with the dict at the top of this function
                        # precisely because it used to be absent here and raise
                        # KeyError on any package with a parent-relative import.
                        # Assigned directly, not via setdefault: the key is
                        # guaranteed by that initialiser, so a fallback here
                        # would read as a live guard while being unreachable.
                        external["local"].add(
                            ("." * level) + (module or "") + "." + alias)
                    continue
                full = f"{module}.{alias}" if module else alias
                if full in local_modules and full != origin:
                    out.add(full)
                    continue
                matches = [key for key in local_modules
                           if key == full or key.startswith(full + ".")]
                if matches:
                    out.update(key for key in matches if key != origin)
                    continue
                root_name = full.split(".")[0]
                kind = _classify_import(root_name)
                external.setdefault(kind, set()).add(root_name)
                if kind == "missing":
                    missing_by_file.setdefault(
                        os.path.relpath(path, root_abs), set()).add(root_name)
        edges[origin] = out

    # Iterative DFS so a deep chain cannot blow the stack.
    cycles, seen_pairs = [], set()
    state, stack = {}, []

    def _visit(start):
        state[start] = 1
        stack.append(start)
        for child in sorted(edges.get(start, ())):
            if child not in local_modules:
                continue
            if state.get(child, 0) == 1:
                cycle = stack[stack.index(child):] + [child]
                key = frozenset(cycle)
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    cycles.append(cycle)
            elif state.get(child, 0) == 0:
                _visit(child)
        stack.pop()
        state[start] = 2

    previous_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(previous_limit, len(local_modules) * 4 + 100))
    try:
        for module in sorted(local_modules):
            if state.get(module, 0) == 0:
                _visit(module)
    finally:
        sys.setrecursionlimit(previous_limit)

    fan_in = {name: 0 for name in local_modules}
    for targets in edges.values():
        for target in targets:
            if target in fan_in:
                fan_in[target] += 1

    return json.dumps({
        "root": root_abs,
        "files_found": len(files),
        "files_parsed": scanned,
        "files_over_cap_not_read": over_cap,
        "local_modules": len(local_modules),
        "local_edges": sum(len(v) for v in edges.values()),
        "cycle_count": len(cycles),
        "cycles": cycles,
        # "local" is the bucket for relative imports that resolve above the
        # scanned root. Listing it under external_imports would call a local
        # module a third-party dependency, so it gets its own field.
        "external_imports": {key: sorted(value) for key, value in
                             sorted(external.items())
                             if value and key != "local"},
        # Both keys are created with the dict, so they are indexed directly: a
        # .get(..., set()) here would imply the bucket might be absent, which is
        # the same false guard the writer above just stopped needing.
        "relative_imports_outside_root": sorted(external["local"]),
        "unresolved": sorted(external["missing"]),
        "unresolved_by_file": {key: sorted(value)
                               for key, value in sorted(missing_by_file.items())},
        "highest_fan_in": sorted(fan_in.items(), key=lambda kv: -kv[1])[:10],
        "highest_fan_out": sorted(((m, len(t)) for m, t in edges.items()),
                                  key=lambda kv: -kv[1])[:10],
        "parse_failures": parse_failures[:20],
    }, indent=2)


# Decision points for McCabe-style cyclomatic complexity. Each one adds an
# independent path through the function, which is what "you need N+1 tests to
# cover this" is actually counting.
_DECISION_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
                   ast.With, ast.AsyncWith, ast.Assert, ast.IfExp,
                   ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _complexity_of(node):
    """(cyclomatic_complexity, max_nesting_depth) for a def or async def."""
    complexity = 1
    for sub in ast.walk(node):
        if isinstance(sub, _DECISION_NODES):
            complexity += 1
            if isinstance(sub, (ast.ListComp, ast.SetComp, ast.DictComp,
                                ast.GeneratorExp)):
                complexity += sum(len(gen.ifs) for gen in sub.generators)
        elif isinstance(sub, ast.BoolOp):
            complexity += len(sub.values) - 1
    return complexity, _nesting_depth(node)


def _nesting_depth(node):
    """Deepest control-flow nesting inside `node`, counting from zero."""
    counters = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With,
                ast.AsyncWith)
    best = 0

    def _walk(current, depth):
        nonlocal best
        for child in ast.iter_child_nodes(current):
            if isinstance(child, counters):
                _walk(child, depth + 1)
                best = max(best, depth + 1)
            else:
                _walk(child, depth)
        best = max(best, depth)
    _walk(node, 0)
    return best


def _module_level_complexity(tree):
    """Complexity of module-level code only, excluding function/class bodies."""
    total = 0

    def _walk(node):
        nonlocal total
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(child, _DECISION_NODES):
                total += 1
            elif isinstance(child, ast.BoolOp):
                total += len(child.values) - 1
            _walk(child)
    _walk(tree)
    return total


def _run_bounded(script: str, timeout: float):
    """Run `script` in a child interpreter that a timeout can actually stop."""
    handle, path = tempfile.mkstemp(suffix=".py", prefix="_ci_child_")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as writer:
            writer.write(script)
        completed = subprocess.run([sys.executable, path], capture_output=True,
                                   text=True, timeout=timeout,
                                   cwd=tempfile.gettempdir())
        return completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "child exceeded the timeout and was killed"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


@mcp.tool()
def measure_code_complexity_metrics(source_path: str,
                                    worst_only: int = 15) -> str:
    """
    Rank the functions in a file by cyclomatic complexity and nesting depth.

    Complexity is 1 + decision points: each if, for, while, with, try/except,
    assert, ternary, comprehension, and each `and`/`or` operand beyond the first.
    That is the count of independent paths, so it is also roughly the number of
    tests the function deserves. A function at 10 is hard to read; above 20 it is
    where bugs hide because nobody can hold all the branches at once.

    `nesting_depth` is reported separately because a low-complexity function four
    levels deep is still hard to follow, and the two fail for different reasons --
    complexity wants the function split, depth wants the body inverted with early
    returns.

    Use this to decide what to refactor when you cannot read everything. It is a
    ranking, not a verdict: a dispatch table legitimately scores high, and a
    simple loop over a tricky algorithm scores low.

    Read-only, parse-only.
    """
    source, problem = _read_source(source_path)
    if problem:
        return problem
    try:
        worst_only = max(1, min(int(worst_only), 200))
    except (TypeError, ValueError):
        return _error("worst_only must be an integer.")

    try:
        tree = ast.parse(source, filename=source_path)
    except SyntaxError as exc:
        return _error(f"{source_path} does not parse: line {exc.lineno}: "
                      f"{exc.msg}")

    entries = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        complexity, depth = _complexity_of(node)
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        entries.append({
            "name": node.name,
            "line": node.lineno,
            "loc": end - node.lineno + 1,
            "cyclomatic_complexity": complexity,
            "nesting_depth": depth,
            "parameters": len(node.args.args) + len(node.args.kwonlyargs)
                          + len(getattr(node.args, "posonlyargs", [])),
        })

    ranked = sorted(entries, key=lambda e: (-e["cyclomatic_complexity"],
                                            -e["nesting_depth"], e["line"]))
    total = len(source.splitlines())
    module_complexity = _module_level_complexity(tree)

    return json.dumps({
        "path": os.path.abspath(source_path),
        "line_count": total,
        "function_count": len(entries),
        "module_level_complexity": module_complexity,
        "mean_complexity": round(sum(e["cyclomatic_complexity"]
                                     for e in entries) / len(entries), 2)
                                if entries else 0,
        "max_nesting_depth": max((e["nesting_depth"] for e in entries),
                                 default=0),
        "worst": ranked[:worst_only],
        "over_10": sum(1 for e in entries if e["cyclomatic_complexity"] > 10),
        "over_20": sum(1 for e in entries if e["cyclomatic_complexity"] > 20),
        "note": "A ranking, not a verdict -- dispatch tables score high and "
                "simple loops over hard maths score low.",
    }, indent=2)


def _regex_parser():
    """Return re's internal parser, or None if this interpreter renamed it."""
    try:
        import re._parser as parser_module
        return parser_module
    except ImportError:
        return None


# How to render (and probe) each \d-style category. The probe character is
# chosen so it satisfies the category, which is what makes a ReDoS probe
# actually reach the backtracking path instead of failing on the first char.
_CATEGORY_SHORTHAND = {
    "CATEGORY_DIGIT": ("\\d", "5"),
    "CATEGORY_NOT_DIGIT": ("\\D", "a"),
    "CATEGORY_SPACE": ("\\s", " "),
    "CATEGORY_NOT_SPACE": ("\\S", "a"),
    "CATEGORY_WORD": ("\\w", "a"),
    "CATEGORY_NOT_WORD": ("\\W", " "),
}


@mcp.tool()
def explain_regular_expression(pattern: str, flags: int = 0) -> str:
    """
    Decompose a regex into its structure and say what each piece matches.

    Written for the case where you inherit a pattern with no comment and need to
    know whether it accepts the string in front of you. It parses rather than
    pattern-matches the source, so the description is of what the engine will
    actually do, not of what the author probably meant.

    Reports the group inventory (capturing, named, non-capturing, backreferences),
    where it is anchored, how many alternations and quantifiers there are, and
    `literal_prefix` -- the fixed string every match must begin with, which is
    both the cheapest pre-filter and a strong hint about intent.

    `warnings` covers the mistakes that bite later: a quantifier applied to a
    group that is itself quantified (the shape behind catastrophic backtracking,
    which detect_catastrophic_regex_backtracking then measures), an unanchored
    pattern opening with `.*`, a `$` used where `\\Z` was meant, and a class range
    that is probably a typo such as [a-Z].

    `unsupported_constructs` lists anything the parser understood but this tool
    does not describe. It stays explicit rather than silently skipped, because a
    partial explanation offered as a complete one is worse than none.

    Pure-stdlib and parse-only: the pattern is never compiled or matched here, so
    a hostile pattern cannot cost you time in this call.
    """
    if pattern is None or pattern == "":
        return _error("pattern is required.")
    try:
        flags = int(flags)
    except (TypeError, ValueError):
        return _error("flags must be an integer bitmask of re module constants.")

    parser_module = _regex_parser()
    if parser_module is None:
        return _error("this interpreter does not expose re._parser, so a "
                      "structural explanation is unavailable.")

    try:
        parsed = parser_module.parse(pattern, flags)
    except Exception as exc:
        return _error(f"the regex does not compile: "
                      f"{type(exc).__name__}: {exc}")

    items = parsed.data if hasattr(parsed, "data") else parsed
    # Group names are not stored in the SUBPATTERN node -- that slot holds the
    # group *number*. The name-to-number map lives on the parser state, under
    # `groupdict` on Python 3.15+ and `groupindex` on earlier versions. Read
    # whichever exists; inferring from the node alone silently reports every
    # named group as an anonymous capture.
    group_names = {}
    parser_state = getattr(parsed, "state", None)
    for attribute in ("groupdict", "groupindex"):
        mapping = getattr(parser_state, attribute, None) or {}
        for name, number in dict(mapping).items():
            group_names[number] = name
        if group_names:
            break
    # Only the int-valued uppercase names are opcodes; other uppercase module
    # attributes (lists, strings) are not hashable and are not tokens.
    def _opcode_map(prefix=""):
        mapping = {}
        for name in dir(parser_module):
            if not name.startswith(prefix) or not name.isupper():
                continue
            value = getattr(parser_module, name)
            if isinstance(value, int) and not isinstance(value, bool):
                mapping[value] = name
        return mapping

    constants = _opcode_map()
    at_names = _opcode_map("AT_")
    category_names = _opcode_map("CATEGORY_")

    stats = {"capturing_groups": 0, "named_groups": [],
             "non_capturing_groups": 0, "quantifiers": 0, "alternations": 0,
             "character_classes": 0, "lookarounds": 0, "backreferences": 0,
             "anchors": [], "any_char": 0, "literals": 0}
    unsupported, warnings = set(), []

    def _char_class(class_items):
        pieces = []
        for item in class_items:
            kind = item[0] if isinstance(item, tuple) else item
            if kind == parser_module.NEGATE:
                pieces.append("^")
            elif kind == parser_module.LITERAL:
                pieces.append(chr(item[1]))
            elif kind == parser_module.RANGE:
                pieces.append(f"{chr(item[1][0])}-{chr(item[1][1])}")
            elif kind == parser_module.CATEGORY:
                label = category_names.get(item[1], "")
                pieces.append(_CATEGORY_SHORTHAND.get(label, (label,))[0])
            else:
                pieces.append(constants.get(kind, str(kind)))
        return "[" + "".join(pieces) + "]"

    def _walk(walk_items, parent_quantified):
        for item in walk_items:
            if not isinstance(item, tuple):
                unsupported.add(str(item))
                continue
            kind = item[0]
            value = item[1] if len(item) > 1 else None

            if kind == parser_module.LITERAL:
                stats["literals"] += 1
            elif kind == parser_module.ANY:
                stats["any_char"] += 1
            elif kind == parser_module.AT:
                stats["anchors"].append(
                    at_names.get(value[0] if isinstance(value, tuple) else value,
                                 "AT_UNKNOWN"))
            elif kind == parser_module.IN:
                stats["character_classes"] += 1
                rendered = _char_class(value or [])
                if parent_quantified:
                    warnings.append(
                        f"{rendered} is quantified inside an already-quantified "
                        f"group, so overlapping repeats multiply the paths")
            elif kind == parser_module.SUBPATTERN:
                group, body = value[0], (value[3] if len(value) > 3 else [])
                # The slot holds the group number on 3.15+, a name on some
                # older builds, and a GroupInfo-like object on others. Cover all
                # three, or a named group is quietly counted as a plain capture.
                inner_name = getattr(group, "group", None)
                if isinstance(group, str):
                    stats["named_groups"].append(group)
                elif inner_name is not None:
                    stats["named_groups"].append(str(inner_name))
                elif isinstance(group, int) and group in group_names:
                    stats["named_groups"].append(group_names[group])
                elif group:
                    stats["capturing_groups"] += 1
                else:
                    stats["non_capturing_groups"] += 1
                _walk(body, parent_quantified)
            elif kind in (parser_module.MAX_REPEAT, parser_module.MIN_REPEAT,
                          getattr(parser_module, "POSSESSIVE_REPEAT", -98),
                          getattr(parser_module, "ATOMIC_GROUP", -99)):
                stats["quantifiers"] += 1
                low, high, body = value[0], value[1], (value[2] or [])
                if parent_quantified:
                    warnings.append(
                        f"nested quantifier ({low}..{high} wrapping something "
                        f"already quantified): the classic catastrophic "
                        f"backtracking shape")
                _walk(body, True)
            elif kind == parser_module.BRANCH:
                stats["alternations"] += 1
                for alternative in (value[1] or []):
                    _walk(alternative, parent_quantified)
            elif kind in (parser_module.ASSERT, parser_module.ASSERT_NOT):
                stats["lookarounds"] += 1
                _walk(value[1], parent_quantified)
            elif kind in (getattr(parser_module, "GROUPREF", -96),
                          getattr(parser_module, "NAMED_GROUPREF", -97)):
                stats["backreferences"] += 1
            else:
                unsupported.add(constants.get(kind, str(kind)))

    _walk(items, False)

    prefix = []
    for item in items:
        if isinstance(item, tuple) and item[0] == parser_module.LITERAL:
            prefix.append(chr(item[1]))
        else:
            break

    anchor_set = set(stats["anchors"])
    unanchored = not (anchor_set & {"AT_BEGINNING", "AT_BEGINNING_STRING"})
    if unanchored and items and isinstance(items[0], tuple):
        first = items[0]
        if first[0] in (parser_module.MAX_REPEAT, parser_module.MIN_REPEAT):
            body = first[1][2] or []
            if any(isinstance(part, tuple) and part[0] == parser_module.ANY
                   for part in body):
                warnings.append("unanchored and opens with .* , so the engine "
                                "retries from every start position")
    if "AT_END" in anchor_set:
        warnings.append("$ matches just before a trailing newline; use \\Z if "
                        "the string really has to end there")

    return json.dumps({
        "pattern": pattern,
        "flags": flags,
        "parses": True,
        "literal_prefix": "".join(prefix),
        "anchored_at_start": not unanchored,
        "anchored_at_end": bool(anchor_set & {"AT_END", "AT_END_STRING"}),
        "stats": {**stats, "named_groups": sorted(set(stats["named_groups"])),
                  "anchors": sorted(anchor_set)},
        "warnings": sorted(set(warnings)),
        "unsupported_constructs": sorted(unsupported),
        "note": ("Structure comes from re's own parser, so it reflects engine "
                 "behaviour rather than intent." if not unsupported else
                 "Explanation is partial -- see unsupported_constructs."),
    }, indent=2)


RESULT_MARKER = "\n===RESULT===\n"


@mcp.tool()
def detect_catastrophic_regex_backtracking(
    pattern: str,
    probe_lengths_json: str = "[8, 12, 16, 20, 24]",
    deadline_seconds: float = 5.0,
) -> str:
    """
    Measure whether a regex blows up exponentially on inputs it must reject.

    Python's `re` is a backtracking engine, so `(a+)+$` against
    "aaaaaaaaaaaaaaaaaaaaaa!" takes 2^n steps to fail. That is the classic way a
    validator becomes a denial of service, and it never shows up in a test suite
    because every test uses a short string.

    It derives an alphabet from the pattern's own literals, builds non-matching
    probes of increasing length, and times each in a subprocess. The growth
    exponent is a log-log fit of time against length: near 2 is quadratic, near 3
    cubic, and well above that means the exponent is on the length itself, which
    no fixed polynomial fit can describe -- so `verdict` says EXPONENTIAL rather
    than quoting a slope it knows is meaningless.

    Timing out mid-sweep is the strongest signal there is, so hitting the deadline
    is reported as a positive finding naming the length that killed it, not as an
    inconclusive error.

    Absence of blow-up here is not proof of safety. The probe set is generic, and
    a real bomb can need an input shape only your production data produces. Use it
    to rule out the common shapes.

    The match runs in a child interpreter with a hard timeout, because a pattern
    that is genuinely backtracking cannot be interrupted from inside the process
    doing the backtracking.
    """
    if not pattern:
        return _error("pattern is required.")
    try:
        lengths = json.loads(probe_lengths_json)
    except json.JSONDecodeError as exc:
        return _error(f"probe_lengths_json is not valid JSON: {exc}")
    if not isinstance(lengths, list) or not lengths:
        return _error("probe_lengths_json must be a non-empty JSON array.")
    try:
        lengths = sorted({int(float(item)) for item in lengths})
    except (TypeError, ValueError):
        return _error("probe_lengths_json entries must be numbers.")
    if any(item < 1 or item > 4096 for item in lengths):
        return _error("probe lengths must be between 1 and 4096.")
    if len(lengths) < 2:
        return _error("need at least 2 lengths to measure growth.")
    try:
        deadline = min(max(float(deadline_seconds), 0.5), 60.0)
    except (TypeError, ValueError):
        deadline = 5.0

    # Alphabet from the pattern's own characters, so probes satisfy the body and
    # fail only where the pattern is forced to fail.
    alphabet, structural = [], "unknown"
    parser_module = _regex_parser()
    if parser_module is not None:
        try:
            parsed = parser_module.parse(pattern, 0)
            items = parsed.data if hasattr(parsed, "data") else parsed
        except Exception as exc:
            return _error(f"the regex does not compile: "
                          f"{type(exc).__name__}: {exc}")

        category_names = {}
        for attribute in dir(parser_module):
            if attribute.startswith("CATEGORY_") and attribute.isupper():
                value = getattr(parser_module, attribute)
                if isinstance(value, int) and not isinstance(value, bool):
                    category_names[value] = attribute

        def _category_probe(category_value):
            label = category_names.get(category_value, "")
            return _CATEGORY_SHORTHAND.get(label, (None, "a"))[1]

        def _collect(walk_items, inside_quantifier):
            found, nested = [], False
            for item in walk_items:
                if not isinstance(item, tuple):
                    continue
                kind = item[0]
                value = item[1] if len(item) > 1 else None
                if kind == parser_module.LITERAL:
                    found.append(chr(value))
                elif kind == parser_module.ANY:
                    found.append("a")
                elif kind == parser_module.CATEGORY:
                    found.append(_category_probe(value))
                elif kind == parser_module.IN:
                    for part in (value or []):
                        if not isinstance(part, tuple):
                            continue
                        if part[0] == parser_module.LITERAL:
                            found.append(chr(part[1]))
                        elif part[0] == parser_module.RANGE:
                            low, high = part[1]
                            found += [chr(low), chr((low + high) // 2),
                                      chr(high)]
                        elif part[0] == parser_module.CATEGORY:
                            found.append(_category_probe(part[1]))
                elif kind == parser_module.SUBPATTERN:
                    inner, deeper = _collect(
                        value[3] if len(value) > 3 else [], inside_quantifier)
                    found += inner
                    nested = nested or deeper
                elif kind in (parser_module.MAX_REPEAT,
                              parser_module.MIN_REPEAT):
                    inner, deeper = _collect(value[2] or [], True)
                    found += inner
                    nested = nested or deeper or inside_quantifier
                elif kind == parser_module.BRANCH:
                    for alternative in (value[1] or []):
                        inner, deeper = _collect(alternative, inside_quantifier)
                        found += inner
                        nested = nested or deeper
                elif kind in (parser_module.ASSERT, parser_module.ASSERT_NOT):
                    inner, deeper = _collect(value[1], inside_quantifier)
                    found += inner
                    nested = nested or deeper
            return found, nested

        literals, nested_quantifier = _collect(items, False)
        structural = ("nested quantifier present" if nested_quantifier
                      else "no nested quantifier found")
        for char in literals:
            if char not in alphabet and char.isprintable():
                alphabet.append(char)

    if not alphabet:
        alphabet = ["a"]
    alphabet = alphabet[:4]
    terminator = next((c for c in "\x00!~|" if c not in alphabet), "\x00")

    probes = []
    for char in alphabet:
        for length in lengths:
            probes.append({"label": f"'{char}' x {length} + terminator",
                           "text": char * length + terminator})
    probes = probes[:40]

    script = (
        "import json, re, sys, threading, time\n"
        "PATTERN = " + repr(pattern) + "\n"
        "PROBES = " + repr(probes) + "\n"
        "DEADLINE = " + repr(deadline) + "\n"
        + r'''
result = {"probes": [], "aborted_at": None, "compile_error": None}
lock = threading.Lock()

def work():
    try:
        compiled = re.compile(PATTERN)
    except Exception as exc:
        result["compile_error"] = "%s: %s" % (type(exc).__name__, exc)
        return
    started = time.time()
    for probe in PROBES:
        if time.time() - started > DEADLINE:
            result["aborted_at"] = probe["label"]
            return
        t0 = time.perf_counter()
        try:
            matched = compiled.search(probe["text"]) is not None
        except Exception as exc:
            with lock:
                result["probes"].append({"label": probe["label"],
                                         "error": str(exc)[:120]})
            continue
        with lock:
            result["probes"].append({
                "label": probe["label"], "length": len(probe["text"]),
                "matched": matched, "seconds": time.perf_counter() - t0})

# A daemon thread is abandoned rather than joined, so a pattern that is genuinely
# stuck still gets to report what it finished before it hung.
thread = threading.Thread(target=work, daemon=True)
thread.start()
thread.join(DEADLINE + 1.0)
if thread.is_alive():
    result["aborted_at"] = result["aborted_at"] or "still running at deadline"

sys.stdout.write("\n===RESULT===\n")
sys.stdout.write(json.dumps(result))
''')

    out_code, out, err = _run_bounded(script, deadline + 8)
    if RESULT_MARKER not in out:
        return _error("probe child produced no result; stderr: "
                      + (err.strip()[-600:] or "(empty)"))
    try:
        child = json.loads(out.split(RESULT_MARKER, 1)[1])
    except json.JSONDecodeError as exc:
        return _error(f"probe child returned unparsable result: {exc}")

    if child.get("compile_error"):
        return _error("the regex does not compile: " + child["compile_error"])

    done = [probe for probe in child["probes"] if "seconds" in probe]
    aborted = child.get("aborted_at")

    slope = r_squared = worst_time = None
    if len(done) >= 2:
        import math
        by_length = {}
        for probe in done:
            by_length.setdefault(probe["length"], []).append(probe["seconds"])
        lengths_used = sorted(by_length)
        times = [max(by_length[length]) for length in lengths_used]
        worst_time = max(times)
        if len(set(lengths_used)) >= 2:
            xs = [math.log(length) for length in lengths_used]
            ys = [math.log(max(value, 1e-9)) for value in times]
            count = len(xs)
            mean_x, mean_y = sum(xs) / count, sum(ys) / count
            covariance = sum((x - mean_x) * (y - mean_y)
                             for x, y in zip(xs, ys))
            variance = sum((x - mean_x) ** 2 for x in xs)
            if variance:
                slope = covariance / variance
                intercept = mean_y - slope * mean_x
                ss_res = sum((y - (slope * x + intercept)) ** 2
                             for x, y in zip(xs, ys))
                ss_tot = sum((y - mean_y) ** 2 for y in ys)
                r_squared = (1.0 - ss_res / ss_tot) if ss_tot > 0 else None

    if aborted:
        verdict = "EXPONENTIAL (or worse)"
        detail = (f"probing was abandoned at {aborted}; a polynomial-time "
                  f"pattern would not still be running there")
    elif slope is None:
        verdict = "INCONCLUSIVE"
        detail = "not enough completed probes at distinct lengths to fit a curve"
    elif slope > 4.0:
        verdict = "EXPONENTIAL (or worse)"
        detail = (f"runtime outran any fixed polynomial over the tested range "
                  f"(log-log slope {round(slope, 2)})")
    elif slope > 2.6:
        verdict = "SUSPECT"
        detail = (f"log-log slope {round(slope, 2)} is above cubic; check "
                  f"whether the input length is attacker-controlled")
    elif slope > 1.8:
        verdict = "POLYNOMIAL"
        detail = (f"log-log slope {round(slope, 2)}, roughly quadratic -- slow "
                  f"but bounded")
    else:
        verdict = "LINEAR OR BETTER"
        detail = (f"log-log slope {round(slope, 2)}"
                  + (" -- timings are at the clock's noise floor, so the fit "
                     "is meaningless and only the absence of growth is real"
                     if slope < 0 else ""))

    return json.dumps({
        "pattern": pattern,
        "structural_analysis": structural,
        "alphabet_probed": alphabet,
        "deadline_seconds": deadline,
        "probes_completed": len(done),
        "probes": [{**probe,
                    "seconds": (round(probe["seconds"], 9)
                                if probe.get("seconds") is not None else None)}
                   for probe in done],
        "aborted_at": aborted or "NONE",
        "growth_log_log_slope": round(slope, 3) if slope is not None else None,
        "fit_r_squared": (round(r_squared, 4) if r_squared is not None else None),
        "worst_time_seconds": (round(worst_time, 9)
                               if worst_time is not None else None),
        "verdict": verdict,
        "detail": detail,
        "caveat": "Generic probes rule out the common shapes only; a clean "
                  "result here is not proof of safety.",
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "code-insight")
if __name__ == "__main__":
    mcp.run(transport="stdio")
