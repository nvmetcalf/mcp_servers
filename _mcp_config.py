"""Resolve mcp_config.json, the one configuration file every MCP server reads.

This file used to be rag_config.json, and it did hold only rag-tools settings.
It is now the workspace-wide home for the paths, addresses and credentials that
ANY server needs, and this accessor is the supported way to reach it from any
server. It is deliberately dependency-free -- stdlib only, importing no local
module -- because _rag_config imports gpu_plan, and an accessor that reached back
into either would close a cycle that leaves all three unimportable on their own.
_rag_config delegates its loading and path resolution here so there is exactly
one implementation of each and exactly one direction of dependency.

WHAT CARRIED OVER FROM rag_config.json, and why it matters that it did
    The override-by-environment-variable, the ~ and %VAR% expansion, relative
    paths resolved against workspace_root, the `_note`/`_about` keys that
    document themselves in the file rather than in a doc nobody opens, and the
    rule that a secret is never echoed into a report, log or error. Those were
    the properties worth having; renaming a file must not silently drop them.

PRECEDENCE, applied the same way by every caller
    explicit argument  >  environment variable  >  mcp_config.json  >  built-in
    default. The environment wins over the file because it is the more explicit,
    per-process statement, and because a deployment that already sets an env var
    must keep working after a rename it did not ask for.

SECRETS
    credential() returns the value to a caller that has to put it on a wire, and
    credential_report() returns everything EXCEPT the value to a caller that has
    to tell someone whether it is configured. Nothing here ever puts a secret in
    an error string, a reason, or a report -- the rule _rag_config.remote_key_gap
    already keeps: an unreadable key file must not read as "no key configured",
    because the request then goes out unauthenticated, comes back 401, and gets
    diagnosed as a missing key.
"""

import io
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))

CONFIG_FILENAME = "mcp_config.json"
# The name this file had while it belonged to one server. Still found, still
# reported, never preferred -- see config_path()'s note.
LEGACY_FILENAME = "rag_config.json"

ENV_VAR = "MCP_CONFIG"
LEGACY_ENV_VAR = "RAG_CONFIG"

# Keys whose whole purpose is documentation. problems() skips them so a comment
# never trips a type check, matching _rag_config.KEYS_THAT_DOCUMENT.
DOCUMENTATION_KEYS = ("_note", "_notes", "_about", "_how_to", "_example")

_cache = {"key": None, "cfg": None, "source": None}


def expand(text):
    """Expand ~ and both %VAR% (Windows) and $VAR (posix) forms.

    Lives here rather than in _rag_config because _rag_config delegates loading
    here, and a loader that called back into its own delegator for path expansion
    would be a cycle. _rag_config.expand is now a thin call into this one.
    """
    if not isinstance(text, str):
        return text
    return os.path.expandvars(os.path.expanduser(text))


def config_path(explicit=None):
    """Return (path, source, note): where the config comes from, and any caveat.

    Every branch is reported rather than silently taken. A config that resolves
    through a deprecated variable or a legacy filename is working, but it is
    working by a route its owner may not know about, and the difference between
    "my edit took effect" and "my edit went to a file nothing reads" is otherwise
    invisible until something has been configured wrong for days.

    `note` is "" when the answer is the plain, intended one.
    """
    chosen = (explicit or "").strip()
    if chosen:
        return (os.path.abspath(os.path.expanduser(expand(chosen))),
                "explicit path argument", "")

    primary = (os.environ.get(ENV_VAR) or "").strip()
    if primary:
        return (os.path.abspath(os.path.expanduser(expand(primary))),
                "%s environment variable" % ENV_VAR, "")

    legacy_env = (os.environ.get(LEGACY_ENV_VAR) or "").strip()
    if legacy_env:
        return (os.path.abspath(os.path.expanduser(expand(legacy_env))),
                "%s environment variable" % LEGACY_ENV_VAR,
                "%s is the deprecated name for %s; it still works, and setting "
                "both would make %s win." % (LEGACY_ENV_VAR, ENV_VAR, ENV_VAR))

    modern = os.path.join(HERE, CONFIG_FILENAME)
    if os.path.isfile(modern):
        return modern, "default location next to the servers", ""

    legacy = os.path.join(HERE, LEGACY_FILENAME)
    if os.path.isfile(legacy):
        return (legacy, "legacy filename",
                "no %s beside the servers, so %s was used instead. Rename it: "
                "the file now holds settings for every server, not just "
                "rag-tools." % (CONFIG_FILENAME, LEGACY_FILENAME))

    # Neither exists. Return the modern name anyway so the caller's error names
    # the file the operator should create, rather than one that no longer exists.
    return modern, "default location (file not found)", ""

def load(path=None):
    """Return (config, source, None) or (None, None, error).

    Re-reads when the file's mtime changes, so hand-editing the config takes
    effect without restarting a server -- the property that made rag_config.json
    usable, kept for the renamed file.

    `path` overrides everything, which is what a test needs: a gate that points
    the whole workspace at a fixture config must not be quietly overridden by
    whatever the real file says.
    """
    chosen, source, _note = config_path(path)
    try:
        key = (chosen, os.path.getmtime(chosen))
    except OSError as exc:
        return None, None, "cannot read config %s: %s" % (chosen, exc)
    if _cache["key"] == key and _cache["cfg"] is not None:
        return _cache["cfg"], _cache["source"], None
    try:
        # utf-8-sig, not utf-8: a config edited in Notepad arrives with a BOM,
        # and json.load over a utf-8 stream then raises "Expecting value: line 1
        # column 1" for a file that looks perfectly valid in the editor.
        with io.open(chosen, encoding="utf-8-sig") as handle:
            cfg = json.load(handle)
    except ValueError as exc:
        return None, None, "%s is not valid JSON: %s" % (chosen, exc)
    if not isinstance(cfg, dict):
        return None, None, "%s must hold a JSON object, not %s." % (
            chosen, type(cfg).__name__)
    _cache.update({"key": key, "cfg": cfg, "source": source})
    return cfg, source, None


def resolve(cfg, text):
    """Relative paths hang off workspace_root, which defaults to this repo.

    Never os.path.abspath() of a bare name: that resolves against the PROCESS
    CWD, so output lands wherever a server happened to be launched -- which,
    launched from the root as it always is, is the root.
    """
    text = expand(text or "")
    if not text:
        return ""
    if os.path.isabs(text):
        return os.path.normpath(text)
    root = ((cfg or {}).get("paths", {}) or {}).get("workspace_root") or HERE
    return os.path.normpath(os.path.join(expand(root), text))


def section(cfg, name):
    """One top-level section as a dict, or {} when absent or the wrong shape.

    Wrong-shape returns {} rather than raising: "servers": [] is a mistake an
    operator can make by hand, and every server failing to import over it is
    worse than that server running on its defaults while problems() names the
    typo.
    """
    value = ((cfg or {}).get(name) or {})
    return value if isinstance(value, dict) else {}


def get(cfg, dotted_path, default=None):
    """Read "credentials.openalex.api_key" without six .get() calls and a typo."""
    node = cfg
    for part in str(dotted_path or "").split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node

def credential(name, env_var=None, cfg=None):
    """Return (value, source, None) or (None, None, reason) for one credential.

    `name` is the key inside the "credentials" section, so "openalex" finds
    credentials.openalex.api_key, or credentials.openalex.api_key_file when the
    secret lives in its own file. A bare string at credentials.openalex is also
    accepted, because a one-line secret does not deserve a nested object.

    Precedence is env_var, then inline, then file. The env wins because it is the
    per-process override, and because someone who exported a key this run means
    this run.

    The reason names the file it could not read and never its contents.
    """
    if env_var:
        from_env = (os.environ.get(env_var) or "").strip()
        if from_env:
            return from_env, "%s environment variable" % env_var, None

    if cfg is None:
        cfg, _source, _error = load()
        cfg = {} if _error else cfg

    entry = section(cfg, "credentials").get(name)
    if isinstance(entry, str) and entry.strip():
        return entry.strip(), "credentials.%s" % name, None
    if not isinstance(entry, dict):
        return None, None, ("credentials.%s is not set in %s"
                            % (name, CONFIG_FILENAME))

    inline = (entry.get("api_key") or "").strip()
    if inline:
        return inline, "credentials.%s.api_key" % name, None

    key_file = (entry.get("api_key_file") or "").strip()
    if key_file:
        resolved = resolve(cfg, key_file)
        try:
            with io.open(resolved, encoding="utf-8") as handle:
                value = handle.read().strip()
        except OSError as exc:
            # Naming the file and the failure, never a value. Reporting "not
            # configured" here would send the request out unauthenticated, and
            # the resulting 401 would be read as a bad key rather than as an
            # unreadable file.
            return None, None, ("credentials.%s.api_key_file could not be read "
                                "(%s: %s)" % (name, type(exc).__name__, resolved))
        if not value:
            return None, None, ("credentials.%s.api_key_file is empty: %s"
                                % (name, resolved))
        return value, "credentials.%s.api_key_file" % name, None

    return None, None, ("credentials.%s has neither api_key nor api_key_file "
                        "set in %s" % (name, CONFIG_FILENAME))


def credential_report(name, env_var=None, cfg=None):
    """What may be shown to a caller about a credential: everything but it.

    `configured`, plus where it came from, plus a length. The length is there
    because "configured: true" for a file truncated to one character is a real
    state, and it is otherwise indistinguishable from a working key until the
    service rejects it.
    """
    value, source, reason = credential(name, env_var=env_var, cfg=cfg)
    report = {"credential": name, "configured": bool(value)}
    if value:
        report["source"] = source
        report["characters"] = len(value)
    else:
        report["reason"] = reason
    return report


def problems(cfg):
    """(errors, warnings) for the workspace-wide sections. Never raises."""
    errors, warnings = [], []
    if not isinstance(cfg, dict):
        return ["the config is not a JSON object"], []

    creds = cfg.get("credentials")
    if creds is not None and not isinstance(creds, dict):
        errors.append('"credentials" must be an object, not %s.'
                      % type(creds).__name__)
        creds = {}
    for name, entry in sorted((creds or {}).items()):
        if name.startswith("_") or name in DOCUMENTATION_KEYS:
            continue
        if isinstance(entry, str):
            if not entry.strip():
                warnings.append("credentials.%s is an empty string; nothing will "
                                "use it." % name)
            continue
        if not isinstance(entry, dict):
            errors.append("credentials.%s must be a string or an object, not %s."
                          % (name, type(entry).__name__))
            continue
        inline = (entry.get("api_key") or "").strip()
        key_file = (entry.get("api_key_file") or "").strip()
        if inline and key_file:
            # Not fatal -- api_key wins -- but the file is then dead weight that
            # looks authoritative, which is how a rotated secret appears to have
            # taken effect when it has not.
            warnings.append("credentials.%s sets both api_key and api_key_file; "
                            "api_key wins and the file is ignored." % name)
        if not inline and not key_file:
            warnings.append("credentials.%s is present but empty, so anything "
                            "needing it runs unauthenticated." % name)

    servers = cfg.get("servers")
    if servers is not None and not isinstance(servers, dict):
        errors.append('"servers" must be an object keyed by server name, not %s.'
                      % type(servers).__name__)
    return errors, warnings

