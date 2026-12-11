"""Resolve and validate rag_config.json, and print the llama-server command line.

This exists so that "I can edit a JSON file to point at my own model and store"
is a demonstrated property rather than a claim. It performs the same resolution
the server will perform: RAG_CONFIG override, ~ and %VAR% expansion, relative
paths against workspace_root, per-platform binary choice, and the active model
profile. It writes nothing.
"""

import io
import json
import os
import platform
import re
import sys
import urllib.parse

import gpu_plan

# Force UTF-8 on the console, because on Windows the default code page is cp1252
# and a single box-drawing character or smart quote in a tool's output would raise
# UnicodeEncodeError from inside a print, which surfaces as a failed tool call.
#
# It used to be one unconditional line:
#
#     sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", ...)
#
# which made IMPORTING this module raise AttributeError whenever sys.stdout was not
# a real console stream -- under contextlib.redirect_stdout, pytest's capture, an
# IDE or MCP host that replaces stdout, or anything that swaps in an io.StringIO.
# Those objects have no .buffer. Because rag_tools imports this module at its top,
# the AttributeError propagated out of `import rag_tools` and the whole server
# failed to start, and the symptom was baffling: the failure names _rag_config
# line 20, a line about encoding, while what breaks is a RAG server.
#
# It showed up here as four guardrail probes reporting their rules BROKEN -- not
# because any guard had stopped working, but because the probe could not import the
# module holding it. A verification suite that reports "the PHI guard is broken"
# when the truth is "I could not load it" is worse than no suite, so the wrapper is
# now best-effort and cannot raise.
#
# Deliberately NOT done at import time on a real console either, where it would
# still be a global mutation of someone else's stream; it is applied only when the
# stream is a console we can actually reach, and skipped silently otherwise.
# The `or ""` is load-bearing and not paranoia. getattr's default applies only when
# the attribute is ABSENT, and io.StringIO -- what contextlib.redirect_stdout, pytest's
# capture and an MCP host swap in -- HAS an `encoding` attribute whose value is None,
# because an in-memory text stream has no encoding to report. So
# `getattr(sys.stdout, "encoding", "")` returns None, not "", and `.lower()` raises
# AttributeError: the same import-time crash this block exists to remove, relocated one
# line up. (io.BytesIO has no encoding attribute at all, so the default would have
# worked there and the bug would have stayed hidden.) Verified rather than reasoned
# about: io.StringIO().encoding is None.
_enc = (getattr(sys.stdout, "encoding", None) or "").lower().replace("-", "")
if _enc not in ("utf8", "utf_8"):
    try:
        _buffer = sys.stdout.buffer
    except AttributeError:
        _buffer = None
    if _buffer is not None:
        try:
            # The original stream stays reachable as sys.__stdout__. errors="replace"
            # is the point: an unencodable character becomes '?', and a mangled glyph
            # in a log line beats a UnicodeEncodeError inside a tool response.
            sys.stdout = io.TextIOWrapper(_buffer, encoding="utf-8",
                                          errors="replace", line_buffering=True)
        except (AttributeError, ValueError, OSError):
            # A stdout that has a .buffer but refuses to be wrapped is a stdout we
            # were not invited to reconfigure. Printing in the ambient encoding is
            # the lesser harm compared with refusing to import.
            pass

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS_THAT_DOCUMENT = ("_note", "_notes", "_about", "_how_to", "_example")


def load_config(path=None):
    """Return (config, path_used, None) or (None, None, error)."""
    explicit = path or os.environ.get("RAG_CONFIG", "").strip()
    if explicit:
        chosen = os.path.abspath(os.path.expanduser(expand(explicit)))
        if not os.path.isfile(chosen):
            return None, None, "RAG_CONFIG points at no file: %s" % chosen
        source = "RAG_CONFIG environment variable"
    else:
        chosen = os.path.join(HERE, "rag_config.json")
        source = "default location next to the server"
        if not os.path.isfile(chosen):
            return None, None, "no rag_config.json at %s" % chosen
    try:
        with io.open(chosen, encoding="utf-8-sig") as handle:
            return json.load(handle), source, None
    except ValueError as exc:
        return None, None, "%s is not valid JSON: %s" % (chosen, exc)


def expand(text):
    """Expand ~ and both %VAR% (Windows) and $VAR/'' (posix) forms."""
    if not isinstance(text, str):
        return text
    return os.path.expandvars(os.path.expanduser(text))


def resolve(cfg, text):
    """Relative paths hang off workspace_root, which defaults to this repo."""
    text = expand(text or "")
    if not text:
        return ""
    if os.path.isabs(text):
        return os.path.normpath(text)
    root = (cfg.get("paths", {}) or {}).get("workspace_root") or HERE
    return os.path.normpath(os.path.join(expand(root), text))


def configured_path(dotted, fallback):
    """Resolve one config path by dotted key, for servers that own a static
    default and want it overridable without importing this module at module
    scope (e.g. "tool_outputs.latex_build", "security.archive_credentials.key_path").

    A configured value resolves like every other path here: ~ and %VAR% expand,
    a relative value hangs off workspace_root. An absent key, an empty value,
    an unreadable config, or a config file that does not exist all return
    `fallback` expanded -- which is exactly the behaviour the owning server had
    before any key existed. That is the contract: adding a key to
    rag_config.json must never change what a server does while the key is
    empty, and a server with no rag config at all must keep booting.

    Never raises. Callers still wrap the IMPORT of this module in try/except,
    because _rag_config.py is project-local and a module-scope import of it
    once killed a server when the file went missing (see environment.py's
    report_environment_capabilities docstring for the outage).
    """
    try:
        cfg, _source, error = load_config()
        if error:
            raise ValueError(error)
        node = cfg
        for part in dotted.split("."):
            node = node.get(part) if isinstance(node, dict) else None
            if node is None:
                break
        if isinstance(node, str) and node.strip():
            return resolve(cfg, node.strip())
    except Exception:  # noqa: BLE001 - config is optional; the fallback is the point
        pass
    return os.path.abspath(os.path.expanduser(fallback)) if fallback else ""


def platform_key():
    name = platform.system().lower()
    if name.startswith("win"):
        return "windows"
    if name == "darwin":
        return "macos"
    return "linux"


def device_plan(cfg):
    """The VRAM-aware GPU/CPU decision for this config, as a JSON-safe dict.

    Never raises. A machine where the probe cannot run -- no nvidia-smi, a
    binary that will not answer -- must still be able to start a server, so a
    failure degrades to "manual", which means the configured runtime.gpu_layers
    is used exactly as written. That is a fallback, not a silence: the reason
    travels inside the dict, and every caller that prints a command line prints
    the decision beside it, so a machine that quietly lost its GPU is visible in
    the log rather than inferred from a slow embedding call three days later.
    """
    try:
        return gpu_plan.plan(cfg, lambda text: resolve(cfg, text))
    except Exception as exc:  # fallback to the configured -ngl; never block a launch
        return {"mode": "manual", "device": None, "ngl": None,
                "models": [], "model_bytes_total": 0, "model_mib_total": 0,
                "threshold_mib": 0, "devices": [], "chosen": None,
                "measured_free_mib": None, "devices_ranked": [], "basis": None,
                "sources": {}, "caveats": [],
                "reason": "device policy could not run, so runtime.gpu_layers "
                          "was used as configured.",
                "error": "%s: %s" % (type(exc).__name__, exc)}


def _device_decision(cfg, device):
    """Normalise the `device` argument accepted by the argv builders.

    None      -- compute the plan now (the default, so a launch cannot skip it)
    "skip"    -- leave runtime.gpu_layers alone; for callers that must not
                 spawn a probe, such as the config CLI's pure-resolution path
    a dict    -- a plan the caller already computed, so the embedding server
                 and the reranker share one decision instead of measuring twice
                 and possibly disagreeing
    """
    if isinstance(device, dict):
        return device
    if device == "skip":
        return {"mode": "manual"}
    return device_plan(cfg)


def active_profile(cfg):
    models = cfg.get("models", {}) or {}
    name = models.get("active", "")
    profiles = models.get("profiles", {}) or {}
    # Profiles whose key starts with _ are documentation, not selectable models.
    real = {k: v for k, v in profiles.items() if not k.startswith("_")}
    if not name:
        return None, None, "models.active is empty. Available: %s" % sorted(real)
    if name not in real:
        return None, None, ("models.active is %r, which is not a real profile. "
                            "Available: %s" % (name, sorted(real)))
    return name, real[name], None


def chosen_binary(cfg):
    srv = cfg.get("llama_server", {}) or {}
    override = (srv.get("binary_override") or "").strip()
    if override:
        return resolve(cfg, override), "binary_override"
    key = platform_key()
    table = srv.get("binaries", {}) or {}
    if key not in table or not (table.get(key) or "").strip():
        return "", "no binaries[%s] entry" % key
    return resolve(cfg, table[key]), "binaries[%s]" % key


def rerank_section(cfg):
    return (cfg.get("retrieval", {}) or {}).get("rerank", {}) or {}


def rerank_binary(cfg):
    """The reranker's binary, defaulting to the embedding server's own build."""
    own = (rerank_section(cfg).get("binary") or "").strip()
    if own:
        return resolve(cfg, own), "retrieval.rerank.binary"
    binary, how = chosen_binary(cfg)
    return binary, how + " (shared with the embedding server)"


def rerank_url(cfg):
    rr = rerank_section(cfg)
    endpoint = (rr.get("endpoint") or "").strip()
    if endpoint:
        return endpoint
    return "http://%s:%d/v1/rerank" % ((rr.get("host") or "127.0.0.1").strip(),
                                       int(rr.get("port") or 8913))


def build_rerank_argv(cfg, device=None):
    """The exact llama-server command line for the reranker, so it can be read
    before it runs -- and pasted into a terminal when auto_start is off.

    `device` carries the VRAM decision through to -ngl/--device; see
    build_argv, which documents the three things it accepts. The reranker gets
    the same decision as the embedder on purpose: the threshold is the combined
    size of every model RAG loads, so measuring twice could produce two
    different answers for one machine.

    Deliberately NOT --embeddings and NOT --pooling rank. Verified on b12651 that
    --rerank alone loads qwen3-reranker-0.6b and answers /v1/rerank with scores
    that reverse correctly between two different queries. Adding --embeddings would
    make the process advertise an embedding endpoint it is not being used for, and
    --pooling rank is a flag for cross-encoders with a rank head, which this is
    not: Qwen3-Reranker scores by comparing the 'yes' and 'no' token logits, and
    the labels plus the rerank chat template come out of the GGUF itself.
    """
    rr = rerank_section(cfg)
    binary, _ = rerank_binary(cfg)
    model = resolve(cfg, rr.get("model_path"))
    argv = [binary or "<no binary resolved>"]
    argv += ["-m", model or "<no rerank model configured>"]
    argv += ["--rerank", "--host", str(rr.get("host") or "127.0.0.1"),
             "--port", str(rr.get("port") or 8913)]
    for flag, key in (("-ngl", "gpu_layers"), ("-c", "context_tokens")):
        if rr.get(key) not in (None, ""):
            argv += [flag, str(rr[key])]
    if rr.get("no_ui", True):
        argv += ["--no-ui"]
    argv += [str(a) for a in (rr.get("extra_args") or [])]
    argv = gpu_plan.apply_to_argv(argv, _device_decision(cfg, device))
    cwd = os.path.dirname(binary) if binary else HERE
    return argv, cwd


# ---------------------------------------------------------------------------
# remote inference endpoints
#
# Each model RAG uses -- embedder, reranker, generator -- can be served from
# another machine instead of being launched locally. The point is not
# convenience: a laptop cannot hold three GGUF processes and one GPU box can, and
# the alternative to this feature is people pointing rag_config.json at a bare
# http:// LAN address with no key, which is exactly the unauthenticated indexing
# endpoint llama-server warns about on startup. So the remote path is the
# STRICTER path, not the escape hatch: https is required off-loopback UNLESS the
# operator sets allow_insecure_remote true for that role, TLS verification is on
# unless turned off in writing, a credential inside the URL is refused rather than
# honoured, the key never reaches a report, and a remote role never launches a
# local process. The cleartext opt-in is per role and must be exactly true; when it
# is set, the checks that would have refused downgrade to warnings and every report
# says the traffic is in the clear, so a trusted-LAN deployment is a recorded
# decision rather than an accident.
# ---------------------------------------------------------------------------

REMOTE_ROLES = ("embed", "rerank", "generator")
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]")

# llama.cpp's own endpoint paths. base_url must be an ORIGIN because the path is
# appended per call, but a hand-edited config naturally carries whatever URL was
# copied out of a curl line, and "host/v1/embeddings" + "/embedding" is a 404 that
# reads like a broken model rather than a broken URL. Stripping a recognised suffix
# and warning turns that into a working call plus a note. Only a trailing segment
# is removed, so a proxy prefix such as "/rag/" survives.
_REMOTE_ENDPOINT_SUFFIXES = (
    "/v1/embeddings", "/embedding", "/v1/rerank", "/rerank",
    "/v1/chat/completions", "/chat/completions", "/v1/models", "/models",
    "/props", "/health", "/tokenize",
)


def remote_insecure_ok(cfg, role: str) -> bool:
    """Whether the operator put in writing that this role may run insecure.

    Default False, and only an explicit true counts -- the same rule `enabled`
    uses, so a hand-edited "false" string cannot open a cleartext path by typo.
    """
    return remote_section(cfg, role).get("allow_insecure_remote") is True


def remote_base_notes(cfg, role: str) -> list:
    """Non-fatal facts about a role's base_url, for warnings.

    Kept separate from remote_base() because that function's (value, error)
    contract is used by the fingerprint, the launcher and the gate; folding notes
    into it would have meant changing every caller to carry a third thing.
    """
    notes = []
    block = remote_section(cfg, role)
    raw = str(block.get("base_url") or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return notes
    path = (parsed.path or "").rstrip("/")
    suffix = next((s for s in _REMOTE_ENDPOINT_SUFFIXES
                   if path.lower().endswith(s)), "")
    if suffix:
        notes.append(
            "base_url ended in the endpoint path %r, which was stripped. The path "
            "is appended per call (/embedding, /v1/rerank, /v1/chat/completions), "
            "so base_url must be an origin only -- leaving it in would have posted "
            "to a doubled path" % suffix)
    if ((parsed.scheme or "").lower() == "http"
            and parsed.hostname not in LOOPBACK_HOSTS):
        notes.append(
            "reaches %s over CLEARTEXT http: every document chunk, query and "
            "passage this role sends can be read by anything on the network path. "
            "Permitted because allow_insecure_remote is true%s"
            % ("%s://%s" % (parsed.scheme, parsed.netloc),
               "" if remote_insecure_ok(cfg, role)
               else " -- and it is not, so this endpoint is refused outright"))
    return notes


def remote_section(cfg, role: str) -> dict:
    """The operator's block for one role, or {} when there is none."""
    block = (cfg.get("remote_endpoints") or {}).get(role) or {}
    return block if isinstance(block, dict) else {}


def is_remote(cfg, role: str) -> bool:
    """Whether this role is served from elsewhere. Truthy junk is not enabled."""
    return remote_section(cfg, role).get("enabled") is True


def remote_base(cfg, role: str):
    """(origin-with-optional-prefix, None) or (None, error).

    Callers append llama.cpp's own paths (/embedding, /props, /v1/rerank), so this
    must be an origin rather than a full endpoint. A trailing slash is stripped
    because "host/" + "/embedding" yields "host//embedding", which some proxies
    answer with a 404 that reads like a broken model instead of a broken URL.

    Plain http off-loopback is refused unless the role sets allow_insecure_remote
    true. A trailing llama.cpp endpoint path is stripped rather than doubled; both
    facts are reported by remote_base_notes() so the warning survives the fix.
    """
    block = remote_section(cfg, role)
    raw = str(block.get("base_url") or "").strip()
    if not raw:
        return None, ("remote_endpoints.%s.enabled is true but base_url is empty"
                      % role)
    if "://" not in raw:
        return None, ("remote_endpoints.%s.base_url %r has no scheme; write "
                      "https://host:port" % (role, raw[:80]))
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        return None, "remote_endpoints.%s.base_url is unparseable: %s" % (role, exc)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, ("remote_endpoints.%s.base_url scheme %r is refused; only "
                      "http and https are supported" % (role, scheme))
    if parsed.username or parsed.password:
        # Not a style preference. requests would send it as basic auth on every
        # call, and a URL is the one thing people paste into issues and chat logs.
        return None, ("remote_endpoints.%s.base_url embeds credentials; put the "
                      "key in api_key or api_key_file instead, where it can be "
                      "redacted" % role)
    if parsed.query or parsed.fragment:
        return None, ("remote_endpoints.%s.base_url carries a query or fragment; "
                      "this must be an origin, because the path is appended per "
                      "call" % role)
    if not parsed.netloc:
        return None, "remote_endpoints.%s.base_url has no host" % role
    if (scheme == "http" and parsed.hostname not in LOOPBACK_HOSTS
            and not remote_insecure_ok(cfg, role)):
        return None, ("remote_endpoints.%s.base_url is plain http to a non-loopback "
                      "host. Document text and queries leave this machine through "
                      "that endpoint; use https, or set allow_insecure_remote true "
                      "on this role to accept cleartext on a network you trust."
                      % role)
    origin = "%s://%s" % (scheme, parsed.netloc)
    path = (parsed.path or "").rstrip("/")
    # The most common hand-edit is pasting the full curl URL in, and doubling the
    # path fails as a 404 that reads like a broken model. Strip the recognised
    # endpoint suffix; remote_base_notes() says so rather than fixing it silently.
    suffix = next((s for s in _REMOTE_ENDPOINT_SUFFIXES
                   if path.lower().endswith(s)), "")
    if suffix:
        path = path[: -len(suffix)]
    return origin + path, None


def remote_key(cfg, role: str) -> str:
    """The bearer token for a role. NEVER put this in a report, log or error.

    remote_report() is the function that may be returned to a caller; this one
    exists to build an Authorization header and for nothing else.
    """
    block = remote_section(cfg, role)
    key = str(block.get("api_key") or "").strip()
    if key:
        return key
    path = str(block.get("api_key_file") or "").strip()
    if not path:
        return ""
    try:
        with io.open(resolve(cfg, path), encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def remote_key_gap(cfg, role: str) -> str:
    """Why no key could be obtained, naming the file but never its contents.

    An unreadable key file must not read as "no key configured": the request then
    goes out unauthenticated, comes back 401, and gets debugged as a broken
    endpoint for an hour.
    """
    block = remote_section(cfg, role)
    if str(block.get("api_key") or "").strip():
        return ""
    path = str(block.get("api_key_file") or "").strip()
    if not path:
        return "no api_key and no api_key_file"
    resolved = resolve(cfg, path)
    if not os.path.isfile(resolved):
        return "api_key_file %s does not exist" % resolved
    if not os.access(resolved, os.R_OK):
        return "api_key_file %s is not readable" % resolved
    try:
        with io.open(resolved, encoding="utf-8", errors="replace") as handle:
            body = handle.read().strip()
    except OSError as exc:
        return "api_key_file %s could not be read: %s" % (resolved, exc)
    if not body:
        return "api_key_file %s is empty" % resolved
    return ""


def remote_verify_tls(cfg, role: str) -> bool:
    """TLS verification, defaulting ON. Only an explicit false turns it off."""
    return remote_section(cfg, role).get("verify_tls", True) is not False


def remote_report(cfg, role: str) -> dict:
    """What may be shown to a caller: where the role points, never the secret."""
    block = remote_section(cfg, role)
    enabled = is_remote(cfg, role)
    # A role that is not enabled reports no endpoint problem. Computing the base
    # URL regardless produced the confusing report the first version had: a healthy
    # local config claimed "enabled is true but base_url is empty" for a role nobody
    # had enabled, which reads as a fault in the config rather than the absence of
    # one.
    base, error = remote_base(cfg, role) if enabled else ("", "")
    has_key = bool(remote_key(cfg, role))
    parts = urllib.parse.urlsplit(base) if base else None
    cleartext = bool(parts) and parts.scheme == "http" \
        and parts.hostname not in LOOPBACK_HOSTS
    return {
        "mode": "remote" if enabled else "local",
        "base_url": base or "",
        "base_url_error": error or "",
        # Both of these exist so a report can say out loud that corpus text is in
        # the clear. A reader who only sees base_url cannot tell a trusted-LAN http
        # endpoint from an https one, and the whole point of the opt-in is that the
        # decision stays visible after it has been made.
        "cleartext": cleartext,
        "insecure_allowed": remote_insecure_ok(cfg, role),
        "api_key_configured": has_key,
        "api_key_source": ("api_key"
                           if str(block.get("api_key") or "").strip()
                           else "api_key_file"
                           if str(block.get("api_key_file") or "").strip()
                           else "none"),
        "verify_tls": remote_verify_tls(cfg, role),
        "model_declared": str(block.get("model") or ""),
        "dimension_declared": int(block.get("dimension") or 0),
    }


def remote_problems(cfg):
    """(errors, warnings) for every enabled remote role."""
    errors, warnings = [], []
    for role in REMOTE_ROLES:
        if not is_remote(cfg, role):
            continue
        base, error = remote_base(cfg, role)
        if error:
            errors.append("remote_endpoints.%s: %s" % (role, error))
            continue
        parts = urllib.parse.urlsplit(base)
        loopback = (parts.hostname or "") in LOOPBACK_HOSTS
        # An operator who opted a role into cleartext has already accepted that the
        # text is exposed. Leaving the sibling checks as errors would refuse a
        # deployment whose transport they had just chosen, and the reported finding
        # would be "no bearer token" rather than the exposure they signed up for. So
        # the three downgrade together, and the warning names the exposure plainly.
        insecure = remote_insecure_ok(cfg, role)
        for note in remote_base_notes(cfg, role):
            warnings.append("remote_endpoints.%s: %s" % (role, note))
        if not remote_key(cfg, role):
            message = ("remote_endpoints.%s points at %s with no usable bearer "
                       "token (%s)" % (role, base, remote_key_gap(cfg, role)))
            # Loopback can be a local llama-server started without --api-key,
            # which is normal. Anywhere else, an unauthenticated endpoint that
            # embeds your corpus is an error rather than a preference.
            if loopback:
                warnings.append(message + "; acceptable only because the host is "
                                "loopback")
            elif insecure:
                warnings.append(
                    message + "; accepted because allow_insecure_remote is true, "
                    "which also means any host on this network can call the "
                    "endpoint, not only read what crosses it")
            else:
                errors.append(message)
        if not remote_verify_tls(cfg, role):
            if parts.scheme == "https" and not loopback and not insecure:
                errors.append(
                    "remote_endpoints.%s sets verify_tls false on an https "
                    "endpoint. Document text and queries are sent there, so an "
                    "unverified certificate means any machine between here and it "
                    "can read them and answer whatever it likes" % role)
            else:
                warnings.append("remote_endpoints.%s sets verify_tls false" % role)
        if role == "embed":
            declared = int(remote_section(cfg, role).get("dimension") or 0)
            _name, prof, _err = active_profile(cfg)
            profile_dim = int((prof or {}).get("dimension") or 0)
            if not declared:
                errors.append(
                    "remote_endpoints.embed has no dimension. The store's "
                    "fingerprint needs it: a remote model cannot be stat'd the way "
                    "a local GGUF can, and two vector lengths in one index is a "
                    "corruption nothing would notice until a search returned "
                    "nonsense")
            elif profile_dim and declared != profile_dim:
                errors.append("remote_endpoints.embed.dimension is %s while the "
                              "active profile declares %s"
                              % (declared, profile_dim))
        if not str(remote_section(cfg, role).get("model") or "").strip():
            warnings.append(
                "remote_endpoints.%s declares no model name. Nothing can tell that "
                "the endpoint was swapped for one running different weights, and "
                "every stored vector silently means something else" % role)
    return errors, warnings


def effective_mmproj(cfg, prof):
    """The projector path that will actually be used, and the key that named it.

    ``multimodal.mmproj_override`` wins over the active profile's ``mmproj`` whenever
    both are set. That precedence is what makes a wrong override so quiet: it hides a
    path that works, so the projector stops loading while the config still points at a
    real file. Returning the source key is the point -- a warning that names the file
    but not the key that named it sends the operator to edit the wrong line.
    """
    mm = cfg.get("multimodal", {}) or {}
    override = str(mm.get("mmproj_override") or "").strip()
    prof_mm = str((prof or {}).get("mmproj") or "").strip()
    if override:
        return resolve(cfg, override), "multimodal.mmproj_override"
    if prof_mm:
        active = str((cfg.get("models", {}) or {}).get("active") or "?")
        return resolve(cfg, prof_mm), "models.profiles.%s.mmproj" % active
    return "", ""


def mmproj_advice(cfg, prof, embed_is_remote):
    """One line on what the mmproj config will really do, or "" when there is nothing to say.

    The projector is a llama-server LAUNCH flag, so the machine that needs the file is
    the machine that launches the server -- not necessarily this one. Asking "does this
    path exist" without first asking that produced a warning that was both true and
    useless: on a remote embed role the local path is never read, and the operator went
    looking for a file that could not have changed anything.

    The second branch is the failure that started this. A bare model name in
    ``mmproj_override`` resolves against ``paths.workspace_root`` to something with no
    directory and no extension, so it is not a file -- and because the override is
    consulted first, it also buries the profile's correct path. The old validator
    checked only the profile's path, so the whole mistake passed with no warning at all.
    """
    if not (cfg.get("multimodal", {}) or {}).get("enabled"):
        return ""
    path, key = effective_mmproj(cfg, prof)
    if not path:
        return ""
    if embed_is_remote:
        return ("multimodal.enabled is true and the embed role is served from another "
                "machine, so --mmproj is THAT server's launch decision and %s (from %s) "
                "is never read on this one. Confirm media is consumed rather than "
                "advertised with rag_health_check(run_multimodal_probe=true)"
                % (path, key))
    if os.path.isfile(path):
        return ""
    shadow = ""
    if key == "multimodal.mmproj_override":
        prof_mm = str((prof or {}).get("mmproj") or "").strip()
        prof_path = resolve(cfg, prof_mm) if prof_mm else ""
        if prof_path and os.path.isfile(prof_path):
            shadow = (" It also shadows %s, which does exist -- the projector you "
                      "already have is being ignored." % prof_path)
        fix = (' Set multimodal.mmproj_override to a full path ending in .gguf, or to '
               '"" to fall back to the active profile\'s mmproj.')
    else:
        fix = (" Place the file there, or point models.profiles.<active>.mmproj at it.")
    return ("mmproj configured but missing: %s (from %s). multimodal.enabled is true, "
            "so --mmproj will be omitted and no vision/audio encoder will load.%s%s"
            % (path, key, shadow, fix))


def validate(cfg):
    """Return (errors, warnings). Anything that would make the pipeline quietly
    wrong is an error; anything merely inadvisable is a warning."""
    errors, warnings = [], []
    remote = {role: is_remote(cfg, role) for role in REMOTE_ROLES}

    # A role served from elsewhere needs no local binary, and demanding one would
    # make a working remote config report an error about a file it never reads. The
    # reranker shares the embedder's build, so a local binary is needed unless every
    # role that would use one is remote.
    needs_binary = (not remote["embed"]) or (
        rerank_section(cfg).get("enabled") and not remote["rerank"])
    binary, how = chosen_binary(cfg)
    if needs_binary and not binary:
        errors.append("llama_server: %s" % how)
    elif needs_binary and binary and not os.path.isfile(binary):
        errors.append("llama-server binary not found: %s (from %s)" % (binary, how))

    profile, prof, err = active_profile(cfg)
    if err:
        errors.append(err)
    else:
        model = resolve(cfg, prof.get("path"))
        if remote["embed"]:
            # The weights live behind the endpoint, so there is nothing local to
            # read. The dimension the remote block declares is what the store's
            # fingerprint is built from, instead of a GGUF header.
            pass
        elif not model:
            errors.append("profile %s has no path" % profile)
        elif not os.path.isfile(model):
            errors.append("model not found: %s" % model)
        else:
            with open(model, "rb") as handle:
                if handle.read(4) != b"GGUF":
                    errors.append("%s does not start with GGUF magic bytes" % model)
        dim = prof.get("dimension", 0)
        if not isinstance(dim, int) or dim <= 0:
            errors.append("profile %s dimension must be a positive int" % profile)
        maxin = prof.get("max_input_tokens", 0)
        if maxin and maxin > 8192:
            warnings.append("max_input_tokens=%s exceeds the 8192 the model card "
                            "documents; the GGUF header's larger value is the base "
                            "train length, not a usable embedding length" % maxin)
        chunk = cfg.get("chunking", {}).get("max_tokens", 0)
        if chunk and maxin and chunk > maxin:
            errors.append("chunking.max_tokens=%s exceeds max_input_tokens=%s"
                          % (chunk, maxin))
        pre = prof.get("prefixes", {}) or {}
        if pre.get("enabled"):
            for field in ("query", "document"):
                if "{text}" not in pre.get(field, ""):
                    errors.append("prefixes.%s must contain {text}" % field)
            if "{title}" not in pre.get("document", ""):
                warnings.append("prefixes.document has no {title} placeholder")
        note = mmproj_advice(cfg, prof, remote["embed"])
        if note:
            warnings.append(note)
        if cfg.get("multimodal", {}).get("enabled") and not prof.get("supports_multimodal"):
            errors.append("multimodal.enabled is true but profile %s records "
                          "supports_multimodal false -- measure it with "
                          "rag_health_check before enabling" % profile)

    srv = cfg.get("llama_server", {}) or {}
    host = (srv.get("host") or "").strip()
    if host not in ("127.0.0.1", "localhost", "::1"):
        if not (srv.get("api_key") or srv.get("api_key_file")):
            errors.append("host %s is not loopback and no api_key is set" % host)
    port = int(srv.get("port") or 0)
    if not 1 <= port <= 65535:
        errors.append("llama_server.port %r is out of range" % port)

    gen = cfg.get("generator", {}) or {}
    if gen.get("enabled") and remote["generator"]:
        # Served from elsewhere; remote_problems() checks the endpoint, and a
        # local GGUF is not required to answer a chat request over HTTPS.
        pass
    elif gen.get("enabled"):
        if not (gen.get("model") or "").strip():
            errors.append("generator.enabled but generator.model is blank")
        if int(gen.get("port") or 0) == port:
            errors.append("generator.port equals the embedding port; they are "
                          "separate processes and cannot share one")

    rr = rerank_section(cfg)
    if rr.get("enabled") and remote["rerank"]:
        # Nothing local to load, no port to collide with, no host to warn about:
        # remote_problems() owns every check on a role served from elsewhere.
        pass
    elif rr.get("enabled"):
        rmodel = resolve(cfg, rr.get("model_path"))
        if not rmodel:
            errors.append("retrieval.rerank.enabled is true but model_path is "
                          "blank; the tool would have nothing to load")
        elif not os.path.isfile(rmodel):
            errors.append("rerank model not found: %s" % rmodel)
        else:
            with open(rmodel, "rb") as handle:
                if handle.read(4) != b"GGUF":
                    errors.append("%s does not start with GGUF magic bytes"
                                  % rmodel)
        rport = int(rr.get("port") or 0)
        if rport == port:
            errors.append("retrieval.rerank.port %s equals the embedding port. They "
                          "are separate processes holding separate models, and a "
                          "collision means the rerank tool talks to the embedder and "
                          "reads whatever comes back as a relevance score." % rport)
        if gen.get("enabled") and rport == int(gen.get("port") or 0):
            errors.append("retrieval.rerank.port %s equals the generator port; "
                          "same collision, different victim" % rport)
        rhost = (rr.get("host") or "127.0.0.1").strip()
        if rhost not in ("127.0.0.1", "localhost", "::1"):
            warnings.append("retrieval.rerank.host %s is not loopback, and this "
                            "section has no api_key of its own" % rhost)
        if not rr.get("auto_start") and not (rr.get("endpoint") or "").strip():
            warnings.append("retrieval.rerank has auto_start false and no external "
                            "endpoint, so every call reports the endpoint as "
                            "unreachable until someone starts it by hand")

    if not (cfg.get("security", {}) or {}).get("deny_globs"):
        warnings.append("security.deny_globs is empty; indexing will happily copy "
                        "credentials into a plaintext store")

    # A disabled PHI guard is a security posture change, not a tuning knob, so it
    # is surfaced on every rag_validate_config rather than sitting unread in a
    # JSON file. The guard defaults on, so a config written before the block
    # existed gets no warning -- only an explicit opt-out does.
    _pg = ((cfg.get("security") or {}).get("phi_guard") or {})
    if _pg.get("enabled") is False:
        warnings.append("security.phi_guard.enabled is false: subject data and "
                        "HIPAA identifiers will be written to the shared corpus "
                        "and copied to every contributor's index. Only set this "
                        "if the corpus provably holds no human-subject material")
    elif _pg.get("rules_off"):
        warnings.append("security.phi_guard.rules_off disables %d PHI rule(s): "
                        "%s. Run rag_scan_store_for_phi to see what they had been "
                        "catching" % (len(_pg["rules_off"]),
                                      ", ".join(str(r) for r in
                                                _pg["rules_off"])))
    if _pg.get("scan_private") is False:
        warnings.append("security.phi_guard.scan_private is false: private notes "
                        "will keep subject identifiers in this machine's "
                        "plaintext local store, where they are still retrieved "
                        "back into context")

    rt = cfg.get("runtime", {}) or {}
    ub = int(rt.get("ubatch_size") or 0)
    if ub and ub > int(rt.get("context_tokens") or 0):
        warnings.append("ubatch_size exceeds context_tokens")
    want = 2 * int(cfg.get("multimodal", {}).get("image_max_tokens") or 0)
    if want and ub < want:
        warnings.append("ubatch_size %s is below 2x multimodal.image_max_tokens; "
                        "llama-server will silently lower the vision budget" % ub)

    # Remote endpoints are validated last and additively, so a config that is fine
    # locally is never newly broken by this feature -- and one that points a role
    # at another machine is held to a stricter bar than a loopback daemon is.
    r_errors, r_warnings = remote_problems(cfg)
    errors.extend(r_errors)
    warnings.extend(r_warnings)

    return errors, warnings


def build_argv(cfg, device=None):
    """The exact llama-server command line, so it can be read before it runs.

    The VRAM policy is applied here rather than at the launch site, so that
    there is no way to obtain a command line without the policy having been
    consulted -- a flag applied by the caller instead would be one forgotten
    call away from silently overcommitting the card again.

    `device` accepts:
      None    -- compute the plan now (default; costs one nvidia-smi call plus a
                 cached --list-devices probe on first use)
      "skip"  -- leave runtime.gpu_layers and any --device in extra_args alone
      a dict   -- a plan already computed by device_plan(cfg), so the embedder
                 and the reranker share a single measurement
    """
    binary, _ = chosen_binary(cfg)
    profile, prof, _ = active_profile(cfg)
    srv = cfg.get("llama_server", {}) or {}
    rt = cfg.get("runtime", {}) or {}
    mm = cfg.get("multimodal", {}) or {}
    prof = prof or {}
    argv = [binary or "<no binary resolved>"]
    argv += ["-m", resolve(cfg, prof.get("path")) or "<no model>"]
    mmproj = resolve(cfg, mm.get("mmproj_override") or prof.get("mmproj") or "")
    # Gated on enabled, not merely on the file existing. Loading a projector is
    # what makes /props advertise modalities:true, so a config that says
    # "multimodal off" must not emit --mmproj -- otherwise the server reports
    # image support the embedding endpoint then silently ignores.
    if mmproj and os.path.isfile(mmproj) and mm.get("enabled"):
        argv += ["--mmproj", mmproj]
    argv += ["--embeddings", "--host", str(srv.get("host", "127.0.0.1")),
             "--port", str(srv.get("port", 8911))]
    for flag, key in (("-ngl", "gpu_layers"), ("-c", "context_tokens"),
                      ("-b", "batch_size"), ("-ub", "ubatch_size"),
                      ("-np", "parallel_slots"),
                      ("--embd-normalize", "embd_normalize"),
                      ("-to", "server_timeout_seconds")):
        if rt.get(key) not in (None, ""):
            argv += [flag, str(rt[key])]
    if (rt.get("pooling") or "auto").lower() != "auto":
        argv += ["--pooling", str(rt["pooling"])]
    if not rt.get("cont_batching", True):
        argv += ["--no-cont-batching"]
    if rt.get("flash_attn") in ("on", "off"):
        argv += ["--flash-attn", str(rt["flash_attn"])]
    if mm.get("enabled"):
        argv += ["--image-min-tokens", str(mm.get("image_min_tokens", 256)),
                 "--image-max-tokens", str(mm.get("image_max_tokens", 1024))]
    if srv.get("api_key"):
        argv += ["--api-key", "<redacted>"]
    if srv.get("no_ui", True):
        argv += ["--no-ui"]
    if srv.get("log_disable"):
        argv += ["--log-disable"]
    argv += [str(a) for a in (srv.get("extra_args") or [])]
    # Applied last, so a hand-written -ngl or --device in extra_args is replaced
    # rather than left to race the policy's own value on the same command line.
    argv = gpu_plan.apply_to_argv(argv, _device_decision(cfg, device))
    cwd = resolve(cfg, srv.get("working_directory")) or (
        os.path.dirname(binary) if binary else HERE)
    return argv, cwd


if __name__ == "__main__":
    cfg, source, err = load_config(sys.argv[1] if len(sys.argv) > 1 else None)
    if err:
        print("CONFIG ERROR: %s" % err)
        sys.exit(1)
    print("config source : %s" % source)
    print("platform      : %s" % platform_key())
    binary, how = chosen_binary(cfg)
    print("llama-server  : %s   (via %s)" % (binary, how))
    print("cwd           : %s" % (os.path.dirname(binary) if binary else HERE))
    name, prof, _ = active_profile(cfg)
    print("model profile : %s" % name)
    print("model         : %s" % resolve(cfg, (prof or {}).get("path")))
    paths = cfg.get("paths", {}) or {}
    co = cfg.get("collaboration", {}) or {}
    # These are the locations the server actually uses. The summary used to
    # derive the database from paths.store_dir, which no code reads -- so it
    # printed a database path that has never existed, next to a label claiming
    # store_dir held everything the server writes.
    print("shared (write): %s" % resolve(cfg, co.get("shared_dir")))
    print("read roots    : %s" % (", ".join(co.get("read_dirs") or [])
                                  or "(write location only)"))
    print("local index   : %s" % (resolve(cfg, co.get("local_index_dir"))
                                  or "(per-user app data, keyed by shared root)"))
    print("database file : %s" % (paths.get("database") or "rag.sqlite3"))
    print("media store   : %s" % resolve(cfg, paths.get("media_dir")))
    print("server log    : %s" % resolve(cfg, cfg["logging"]["server_log_file"]))
    argv, cwd = build_argv(cfg)
    print(" ".join('"%s"' % a if " " in a else a for a in argv))
    print("cwd would be  : %s" % cwd)
    decision = device_plan(cfg)
    print("\nDEVICE POLICY: %s" % decision.get("mode"))
    print("  %s" % decision.get("reason"))
    print("  models combined : %s MiB   threshold (%sx) : %s MiB"
          % (decision.get("model_mib_total"),
             (decision.get("policy") or {}).get("min_free_multiplier"),
             decision.get("threshold_mib")))
    for dev in decision.get("devices") or []:
        print("  %-9s %-32s total=%-5s free=%-5s %s%s"
              % (dev.get("id"), dev.get("name"), dev.get("total_mib"),
                 dev.get("free_mib"), dev.get("free_source"),
                 "" if dev.get("verified") else "  [NOT live-verified]"))
    for caveat in decision.get("caveats") or []:
        print("  ~ %s" % caveat)
    errors, warnings = validate(cfg)
    print("\nERRORS: %d" % len(errors))
    for e in errors:
        print("  ! %s" % e)
    print("WARNINGS: %d" % len(warnings))
    for w in warnings:
        print("  ~ %s" % w)
    # Informational, deliberately NOT a warning. multimodal.enabled=false is the
    # recommended setting on this stack, and a validator that flags a correct
    # config trains people to scroll past the warnings that matter.
    mm = cfg.get("multimodal", {}) or {}
    pp = resolve(cfg, mm.get("mmproj_override") or (prof or {}).get("mmproj") or "")
    if pp and os.path.isfile(pp) and not mm.get("enabled"):
        print("INFO: mmproj is present but multimodal.enabled=false, so --mmproj is"
              "\n  omitted and no vision/audio encoder loads. That is the recommended"
              "\n  setting: /embedding ignores image and audio input on b12651 anyway.")
    sys.exit(1 if errors else 0)


