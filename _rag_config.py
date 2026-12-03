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

import gpu_plan

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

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


def validate(cfg):
    """Return (errors, warnings). Anything that would make the pipeline quietly
    wrong is an error; anything merely inadvisable is a warning."""
    errors, warnings = [], []

    binary, how = chosen_binary(cfg)
    if not binary:
        errors.append("llama_server: %s" % how)
    elif not os.path.isfile(binary):
        errors.append("llama-server binary not found: %s (from %s)" % (binary, how))

    profile, prof, err = active_profile(cfg)
    if err:
        errors.append(err)
    else:
        model = resolve(cfg, prof.get("path"))
        if not model:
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
        mmproj = resolve(cfg, prof.get("mmproj") or "")
        if mmproj and not os.path.isfile(mmproj):
            warnings.append("mmproj configured but missing: %s" % mmproj)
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
    if gen.get("enabled"):
        if not (gen.get("model") or "").strip():
            errors.append("generator.enabled but generator.model is blank")
        if int(gen.get("port") or 0) == port:
            errors.append("generator.port equals the embedding port; they are "
                          "separate processes and cannot share one")

    rr = rerank_section(cfg)
    if rr.get("enabled"):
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

    rt = cfg.get("runtime", {}) or {}
    ub = int(rt.get("ubatch_size") or 0)
    if ub and ub > int(rt.get("context_tokens") or 0):
        warnings.append("ubatch_size exceeds context_tokens")
    want = 2 * int(cfg.get("multimodal", {}).get("image_max_tokens") or 0)
    if want and ub < want:
        warnings.append("ubatch_size %s is below 2x multimodal.image_max_tokens; "
                        "llama-server will silently lower the vision budget" % ub)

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
    store = cfg["paths"]["store_dir"]
    print("store dir     : %s" % resolve(cfg, store))
    print("database      : %s" % resolve(cfg, os.path.join(store,
                                                           cfg["paths"]["database"])))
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


