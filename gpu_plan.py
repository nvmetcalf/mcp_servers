"""Decide whether each llama-server process runs on GPU or CPU, and which GPU.

The rule, and why it is shaped this way
---------------------------------------
A model that only just fits in VRAM is worse than a model on the CPU. The
surplus has to absorb the KV cache, the compute buffers, the vision encoder,
and whatever else the machine is holding, and when it does not fit llama.cpp
does not fail -- it silently spills, and the run gets slow in a way that looks
like a small model rather than a memory problem. So the policy is:

    use the GPU with the most free VRAM, if its free VRAM is at least
    `min_free_multiplier` (default 2.0) times the combined size of every
    model RAG will load. Otherwise use the CPU.

The 2x is the overhead allowance: one copy of the weights for the weights
themselves, one copy of headroom for everything the weights do not account
for. `extra_overhead_mib` adds a flat amount on top for a machine that has a
known second consumer of VRAM.

What "free" means, and why the source matters
---------------------------------------------
Two tools disagreed about the same card by an order of magnitude on the machine
this was built on: `nvidia-smi` reported 352 MiB free on a GTX 1050 Ti while
`llama-server --list-devices` reported 3614 MiB free on the same card at the
same moment. The Vulkan figure is a memory *budget*, not a live reading of what
is unallocated, and a policy that trusted it would put a 1.4 GB model set on a
card with 352 MiB free and then blame the model.

So a live measurement wins, and a device whose free memory cannot be measured
live is only considered when nothing verifiable exists at all. That ordering
matters more than it sounds: the iGPU on that same machine advertises 7462 MiB
of "free" shared system memory, which would beat every real number in the list
and lose on throughput. Verified-beats-unverified is what keeps an unmeasured
iGPU from outranking a measured discrete card.

Nothing here is CUDA-specific. The device list comes out of the binary that
will actually do the work (`--list-devices`), so a CUDA build reports CUDA
devices, a Vulkan build reports Vulkan devices, and dropping a different build
into the config changes the answer without a code change.
"""

import json
import os
import platform as _platform
import re
import subprocess
import sys
import time

MIB = 1024 * 1024
# --list-devices is a static enumeration; one probe per binary per process is
# enough. Free memory is NOT cached -- it is the whole question being asked.
_DEVICE_CACHE = {}

# "  Vulkan0: NVIDIA GeForce GTX 1050 Ti (4218 MiB, 3614 MiB free)"
_DEV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.+?)\s*\("
                    r"\s*([0-9]+)\s*MiB"
                    r"(?:\s*,\s*([0-9]+)\s*MiB\s*free)?\s*\)\s*$")
# nvidia-smi --query-gpu=name,memory.total,memory.free,utilization.gpu
_NVIDIA_ROW_RE = re.compile(r"^([^,]+?),\s*([0-9]+),\s*([0-9]+)"
                            r"(?:,\s*([0-9]+))?$")


def policy(cfg):
    """The device_policy section, with defaults applied.

    enabled defaults to True: the point of the module is that a fresh checkout
    does not silently overcommit a card. Set it false to hand -ngl back to the
    runtime section verbatim.
    """
    raw = (cfg or {}).get("device_policy", {}) or {}
    gpu_layers = raw.get("gpu_layers_on_gpu")
    return {
        "enabled": raw.get("enabled", True),
        "min_free_multiplier": float(raw.get("min_free_multiplier") or 2.0),
        "extra_overhead_mib": int(raw.get("extra_overhead_mib") or 0),
        "gpu_layers_on_gpu": 99 if gpu_layers in (None, "") else int(gpu_layers),
        "allow_unverified_backend_free": bool(
            raw.get("allow_unverified_backend_free", True)),
        "probe_timeout_seconds": float(raw.get("probe_timeout_seconds") or 25),
        "prefer_backend": (raw.get("prefer_backend") or "").strip() or None,
    }

def model_footprint(cfg, resolve):
    """Every model a RAG deployment will load, and the bytes it costs.

    Only models that will actually be loaded are counted. An mmproj that
    multimodal.enabled=false keeps out of the way is not a VRAM cost, and
    counting it would push a machine to CPU mode for memory it never needs. A
    disabled generator with a blank model path is not a cost either.
    """
    entries, total = [], 0
    models = (cfg.get("models", {}) or {})
    profiles = models.get("profiles", {}) or {}
    active = models.get("active", "")
    prof = profiles.get(active) or {}
    mm = cfg.get("multimodal", {}) or {}
    rr = (cfg.get("retrieval", {}) or {}).get("rerank", {}) or {}
    gen = cfg.get("generator", {}) or {}

    def add(role, raw_path, loaded, why):
        entry = {"role": role, "loaded": bool(loaded), "reason": why,
                 "bytes": None, "path": ""}
        path = resolve(raw_path) if raw_path else ""
        entry["path"] = path
        if path:
            try:
                entry["bytes"] = os.path.getsize(path)
            except OSError as exc:
                # A missing model is a config error that `validate` already
                # reports; here it must not become a silent zero, because a
                # zero would lower the threshold and win the GPU/CPU vote.
                entry["error"] = "unreadable: %s" % exc
        counts = bool(loaded and entry["bytes"])
        entries.append(entry)
        return counts, entry

    for role, raw, loaded, why in (
            ("embedding", prof.get("path"), True,
             "active profile %r" % (active or "(none)")),
            ("mmproj", mm.get("mmproj_override") or prof.get("mmproj") or "",
             bool(mm.get("enabled")),
             "multimodal.enabled=%s" % bool(mm.get("enabled"))),
            ("reranker", rr.get("model_path"), bool(rr.get("enabled")),
             "retrieval.rerank.enabled=%s" % bool(rr.get("enabled"))),
            ("generator", gen.get("model"), bool(gen.get("enabled")),
             "generator.enabled=%s" % bool(gen.get("enabled")))):
        counts, entry = add(role, raw, loaded, why)
        if counts:
            total += entry["bytes"]
        else:
            entry["counted"] = False
    for entry in entries:
        entry.setdefault("counted", True)
    return entries, total


def _run(argv, cwd, timeout):
    """Run a probe and return (stdout, None) or (None, error). Never raises."""
    try:
        done = subprocess.run(argv, cwd=cwd or None, timeout=timeout,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as exc:
        return None, "cannot run %s: %s" % (os.path.basename(argv[0]), exc)
    except subprocess.TimeoutExpired:
        return None, "%s did not exit within %ss" % (
            os.path.basename(argv[0]), timeout)
    text = (done.stdout or b"").decode("utf-8", "replace")
    if done.returncode != 0:
        return text, "%s exited with %s:\n%s" % (
            os.path.basename(argv[0]), done.returncode, text[-800:])
    return text, None


def nvidia_live():
    """Live per-card memory from nvidia-smi, or (None, why_not).

    None is not "no NVIDIA GPU". It is "this source did not answer", which is a
    different claim and is reported separately, because on an AMD-only box the
    absence is expected and on an NVIDIA box with a wedged driver it is a fault
    that should not quietly downgrade the whole policy.
    """
    out, err = _run(["nvidia-smi",
                     "--query-gpu=name,memory.total,memory.free,utilization.gpu",
                     "--format=csv,noheader,nounits"], None, 20)
    if out is None:
        return None, err
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _NVIDIA_ROW_RE.match(line)
        if not match:
            continue
        rows.append({"name": match.group(1).strip(),
                     "total_mib": int(match.group(2)),
                     "free_mib": int(match.group(3)),
                     "util_pct": (int(match.group(4))
                                  if match.group(4) else None)})
    if not rows:
        return None, "nvidia-smi answered but parsed to no GPU rows: %r" % out[:200]
    return rows, None


def _norm_name(name):
    """Fold vendor decoration so 'NVIDIA GeForce GTX 1050 Ti' matches the same
    card reported by a different tool.

    Vulkan appends the memory figure (already stripped by the caller's regex),
    WMI appends nothing, some drivers append '(GPU)' or a '#'. Case,
    punctuation and runs of spaces are all noise. Deliberately not fuzzy: a
    1050 Ti and a 1060 must not match, so only decoration is removed, never a
    digit.
    """
    text = re.sub(r"\(.*?\)", " ", name or "")
    text = re.sub(r"[^A-Za-z0-9 ]+", " ", text)
    return " ".join(text.split()).strip().lower()

def _binary_for_probe(cfg):
    """The config's own binary reference, resolved by the caller.

    Read straight out of the dict rather than through _rag_config.chosen_binary
    because _rag_config imports this module, and importing it back at module
    scope would be a cycle that leaves neither module importable on its own.
    """
    srv = cfg.get("llama_server", {}) or {}
    if (srv.get("binary_override") or "").strip():
        return srv["binary_override"], "binary_override"
    name = _platform.system().lower()
    key = "windows" if name.startswith("win") else (
        "macos" if name == "darwin" else "linux")
    return ((srv.get("binaries", {}) or {}).get(key) or ""), ("binaries[%s]" % key)


def llama_devices(binary, timeout=25):
    """(devices, None) or (None, error) from the binary's own --list-devices.

    Cached per binary path: which devices exist does not change while a process
    is alive, and re-spawning the binary on every plan() call would cost a
    model-free but still ~1s startup each time. Free memory is deliberately not
    cached here -- it is the question being asked.
    """
    key = binary or ""
    if key in _DEVICE_CACHE:
        return _DEVICE_CACHE[key]
    if not binary or not os.path.isfile(binary):
        return None, "no llama-server binary to probe at %r" % binary
    out, err = _run([binary, "--list-devices"], os.path.dirname(binary), timeout)
    if err:
        result = (None, err)
    else:
        devices = []
        for line in (out or "").splitlines():
            match = _DEV_RE.match(line)
            if not match:
                continue
            dev_id, name, total, free = match.groups()
            devices.append({"id": dev_id, "name": name.strip(),
                            "backend": re.match(r"[A-Za-z]+", dev_id).group(0),
                            "total_mib": int(total),
                            "backend_free_mib": int(free) if free else None})
        result = (devices, None) if devices else (
            None, "--list-devices parsed to no devices:\n%s" % (out or "")[:400])
    _DEVICE_CACHE[key] = result
    return result

def plan(cfg, resolve):
    """The full decision, as a JSON-safe dict. Never raises.

    `resolve` is a ONE-argument callable mapping a config path string to an
    absolute path -- pass `lambda text: _rag_config.resolve(cfg, text)`, not
    `_rag_config.resolve` itself, which takes (cfg, text) and would raise
    TypeError on the first model path. Taking a callable rather than importing
    the resolver keeps this module free of _rag_config, which imports this one.

    mode is one of:
      gpu     -- offload to devices[chosen].id with -ngl gpu_layers_on_gpu
      cpu     -- -ngl 0 --device none
      manual  -- device_policy.enabled is false; argv is left exactly as the
                 runtime section wrote it
      blocked -- no decision could be made on evidence; applied as cpu, with
                 the reason naming what was missing
    """
    pol = policy(cfg)
    started = time.time()
    out = {"mode": "blocked", "device": "none", "ngl": 0, "policy": pol,
           "models": [], "model_bytes_total": 0, "model_mib_total": 0,
           "threshold_mib": 0, "devices": [], "chosen": None, "reason": "",
           "caveats": [], "sources": {}, "basis": None,
           "measured_free_mib": None, "devices_ranked": []}
    if not pol["enabled"]:
        out.update(mode="manual", device=None, ngl=None,
                   reason="device_policy.enabled is false, so runtime.gpu_layers "
                          "and any --device in llama_server.extra_args are used "
                          "verbatim.")
        return out

    entries, total_bytes = model_footprint(cfg, resolve)
    out["models"] = entries
    out["model_bytes_total"] = total_bytes
    out["model_mib_total"] = int(round(total_bytes / float(MIB)))
    threshold = int(round(out["model_mib_total"] * pol["min_free_multiplier"]
                          + pol["extra_overhead_mib"]))
    out["threshold_mib"] = threshold
    unsized = [e["role"] for e in entries if e["loaded"] and not e.get("bytes")]
    if unsized:
        # A model we intend to load but cannot size makes the threshold smaller
        # than the truth. Proceeding is fine, silently under-stating is not.
        out["caveats"].append(
            "cannot size the model for: %s. The threshold was computed without "
            "it, so it under-states what RAG needs." % ", ".join(unsized))
    if total_bytes <= 0:
        out["reason"] = ("no loadable model could be sized, so there is no "
                         "threshold to meet. Refusing to guess a device.")
        return out

    raw_binary, how = _binary_for_probe(cfg)
    binary = resolve(raw_binary)
    devices, derr = llama_devices(binary, pol["probe_timeout_seconds"])
    out["sources"]["list_devices"] = {"binary": binary, "via": how,
                                      "ok": derr is None, "error": derr}
    if devices is None:
        out["caveats"].append("could not enumerate devices from the binary: %s"
                              % derr)
        out["reason"] = "device enumeration failed; defaulting to CPU."
        return out

    live, nerr = nvidia_live()
    out["sources"]["nvidia_smi"] = {"ok": live is not None, "error": nerr,
                                    "gpus": live or []}
    by_name = {}
    for row in (live or []):
        by_name[_norm_name(row["name"])] = row

    for dev in devices:
        row = by_name.get(_norm_name(dev["name"]))
        rec = dict(dev)
        rec["live_free_mib"] = row["free_mib"] if row else None
        rec["util_pct"] = row.get("util_pct") if row else None
        if row is not None:
            rec.update(free_mib=row["free_mib"], verified=True,
                       free_source="nvidia-smi (live)")
        elif (dev["backend_free_mib"] is not None
              and pol["allow_unverified_backend_free"]):
            rec.update(free_mib=dev["backend_free_mib"], verified=False,
                       free_source="%s --list-devices (budget, NOT a live "
                                   "reading)" % dev["backend"])
        else:
            rec.update(free_mib=None, verified=False, free_source=None)
        out["devices"].append(rec)

    # CPU is not a candidate device; it is the fallback this function returns.
    gpus = [d for d in out["devices"] if d["backend"].upper() != "CPU"]
    pool = [d for d in gpus if d["verified"] and d["free_mib"] is not None]
    basis = "live measurement"
    if not pool and pol["allow_unverified_backend_free"]:
        pool = [d for d in gpus if d["free_mib"] is not None]
        basis = "backend-reported budget (no live source available)"
        if pool:
            out["caveats"].append(
                "no live free-memory source answered (%s), so this decision rests "
                "on the backend's own budget figure, which on at least one machine "
                "here overstates free VRAM by roughly 10x. Set "
                "device_policy.allow_unverified_backend_free=false to require a "
                "live reading instead of trusting it." % (nerr or "nvidia-smi absent"))
    out["basis"] = basis

    if pol["prefer_backend"]:
        want = pol["prefer_backend"].upper()
        pinned = [d for d in pool if d["backend"].upper() == want]
        if pinned:
            pool = pinned
        else:
            out["caveats"].append("device_policy.prefer_backend=%r matched no "
                                  "candidate device; ranked without it."
                                  % pol["prefer_backend"])
    if not pool:
        out["reason"] = ("no GPU has a usable free-memory reading (%d GPU device(s) "
                         "seen, %d with a live measurement). Falling back to CPU."
                         % (len(gpus), len([d for d in gpus if d["verified"]])))
        return out

    ranked = sorted(pool, key=lambda d: (-d["free_mib"], -d["total_mib"]))
    best = ranked[0]
    out["chosen"] = best["id"]
    out["devices_ranked"] = [d["id"] for d in ranked]
    out["measured_free_mib"] = best["free_mib"]
    if best["free_mib"] >= threshold:
        out["mode"] = "gpu"
        out["device"] = best["id"]
        out["ngl"] = pol["gpu_layers_on_gpu"]
        out["reason"] = ("%s has %s MiB free by %s, at least %sx the %s MiB of "
                         "combined RAG models (%s MiB threshold)."
                         % (best["id"], best["free_mib"], best["free_source"],
                            pol["min_free_multiplier"], out["model_mib_total"],
                            threshold))
    else:
        out["mode"] = "cpu"
        out["device"] = "none"
        out["ngl"] = 0
        out["reason"] = ("%s is the emptiest GPU at %s MiB free by %s, below the "
                         "%s MiB threshold (%sx of %s MiB of combined models). CPU "
                         "mode avoids spilling."
                         % (best["id"], best["free_mib"], best["free_source"],
                            threshold, pol["min_free_multiplier"],
                            out["model_mib_total"]))
    out["elapsed_seconds"] = round(time.time() - started, 3)
    return out


_NGL_FLAGS = ("-ngl", "--gpu-layers", "--n-gpu-layers")
_DEV_FLAGS = ("--device", "-dev", "--device-draft", "-devd")


def apply_to_argv(argv, decision):
    """Rewrite an argv list to match the decision. Returns a new list.

    The existing -ngl is removed rather than overridden. Two -ngl on one command
    line is a last-one-wins race that reads fine in a log and never says which
    value the process actually honoured, and runtime.gpu_layers is 99 today --
    leaving it in front of an appended 0 would be exactly that race.
    """
    if decision.get("mode") == "manual":
        return list(argv)
    out, skip = [], 0
    for token in argv:
        if skip:
            skip -= 1
            continue
        if token in _NGL_FLAGS + _DEV_FLAGS:
            skip = 1  # drop the flag and the value that follows it
            continue
        if any(token.startswith(flag + "=")
               for flag in _NGL_FLAGS + _DEV_FLAGS):
            continue
        out.append(token)
    ngl = decision.get("ngl")
    if ngl is not None:
        out += ["-ngl", str(ngl)]
    if decision.get("device"):
        out += ["--device", str(decision["device"])]
    return out


def summary(decision):
    """One line for a log or a tool payload."""
    return "%s: %s" % (decision.get("mode"), decision.get("reason"))


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    # Imported for _rag_config.resolve and _rag_config.load_config. Importing it
    # also re-wraps sys.stdout as utf-8, which is why this block does not wrap it
    # again: two TextIOWrappers over one buffer means the first one is garbage
    # collected and closes the fd out from under the second, and every print
    # after that dies with "I/O operation on closed file".
    import _rag_config

    cfg, source, err = _rag_config.load_config(
        sys.argv[1] if len(sys.argv) > 1 else None)
    if err:
        print("CONFIG ERROR: %s" % err)
        sys.exit(1)
    print("config source: %s" % source)
    print(json.dumps(plan(cfg, lambda text: _rag_config.resolve(cfg, text)),
                     indent=2, default=str))





