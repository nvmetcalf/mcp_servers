"""The VRAM device policy is honoured, including that CPU fallback really fires.

Why this is a gate and not just a code path
-------------------------------------------
Every failure mode of a device policy produces a plausible number and no error.
A policy that always answers "gpu" overcommits the card and the run gets slow;
one that always answers "cpu" costs an order of magnitude of throughput and
still returns correct embeddings; one that ranks an iGPU above a discrete card
because the iGPU advertises more "free" shared memory looks like it optimised
something. None of those raise. The only thing that separates them is the
arithmetic, so the arithmetic is what gets pinned here, against synthetic
measurements rather than whatever the machine happens to be doing.

The probes are injected, not real: `llama_devices` and `nvidia_live` are
swapped for fixed tables so a card's free memory can be set to exactly the
threshold minus one. A test that measured live hardware could not test the
boundary, and the boundary is the entire policy.
"""

import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402
import gpu_plan  # noqa: E402

MIB = 1024 * 1024
SIZES = {"emb.gguf": 300 * MIB, "mmproj.gguf": 500 * MIB,
         "rr.gguf": 600 * MIB, "gen.gguf": 700 * MIB}


class _FakePath(object):
    def __init__(self, sizes):
        self._sizes = sizes

    def getsize(self, path):
        if path not in self._sizes:
            # Must raise what the real os.path.getsize raises. An unknown path
            # here is the "model file unreadable" case, and gpu_plan catches
            # OSError specifically -- a KeyError would escape and the test for
            # that path would pass by crashing instead of by deciding.
            raise OSError(2, "No such file or directory", path)
        return self._sizes[path]

    def isfile(self, path):
        return path in self._sizes

    def dirname(self, path):
        return os.path.dirname(path)


class _FakeOS(object):
    """Only what gpu_plan touches, with getsize served from a table.

    Patched onto the module rather than onto the real os, so nothing outside
    this gate sees a lying filesystem.
    """

    name = "posix"

    def __init__(self, sizes):
        self.path = _FakePath(sizes)


def resolve(text):
    return text or ""


def cfg(embed=True, mmproj_on=True, rerank_on=True, gen_on=False, **policy):
    return {
        "models": {"active": "p", "profiles": {"p": {"path": "emb.gguf",
                                                     "mmproj": "mmproj.gguf"}}},
        "multimodal": {"enabled": mmproj_on},
        "retrieval": {"rerank": {"enabled": rerank_on,
                                 "model_path": "rr.gguf"}},
        "generator": {"enabled": gen_on, "model": "gen.gguf" if gen_on else ""},
        "llama_server": {"binaries": {"posix": "llama-server"}},
        "device_policy": policy or None,
    }


def devices(*rows):
    return list(rows)


def dev(dev_id, name, total, free=None):
    return {"id": dev_id, "name": name, "backend": dev_id.rstrip("0123456789"),
            "total_mib": total, "backend_free_mib": free}


def run_plan(plan_cfg, devs, live=None, sizes=None):
    """plan() against injected probes. Restores the module afterwards."""
    real_os, real_dev, real_nvidia = (gpu_plan.os, gpu_plan.llama_devices,
                                      gpu_plan.nvidia_live)
    gpu_plan.os = _FakeOS(sizes or SIZES)
    gpu_plan.llama_devices = lambda binary, timeout=25: (devs, None)
    gpu_plan.nvidia_live = lambda: (live, None) if live is not None \
        else (None, "injected: no nvidia-smi")
    try:
        return gpu_plan.plan(plan_cfg, resolve)
    finally:
        gpu_plan.os, gpu_plan.llama_devices = real_os, real_dev
        gpu_plan.nvidia_live = real_nvidia

def expect(gate, name, condition, detail):
    if not condition:
        gate.fail("%s -- %s" % (name, detail))


def main():
    gate = gl.Gate("device policy")
    NVIDIA = {"name": "NVIDIA X", "total_mib": 4096, "free_mib": 4000,
              "util_pct": 0}

    def selftest():
        probe = gl.Gate("probe")
        expect(probe, "a false condition", 4000 >= 2800 and False,
               "expect() must record this")
        if probe.ok:
            raise AssertionError("expect() accepted a false condition, so every "
                                 "check below could pass while meaning nothing")
        spared = gl.Gate("probe2")
        expect(spared, "a true condition", True, "unused")
        if not spared.ok:
            raise AssertionError("expect() failed a true condition")
        return ("checker fires on a false condition and spares a true one; "
                "probes are injected so the 2x boundary is testable")

    gate.run_selftest(selftest)

    # Default footprint: embedding 300 + mmproj 500 + reranker 600 = 1400 MiB,
    # so the threshold is 2800 MiB. Every number below reads against that.
    base = run_plan(cfg(), [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                    live=[dict(NVIDIA, free_mib=4000)])
    expect(gate, "combined footprint", base["model_mib_total"] == 1400,
           "got %s, expected 1400" % base["model_mib_total"])
    expect(gate, "threshold is 2x", base["threshold_mib"] == 2800,
           "got %s, expected 2800" % base["threshold_mib"])
    expect(gate, "gpu when free exceeds threshold", base["mode"] == "gpu",
           "got %r at 4000 free" % base["mode"])
    expect(gate, "gpu sets ngl",
           base["ngl"] == 99 and base["device"] == "Vulkan0",
           "got ngl=%r device=%r" % (base["ngl"], base["device"]))

    just_under = run_plan(cfg(), [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                          live=[dict(NVIDIA, free_mib=2799)])
    expect(gate, "cpu one MiB under the bar", just_under["mode"] == "cpu",
           "got %r at 2799 free against a 2800 threshold" % just_under["mode"])
    expect(gate, "cpu sets ngl 0 and device none",
           just_under["ngl"] == 0 and just_under["device"] == "none",
           "got ngl=%r device=%r" % (just_under["ngl"], just_under["device"]))
    exact = run_plan(cfg(), [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                     live=[dict(NVIDIA, free_mib=2800)])
    expect(gate, "boundary is inclusive", exact["mode"] == "gpu",
           "got %r at exactly the threshold" % exact["mode"])

    two = run_plan(cfg(), [dev("Vulkan0", "NVIDIA X", 4218, 3614),
                           dev("Vulkan1", "NVIDIA Y", 8192, 7000)],
                   live=[dict(NVIDIA, free_mib=3000),
                         {"name": "NVIDIA Y", "total_mib": 8192,
                          "free_mib": 5000, "util_pct": 0}])
    expect(gate, "picks the GPU with the most free VRAM",
           two["chosen"] == "Vulkan1", "got %r" % two["chosen"])
    expect(gate, "ranking is descending by free",
           two["devices_ranked"] == ["Vulkan1", "Vulkan0"],
           "got %r" % two["devices_ranked"])

    # The trap this module exists for. An iGPU reports a huge budget of shared
    # system memory; if it can outrank a measured discrete card, the policy
    # picks the slower device on a number that was never a measurement.
    trap = run_plan(cfg(), [dev("Vulkan0", "NVIDIA X", 4218, 3614),
                            dev("Vulkan1", "Intel Y", 8125, 7462)],
                    live=[dict(NVIDIA, free_mib=500)])
    expect(gate, "unverified iGPU cannot outrank a measured card",
           trap["chosen"] == "Vulkan0" and trap["mode"] == "cpu",
           "got chosen=%r mode=%r" % (trap["chosen"], trap["mode"]))
    expect(gate, "unverified device is excluded from ranking",
           trap["devices_ranked"] == ["Vulkan0"], "got %r" % trap["devices_ranked"])

    nover = run_plan(cfg(), [dev("Vulkan1", "Intel Y", 8125, 7462)])
    expect(gate, "unverified is still usable when nothing is measured",
           nover["mode"] == "gpu" and nover["chosen"] == "Vulkan1",
           "got %r on an AMD-only style machine with no nvidia-smi" % nover["mode"])
    expect(gate, "and it says the number is not a measurement",
           any("budget" in c for c in nover["caveats"]),
           "caveats were %r" % nover["caveats"])
    strict = run_plan(cfg(allow_unverified_backend_free=False),
                      [dev("Vulkan1", "Intel Y", 8125, 7462)])
    expect(gate, "strict mode refuses to trust a budget figure",
           strict["mode"] == "blocked" and strict["ngl"] == 0,
           "got %r ngl=%r" % (strict["mode"], strict["ngl"]))

    off = run_plan(cfg(enabled=False), [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                   live=[dict(NVIDIA, free_mib=4000)])
    expect(gate, "enabled=false leaves the config alone",
           off["mode"] == "manual" and off["device"] is None
           and off["ngl"] is None, "got %r" % off)

    argv = ["llama-server", "-m", "m.gguf", "--embeddings", "-ngl", "99",
            "--device", "Vulkan0", "--no-ui"]
    cpu_argv = gpu_plan.apply_to_argv(argv, just_under)
    expect(gate, "the configured -ngl is removed, not shadowed",
           cpu_argv.count("-ngl") == 1
           and cpu_argv[cpu_argv.index("-ngl") + 1] == "0", "got %r" % cpu_argv)
    expect(gate, "the stale --device is replaced",
           cpu_argv.count("--device") == 1
           and cpu_argv[cpu_argv.index("--device") + 1] == "none"
           and "Vulkan0" not in cpu_argv, "got %r" % cpu_argv)
    gpu_argv = gpu_plan.apply_to_argv(argv, base)
    expect(gate, "gpu decision pins the chosen device",
           gpu_argv[gpu_argv.index("--device") + 1] == "Vulkan0"
           and gpu_argv[gpu_argv.index("-ngl") + 1] == "99", "got %r" % gpu_argv)
    expect(gate, "manual leaves argv untouched",
           gpu_plan.apply_to_argv(argv, off) == argv, "argv was rewritten")
    expect(gate, "no flag is duplicated",
           len([t for t in gpu_argv if t == "-ngl"]) == 1
           and len([t for t in gpu_argv if t == "--device"]) == 1,
           "got %r" % gpu_argv)

    mmoff = run_plan(cfg(mmproj_on=False),
                     [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                     live=[dict(NVIDIA, free_mib=4000)])
    expect(gate, "an mmproj that will not load is not charged to VRAM",
           mmoff["model_mib_total"] == 900, "got %s" % mmoff["model_mib_total"])
    withgen = run_plan(cfg(gen_on=True), [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                       live=[dict(NVIDIA, free_mib=4000)])
    expect(gate, "enabling the generator raises the bar it must clear",
           withgen["model_mib_total"] == 2100
           and withgen["threshold_mib"] == 4200 and withgen["mode"] == "cpu",
           "got %s MiB / %s threshold / %s"
           % (withgen["model_mib_total"], withgen["threshold_mib"],
              withgen["mode"]))
    overhead = run_plan(cfg(extra_overhead_mib=500),
                        [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                        live=[dict(NVIDIA, free_mib=4000)])
    expect(gate, "extra_overhead_mib adds to the threshold",
           overhead["threshold_mib"] == 3300, "got %s" % overhead["threshold_mib"])
    loose = run_plan(cfg(min_free_multiplier=1.0),
                     [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                     live=[dict(NVIDIA, free_mib=1500)])
    expect(gate, "min_free_multiplier is honoured",
           loose["threshold_mib"] == 1400 and loose["mode"] == "gpu",
           "got %s / %s" % (loose["threshold_mib"], loose["mode"]))

    partial = cfg()
    partial["retrieval"]["rerank"]["model_path"] = "gone.gguf"
    unsized = run_plan(partial, [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                       live=[dict(NVIDIA, free_mib=4000)])
    expect(gate, "a model that cannot be sized is announced, not counted as zero",
           any("reranker" in c for c in unsized["caveats"]),
           "caveats were %r" % unsized["caveats"])

    both = run_plan(cfg(prefer_backend="CUDA"),
                    [dev("Vulkan0", "NVIDIA X", 4218, 3614),
                     dev("CUDA0", "NVIDIA Z", 4218, 3614)],
                    live=[dict(NVIDIA, free_mib=5000),
                          {"name": "NVIDIA Z", "total_mib": 4096,
                           "free_mib": 3000, "util_pct": 0}])
    expect(gate, "prefer_backend pins the backend even against more free VRAM",
           both["chosen"] == "CUDA0", "got %r" % both["chosen"])
    bogus = run_plan(cfg(prefer_backend="Metal"),
                     [dev("Vulkan0", "NVIDIA X", 4218, 3614)],
                     live=[dict(NVIDIA, free_mib=4000)])
    expect(gate, "a prefer_backend that matches nothing says so",
           bogus["chosen"] == "Vulkan0"
           and any("Metal" in c for c in bogus["caveats"]),
           "got %r caveats %r" % (bogus["chosen"], bogus["caveats"]))

    # --- the decision must reach the payloads, not only the command line -------
    # A policy that decides correctly and reports nothing is undiagnosable: the only
    # symptom of a CPU fallback is "it got slow", and nothing says why. These check
    # the reporting surface with the probes still faked, so they do not depend on
    # what this machine's card happens to be doing.
    try:
        import rag_tools
    except Exception as exc:  # noqa: BLE001 - reported, never hidden
        gate.fail("rag_tools will not import, so its device reporting cannot be "
                  "checked: %s" % exc)
    else:
        real_plan = rag_tools._rag_config.device_plan
        rag_tools._rag_config.device_plan = lambda _cfg: {
            "mode": "cpu", "device": "none", "ngl": 0, "reason": "below threshold",
            "model_mib_total": 1434, "threshold_mib": 2868,
            "measured_free_mib": 100, "basis": "live measurement",
            "caveats": ["c"], "devices": [{"huge": "per-device breakdown"}]}
        summary = rag_tools._device_summary({})
        expect(gate, "_device_summary carries the numbers that decided it",
               summary.get("mode") == "cpu" and summary.get("ngl") == 0
               and summary.get("threshold_mib") == 2868
               and summary.get("measured_free_mib") == 100,
               "got %r" % summary)
        expect(gate, "_device_summary leaves the per-device breakdown out",
               "devices" not in summary, "got %r" % sorted(summary))
        rag_tools._rag_config.device_plan = real_plan

        rag_tools._LAST_DEVICE.clear()
        rag_tools._record_device("embed", {"mode": "gpu", "device": "Vulkan0",
                                           "ngl": 99})
        rag_tools._record_device("rerank", {"mode": "cpu", "device": "none",
                                            "ngl": 0})
        split = rag_tools._last_launch_block()
        expect(gate, "two different modes are reported as a split rig",
               split["split_rig"] is True
               and "embed=gpu" in split.get("split_rig_note", "")
               and "rerank=cpu" in split.get("split_rig_note", ""),
               "got %r" % split)

        rag_tools._LAST_DEVICE.clear()
        rag_tools._record_device("embed", {"mode": "gpu", "device": "Vulkan0",
                                           "ngl": 99})
        rag_tools._record_reuse("rerank", "http://127.0.0.1:8913")
        reused = rag_tools._last_launch_block()
        expect(gate, "a reused daemon is not counted as a second mode",
               reused["split_rig"] is False and "split_rig_note" not in reused,
               "got %r" % reused)
        expect(gate, "a reused slot says unknown instead of guessing a mode",
               reused["last_launch"]["rerank"]["mode"] is None
               and reused["last_launch"]["rerank"]["reused"] is True,
               "got %r" % reused["last_launch"]["rerank"])
        expect(gate, "the lean block keeps the payload small",
               "reason" not in reused["last_launch"]["embed"],
               "got %r" % reused["last_launch"]["embed"])
        expect(gate, "the full block carries the reason that explains a fallback",
               "reason" in rag_tools._last_launch_block(
                   full=True)["last_launch"]["embed"],
               "the reason is what makes a CPU choice self-explaining")

        rag_tools._LAST_DEVICE.clear()
        rag_tools._record_device("embed", None)
        expect(gate, "a non-dict decision is ignored rather than raising",
               "embed" not in rag_tools._LAST_DEVICE,
               "got %r" % rag_tools._LAST_DEVICE)
        rag_tools._LAST_DEVICE.clear()

        with io.open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "rag_tools.py"), encoding="utf-8") as handle:
            src = handle.read()
        expect(gate, "rag_report_store still surfaces the device decision",
               '"device_policy": device' in src,
               "the wiring is gone, so a store report cannot explain a slow sweep")
        expect(gate, "rag_health_check still surfaces the device decision",
               'report["llama_server"]["device_policy"] = decision' in src,
               "the wiring is gone, so health cannot explain a slow embed")

    gate.summary("2x rule honoured at the boundary and both sides of it; "
                 "unverified memory cannot outrank a live reading; -ngl/--device "
                 "rewritten exactly once; only loaded models charged; the decision "
                 "reaches health and the store report, and a reused daemon is "
                 "reported as unknown rather than as a policy match")
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())


