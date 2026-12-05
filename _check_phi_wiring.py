"""The PHI guard is LIVE in rag_tools, and no write path reaches the share unguarded.

Why this is a gate and not just a code path
-------------------------------------------
policy_guard.py was the cautionary case in this repo: implemented, smoke-tested,
and imported by nothing for months. A guard that exists but is not wired is worth
exactly what no guard is worth, and the failure is invisible -- every call still
returns a plausible success, because the only thing missing is a refusal. It is
wired now, and _check_policy_wiring.py is what keeps it wired. This gate still
owns the PHI path on its own, because the generic layer sees calls and arguments
and can never read the content of a shard, so no ledger rule could ever have
substituted for this one.

So the assertions here are about the wiring and the paths, not about the
detector's patterns (phi_guard.selftest() owns those). Three things get pinned:

  1. rag_tools binds phi_guard, and each shard-writing function calls it. A
     refactor that drops one call silently opens one path.
  2. A refusal writes nothing anywhere -- not the share, and not the outbox.
     Queueing PHI is a deferred disclosure: the next sync hands it to every
     contributor, so a "successful" queued write is the leak, not the failure.
  3. The outbox drain re-checks on the way OUT. Records queued before the guard
     existed are still on disk, and without this they would be delivered to
     everyone the next time the share answers -- in a session where nobody wrote
     anything, which is why the hole is invisible from the write side alone.

Runs against a throwaway store under _scratch, never the real corpus. Fixture PHI
is invalid or reserved by construction (SSN ranges the SSA never issues, example.com
per RFC 2606, 555-01xx numbers), so this file is not itself a leak.
"""

import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

TMP = _workspace.join("_scratch", "phi_wiring_store")

PHI_TEXT = "pulled the T1 for MRN: 8847192 and scanned it same day"
OK_TEXT = ("the MNI peak landed at x=-24, y=-52, z=-8 with p=0.001 over n=42; "
           "the guard should allow this methods sentence")


def expect(gate, name, condition, detail):
    if not condition:
        gate.fail("%s -- %s" % (name, detail))


def cfg_with(**phi_overrides):
    phi = {"enabled": True, "scan_private": True, "rules_off": []}
    phi.update(phi_overrides)
    return {
        "collaboration": {
            "enabled": True,
            "shared_dir": os.path.join(TMP, "shared"),
            "local_index_dir": os.path.join(TMP, "local"),
            "user": "guardtest",
            "machine": "testbox",
            "queue_offline_writes": True,
            # The workspace sits on a network drive and the local SQLite index
            # refuses network paths, because SQLite over SMB corrupts. That
            # refusal is correct and unrelated to the guard, so the fixture opts
            # out rather than asserting against an unrelated failure.
            "refuse_network_local_index": False,
        },
        "security": {"phi_guard": phi},
    }


def files_under(folder):
    if not os.path.isdir(folder):
        return []
    out = []
    for base, _dirs, names in os.walk(folder):
        out += [os.path.join(base, n) for n in names]
    return out


def records_under(folder):
    """How many records the share holds. NOT the same as counting files.

    A shard is appended to, so delivering a record usually changes no file
    count at all. The first version of this gate asserted the drain had added no
    *file*, which would have passed happily even if the PHI record had been
    appended to the shard already sitting there -- the exact leak being tested.
    """
    total = 0
    for path in files_under(folder):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                total += sum(1 for line in handle if line.strip())
        except OSError:
            continue
    return total


def main():
    gate = gl.Gate("PHI guard wiring")

    def selftest():
        """The harness must be able to fail before its clean sheet means anything."""
        probe = gl.Gate("probe")
        expect(probe, "a false condition", 1 == 2, "expect() must record this")
        if probe.ok:
            raise AssertionError("expect() accepted a false condition, so every "
                                 "check below could pass while meaning nothing")
        spared = gl.Gate("probe2")
        expect(spared, "a true condition", True, "unused")
        if not spared.ok:
            raise AssertionError("expect() recorded a true condition as a failure")
        return True

    gate.run_selftest(selftest)

    import phi_guard
    import rag_tools

    if os.path.isdir(TMP):
        shutil.rmtree(TMP)
    os.makedirs(os.path.join(TMP, "shared"))

    print("== the guard is bound, not merely present ==")
    expect(gate, "rag_tools binds phi_guard",
           getattr(rag_tools, "phi_guard", None) is phi_guard,
           "imported by nothing, which is how policy_guard.py failed")
    expect(gate, "append_entry calls phi_guard_check",
           "phi_guard_check" in rag_tools.append_entry.__code__.co_names,
           rag_tools.append_entry.__code__.co_names)
    expect(gate, "publish_memory calls phi_guard_check",
           "phi_guard_check" in rag_tools.publish_memory.__code__.co_names,
           rag_tools.publish_memory.__code__.co_names)
    expect(gate, "drain_outbox calls phi_guard_check",
           "phi_guard_check" in rag_tools.drain_outbox.__code__.co_names,
           "queued records would ship to every contributor unchecked")
    expect(gate, "drain_outbox checks spooled memory shards",
           "_memory_shard_refusal" in rag_tools.drain_outbox.__code__.co_names,
           "a spooled memory shard would be copied to the share unchecked")

    print("== the tools an agent is told to call are registered ==")
    tools = rag_tools.mcp._tool_manager._tools
    for name in ("rag_check_deidentification", "rag_scan_store_for_phi"):
        expect(gate, "%s is registered" % name, name in tools,
               "the rules file tells agents to call a tool that does not exist")

    print("== a refusal leaves nothing behind ==")
    cfg = cfg_with()
    shared = cfg["collaboration"]["shared_dir"]
    outbox, problem = rag_tools.outbox_dir(cfg)
    expect(gate, "the outbox is reachable for the fixture", not problem, problem)

    bad = rag_tools._record(cfg, "put_note", source_id="note:phi-1",
                            text=PHI_TEXT, question="which subject?",
                            answer=PHI_TEXT, title="intake", visibility="shared")
    path, err = rag_tools.append_entry(cfg, bad)
    expect(gate, "PHI is refused", path is None and bool(err), err)
    expect(gate, "the refusal names the rule",
           bool(err) and "mrn_or_accession" in err, str(err)[:160])
    expect(gate, "the refusal is marked PHI_GUARD_REFUSED",
           "PHI_GUARD_REFUSED" in str(err), str(err)[:160])
    expect(gate, "no shard file was written", files_under(shared) == [],
           files_under(shared))
    expect(gate, "nothing was queued either",
           files_under(outbox) == [], files_under(outbox))

    good = rag_tools._record(cfg, "put_note", source_id="note:ok-1",
                             text=OK_TEXT, question="where did the peak land?",
                             answer=OK_TEXT, title="peak coords",
                             visibility="shared")
    path, err = rag_tools.append_entry(cfg, good)
    expect(gate, "ordinary methods text is allowed", path is not None, err)
    expect(gate, "allowing it produced exactly one shard",
           len(files_under(shared)) == 1, files_under(shared))


    print("== the queue cannot smuggle a pre-guard record out ==")
    # Written by hand, exactly as a record queued before the guard existed would
    # look: already on disk, already trusted by whoever put it there.
    smuggle = os.path.join(outbox, "pre-guard.jsonl")
    with open(smuggle, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"kind": "put_note", "ts": "2019-04-05T00:00:00Z",
                                 "visibility": "shared",
                                 "text": PHI_TEXT}) + "\n")
    before = records_under(shared)
    summary = rag_tools.drain_outbox(cfg)
    expect(gate, "the drain reported the record as blocked",
           summary.get("records_blocked") == 1, summary)
    expect(gate, "the blocked record was not counted as delivered",
           summary.get("delivered") == 0, summary)
    expect(gate, "nothing new reached the share",
           records_under(shared) == before, records_under(shared))
    expect(gate, "the note says why without echoing the identifier",
           any("subject data" in n for n in summary["notes"])
           and "8847192" not in json.dumps(summary["notes"]), summary["notes"])

    clean_q = os.path.join(outbox, "clean.jsonl")
    with open(clean_q, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"kind": "put_note", "ts": "2019-04-05T00:00:00Z",
                                 "visibility": "shared",
                                 "text": OK_TEXT}) + "\n")
    summary2 = rag_tools.drain_outbox(cfg)
    expect(gate, "a clean queued record still drains",
           summary2.get("delivered") == 1, summary2)
    expect(gate, "and the guard did not become a queue blocker",
           records_under(shared) == before + 1, records_under(shared))

    print("== control: the same record DOES ship when the guard is off ==")
    # Without this, "nothing new reached the share" could be passing because the
    # drain does not work in this fixture at all rather than because the guard
    # refused. A guard test with no positive control cannot tell those apart, and
    # only one of them is a pass.
    off_cfg2 = cfg_with(enabled=False)
    control_q = os.path.join(outbox, "control.jsonl")
    with open(control_q, "w", encoding="utf-8") as handle:
        handle.write(json.dumps({"kind": "put_note", "ts": "2019-04-05T00:00:00Z",
                                 "visibility": "shared",
                                 "text": PHI_TEXT}) + "\n")
    control = rag_tools.drain_outbox(off_cfg2)
    expect(gate, "control: disabled guard delivers the identical record",
           control.get("delivered") == 1 and records_under(shared) == before + 2,
           "delivered=%r records=%d expected=%d" % (control.get("delivered"),
                                                    records_under(shared),
                                                    before + 2))

    print("== configuration is still the only way to relax it ==")
    off_cfg = cfg_with(rules_off=["mrn_or_accession"])
    off_path, off_err = rag_tools.append_entry(
        off_cfg, rag_tools._record(off_cfg, "put_note", source_id="note:phi-2",
                                   text=PHI_TEXT, visibility="shared"))
    expect(gate, "rules_off in config is honoured", off_path is not None, off_err)
    dis_cfg = cfg_with(enabled=False)
    dis_path, dis_err = rag_tools.append_entry(
        dis_cfg, rag_tools._record(dis_cfg, "put_note", source_id="note:phi-3",
                                   text=PHI_TEXT, visibility="shared"))
    expect(gate, "enabled false is honoured", dis_path is not None, dis_err)
    expect(gate, "there is no per-call override parameter",
           "rules_off" not in rag_tools.append_entry.__code__.co_varnames,
           "a caller-supplied override is the argument passed once and then forever")
    priv_path, priv_err = rag_tools.append_entry(
        cfg, rag_tools._record(cfg, "put_note", source_id="note:phi-4",
                               text=PHI_TEXT, visibility="private"))
    expect(gate, "private writes are scanned too",
           priv_path is None and bool(priv_err), priv_err)

    print("== the detector's own verdict ==")
    st = phi_guard.selftest()
    expect(gate, "selftest passes", st["pass"], st)
    expect(gate, "no evidence leaks", st["evidence_leaks"] == 0, st)
    expect(gate, "no rule description carries an identifier literal",
           st["descriptions_with_identifier_literals"] == [],
           st["descriptions_with_identifier_literals"])
    expect(gate, "refusal coverage has not shrunk",
           st["must_refuse_total"] >= 35, st["must_refuse_total"])
    expect(gate, "allow coverage has not shrunk",
           st["must_pass_total"] >= 33, st["must_pass_total"])

    shutil.rmtree(TMP, ignore_errors=True)
    gate.summary("guard bound to rag_tools and called by append_entry, "
                 "publish_memory and the outbox drain; a refusal writes neither "
                 "shard nor queue; a record queued before the guard existed is "
                 "blocked on delivery instead of shipped to every contributor; "
                 "clean text still writes and still drains; only configuration "
                 "relaxes a rule, and no rule description leaks what it matches")
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())

