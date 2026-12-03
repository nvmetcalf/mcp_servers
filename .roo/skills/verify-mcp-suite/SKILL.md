---
name: verify-mcp-suite
description: Run the 21-gate verification suite for these MCP servers and interpret the result. Use when asked to verify, re-run, or diagnose the test suite, when a run seems to stop early, or when a gate fails. Covers detached execution, distinguishing an interrupted run from a failed one, and telling a missing gate script apart from a passing one.
---

# Running the Verification Suite

`python _verify_all.py` runs twenty-one gates over eighteen servers. A full run takes
roughly ten minutes. `python _verify_all.py --only hygiene` runs the subset whose
label or script matches that word, which is the fast loop when you are iterating on
one gate.

## Never poll a running suite

Issuing another foreground `run_commands` call **stops the command that is still
running**. Polling "is it done yet?" therefore kills the suite every time. This is
the single most common cause of a mysterious partial run, and it is also why a
`Start-Process` launch that you then follow with any other command can come back
with a zero-byte output file.

Launch detached instead:

```powershell
Start-Process -FilePath python -ArgumentList '_verify_all.py' `
  -WorkingDirectory 'Z:\Projects\mcp_servers' -WindowStyle Hidden `
  -RedirectStandardOutput '_scratch\va.txt' -RedirectStandardError '_scratch\va_err.txt'
```

Then wait with one long `Start-Sleep` and read `_scratch/_verify_report.txt`.

## Read the trailer, it is the whole verdict

```
[RUN STARTED] pid=... gates=21
[PASS] ... one line per gate
[RUN COMPLETE] pid=... gates=21 passed=13 failed=0 missing=8 verdict=FAIL
```

Decision rule:

- **No `[RUN COMPLETE]` line** → the run was **interrupted**, not failed. Rerun it.
  Never report the missing gates as passing, and never report them as broken.
- **`[RUN COMPLETE]` with `failed=0` and `missing=0`** → genuinely green.
- **`[RUN COMPLETE]` with `failed>0`** → real failure; read the `[FAIL]` lines.
- **`missing>0`** → gate scripts are absent from the tree. Nothing failed, and the
  suite is still not clean: those properties are simply not being checked. The
  report names the scripts. Do not describe a `missing` run as passing, and do not
  describe the absent gates as broken — say which controls are not running.

A report ending at, say, `15/21` with no trailer is ambiguous without this rule, and
the two readings need opposite responses.

## Running one gate

Every gate is standalone: `python _check_rules.py`. Run the fast structural ones
first when iterating — `_check_rules.py`, `_check_setup_doc.py`,
`_check_gate_inventory.py`, `_check_hygiene.py`, `_check_bindings.py`,
`_check_dangerous_primitives.py`, `_check_no_silent_stubs.py` — and the slow ones
(`_check_correctness.py`, `_smoke_run.py`, `_domain_invariants.py`) last.

`_check_gate_inventory.py` is the one to run after editing either the runner's
`GATES` table or the gate list in `mcp_setup.txt`: it fails when the documented
suite and the executed suite stop being the same list, in either direction.

## PowerShell output traps

Output capture through shell integration is unreliable here. Have Python write its
own result file, or pipe through `Out-File -Encoding utf8`. Bare `>` produces
UTF-16LE, which then reads back as mojibake. `Set-Content -Encoding UTF8` on
Windows PowerShell 5.x writes a **BOM**, which `ast.parse` rejects even though
`import` accepts it — use the editor tool for source files.

## When a gate fails

Fix the code, not the gate, unless a planted negative control proves the gate wrong.
Then fix the gate and say so. Gates here ship with planted faults precisely because
controls failing to fire have repeatedly exposed the gate rather than the code:
over-broad rules that flagged safe patterns, a scanner reading the wrong region, a
control planted outside the region it claimed to test, and a fault plant that was
mathematically incapable of firing.
