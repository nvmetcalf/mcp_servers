---
name: verify-mcp-suite
description: Run the 27-gate verification suite for these MCP servers and interpret the result. Use when asked to verify, re-run, or diagnose the test suite, when a run seems to stop early, or when a gate fails. Covers detached execution, distinguishing an interrupted run from a failed one, and telling a missing gate script apart from a passing one.
---

# Running the Verification Suite

`python _verify_all.py` runs twenty-eight gates over eighteen servers. A full run takes
roughly ten minutes. `python _verify_all.py --only hygiene` runs the subset whose
label or script matches that word, which is the fast loop when you are iterating on
one gate.

## Never poll a running suite

Issuing another foreground `run_commands` call **stops the command that is still
running**. Polling "is it done yet?" therefore kills the suite every time. This is
the single most common cause of a mysterious partial run, and it is also why a
`Start-Process` launch that you then follow with any other command can come back
with a zero-byte output file.

Launch detached instead, from the repo root:

```powershell
Start-Process -FilePath python -ArgumentList '_verify_all.py' `
  -WorkingDirectory (Get-Location).Path -WindowStyle Hidden `
  -RedirectStandardOutput '_scratch\va.txt' -RedirectStandardError '_scratch\va_err.txt'
```

Then wait with one long `Start-Sleep` and read `_scratch/_verify_report.txt`.

## Read the trailer, it is the whole verdict

```
[RUN STARTED] pid=... gates=28
[PASS] ... one line per gate
[RUN COMPLETE] pid=... gates=28 passed=18 failed=0 missing=9 verdict=FAIL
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
suite and the executed suite stop being the same list, in either direction. It
also compares every gate count in the prose docs **and in every skill file**. The
skills were the last place the drift survived: the suite moved to 26, the three
prose documents were corrected, and both copies of this very file went on saying
twenty-one. Widening the gate to cover skills is what caught it.

## Is the running server even running this code?

When a gate fails right after you edited a server, the edit may simply not be
live. The MCP client keeps the server process it spawned, and that process holds
the module it imported at start-up. Do not guess, and do not re-edit the source
hoping for a different result. Compare the process start time with the module's
last write time: the process imported the file after the write, or it did not,
and that is the entire answer.

```powershell
Get-CimInstance Win32_Process | ?{$_.Name -match '^pythonw?\.exe$'} |
  %{ '{0}|ppid={1}|{2:o}|{3}' -f $_.ProcessId, $_.ParentProcessId,
     $_.CreationDate, $_.CommandLine } |
  Out-File -Encoding utf8 _scratch\proc_all.txt
```

Read the file back and compare each `CreationDate` against
`(Get-Item rag_tools.py).LastWriteTime`. Two traps in the filter itself:

- Matching `CommandLine` on the project path **misses a scratch script launched
  with a relative path** — `python _scratch\x.py` does not contain the root — so
  a stale process still holding the SQLite index open slips straight through.
  Enumerate all Python and subtract the known servers instead.
- Each server appears as a launcher/interpreter **pair** sharing one command
  line, so 17 servers is 34 processes. That is the normal shape, not a leak.

Do not infer a code version from a field that failed to appear. The claim that a
client was stale rested here on one search response lacking
`suppressed_by_source_cap` — but that note is emitted only when the cap actually
suppresses something, and that query's hits were already one per source. A
missing log line is evidence a branch did not run, not evidence the code is
absent. Start time against mtime is a direct test; that inference was not.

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

## When a gate crashes rather than fails

A gate that dies prints a traceback instead of a `FAIL:` line. The runner keeps the
whole traceback now — header and frames — because it used to keep only the last six
lines, which preserves the exception and discards whatever raised it. Before that fix,
`JSONDecodeError: Extra data: line 1 column 8` from `_cap_test.py` reached a report
naming no gate at all, and it got attributed to a port collision on the 8911-8933
llama-server ports. That gate binds port 0; it has no fixed port to collide with. The
actual cause was two handler threads appending to one unlocked scratch file, which left
a line starting mid-record at the byte count `8388608` — seven characters, which is
exactly what "column 8" was pointing at.

- **An exception's vocabulary is not a diagnosis.** "JSON decode error" is the symptom.
  The number inside it named the record that had been torn, and reading it would have
  ended the investigation in one step.
- **A scratch file with a fixed name is shared state.** The suite and a standalone run
  of one gate are two processes, and they were writing one file. `_gate_lib` now hands
  out pid-plus-random names and serialises appends.
- **Tolerate a torn tail, never a torn record.** An unterminated final line is a write
  in flight and gets waited out; a complete line that will not parse raises
  `TornRecordError`. A reader that skips both kinds reports a pass over the measurement
  it just lost.
