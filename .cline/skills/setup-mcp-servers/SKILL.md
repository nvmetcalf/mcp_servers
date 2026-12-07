---
name: setup-mcp-servers
description: Install, register, relocate and verify these MCP servers end to end. Use when servers show as failed to start, when tools are missing after a config change, when the repo has been cloned to a new machine or path, or when deciding whether to enable rag-tools. Covers the generate-then-install-then-reload trap, the absolute-path rewrite, and how to confirm each step actually took effect.
---

# Setting Up These Servers

Four steps, and each one has a way to look complete while doing nothing. Verify
each rather than assuming it.

```
install deps -> relocate paths -> generate settings -> INSTALL settings -> reload
```

## 1. Dependencies

```bash
python -m venv venv && source venv/bin/activate   # .\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -c "from mcp.server.mcpserver import MCPServer; print('ok')"
```

If you skip the venv on purpose, **pin the absolute interpreter path** in the
server block. A bare `python` resolves through `PATH`, so with two interpreters
the client launches one that has no `mcp` in it and every server dies on import.

## 2. Render the paths for this checkout

The documented block in `mcp_setup.txt` holds entry points **relative to the repo
root**, so it is identical on every machine and names none of them. A client needs
absolute paths to launch a server, so they are rendered into the per-machine
artifacts -- `cline_mcp_settings.json` and `.roo/mcp.json` -- which are generated
and **not tracked**. A fresh clone has neither yet, which is why every server
reports "failed to start" before this step.

```bash
python _relocate.py          # normalise the doc, then regenerate both artifacts
python _relocate.py --check  # report drift, write nothing
```

It is idempotent: the doc is portable by construction, and the artifacts are
re-rendered from it rather than rewritten in place, so there is no "claimed root"
to track however many times the repo has moved.

It will report `HAND-EDIT` for `cline_mcp_settings_open-webui.json`. That file
spells the same directory as a WSL mount (`/mnt/...`), which cannot be derived from
a Windows path. That is expected, not a failure — edit it by hand if you use
Open WebUI.

## 3. Generate, then actually install

`mcp_setup.txt` section 3 is the source of truth.

```bash
python _generate_settings.py            # -> cline_mcp_settings.json (an artifact)
python _generate_roo_mcp.py             # -> .roo/mcp.json for Roo Code
```

**The generated file is not the live config.** Cline reads:

```
%USERPROFILE%\.cline\data\settings\cline_mcp_settings.json   (Windows)
~/.cline/data/settings/cline_mcp_settings.json               (macOS / Linux)
```

```powershell
Copy-Item .\cline_mcp_settings.json "$env:USERPROFILE\.cline\data\settings\cline_mcp_settings.json" -Force
```

Then reload the window. **Regenerating without copying is a no-op that looks
exactly like a reload that failed** — this has cost a full debugging session
before. Confirm with:

```
diff_structured_documents(<live path>, <generated path>)   # must report identical
```

## 4. Verify, in this order

```bash
python _validate_servers.py       # every server imports and exposes its tools
python _generate_registry.py      # real tools/list handshake against all 18
```

Then, from inside the agent:

```
report_environment_capabilities   # which optional binaries/vaults exist
probe_mcp_server_handshakes       # per-server verdict + real traceback
```

`probe_mcp_server_handshakes` distinguishes `DIED_BEFORE_INITIALIZE` (it crashed
on import and closed stdout) from `INITIALIZE_TIMEOUT` (it is just slow). Those
need opposite fixes, and nothing else in the client separates them.

**A server that answers OK there while your editor still shows no tools means
reload the client.** An MCP client caches a dead connection until reload; the
fix is not another edit to the file.

## rag-tools: decide deliberately

It is the only server needing model weights (~1.5 GiB, not in git — see
`sentence_transform_model/README.md`). Without them it starts and reports
`llama_server.answering: false` rather than crashing, so leaving it out is a
clean choice, not a broken install.

If you enable it:

```
rag_describe_embedding_model   # reads the GGUF header, works with the server down
rag_validate_config            # prints the exact llama-server command line
rag_health_check               # answering: true, plus guardrail counts
rag_workspace_rules            # what enforces each guardrail: code, gate, or prose
rag_guardrail_notes            # per-rule status, re-measured when verify=True
```

`rag_workspace_rules` is the one to read first when a guarantee is in question. It
labels each rule by what actually holds it up, and the distinction matters: `code`
means a call is refused at runtime, `gate` means the verification suite checks a
property at verification time, and `advisory` means it is a sentence an agent may
or may not follow. `rag_guardrail_notes` gives the same split as JSON with a status
per rule — `verified_now` (a refusal was just demonstrated), `mitigation_verified`
(a detector works but nothing forces its use), `not_verified` (`verify=False`,
nothing ran), or `BROKEN` (it claims enforcement and its probe just failed). Do not
report an advisory rule as a control, and do not treat `mitigation_verified` as
`verified_now`.

Two config keys cause most pain:

- `collaboration.local_index_dir` must be on **local disk**. `open_store` refuses
  a network-share SQLite path, and SQLite over a share is how a store gets locked
  or corrupted.
- `collaboration.shared_dir` is the team's append-only log AND the single place a
  client writes. Point everyone at one directory; each machine rebuilds its own
  index from it, so teammates can run different embedding models and still get a
  coherent index.
- `collaboration.read_dirs` is the read side, as a list: additional repositories to
  ingest at sync time, each holding its own `shards/`, `memories/` and `files/`.
  Writes still go to `shared_dir` alone, so a client deposits into one place however
  many it reads. Empty (default) reads only `shared_dir`. A location that cannot be
  opened is reported per source instead of failing the sync, and a record present in
  two locations is stored once because entry ids are content hashes.

Give `rag-tools` a 420-second timeout. A rebuild re-embeds the whole corpus, and
the timeout does **not** cancel the work — later calls queue behind it and time
out too, which looks like a broken search. Before debugging, read
`rag_report_store`'s chunk count twice a minute apart: a climbing number means a
rebuild is draining.

## Archives — disabled by default

`imaging-archives` ships `"disabled": true` and all twelve tools refuse with
`ARCHIVES_DISABLED` on every call, enforced inside the server by `archive_gate.py`
— the client flag binds one client's launch and nothing else. They hold
human-subject imaging, so this is a compliance posture: never route around the
refusal with a shell or `curl`, and never set the opt-in yourself mid-task.

To enable on one machine, `python _generate_settings.py --enable-archives`, or add
`"env": {"MCP_ENABLE_IMAGING_ARCHIVES": "1"}` with `"disabled": false` to that
entry and reload. The value `xnat` or `loni` enables one archive only.

Once enabled, XNAT and LONI read Fernet-encrypted local vaults and reject non-HTTPS
endpoints deliberately. LONI also needs `LONI_LOGIN_URL` and
`LONI_DOWNLOAD_URL_TEMPLATE` because its endpoints are not standardised. Establish
the session first; a failure there means stop. Nothing pulled from an archive may
be written into the shared corpus in any form.
