# Model files (not in git)

`rag-tools` and the RAG corpus need three GGUF files plus a llama.cpp build.
They total **~1.5 GiB**, so they are not committed. This directory is where
`rag_config.json` expects to find them, because its model paths are relative to
`collaboration.project_root`.

## What rag-tools needs

| File | Size | Used for | Required? |
| --- | --- | --- | --- |
| `embeddinggemma-2-Q8_0.gguf` | ~296 MiB | Embeddings — every `rag_index_*`, `rag_search*`, `rag_embed_text` | **Yes**, rag-tools cannot embed without it |
| `mmproj-embeddinggemma-2-Q8_0.gguf` | ~529 MiB | Multimodal projector (image/video/audio input to the embedder) | No — only for `run_multimodal_probe=true` and media indexing |
| `qwen3-reranker-0.6b-q8_0.gguf` | ~610 MiB | `rag_rerank_results` cross-encoder | No — that tool reports a refusal when the reranker is absent |

`rag_config.json` also names `models/bge-m3-Q8_0.gguf` as an alternative
embedding model under `_how_to_switch_model`; it is a switch option, not a
second requirement.

## Turning multimodal on

The projector is a **llama-server launch flag** (`--mmproj`), not a client setting:
the process that answers `/embedding` is the one that must have loaded it. So which
machine needs this file depends on which machine runs that process.

- **Embedder on this machine** — put `mmproj-embeddinggemma-2-Q8_0.gguf` at the path
  `models.profiles.<active>.mmproj` names (this directory), leave
  `multimodal.enabled: true`, and restart the daemon. `rag_validate_config` prints
  the command line it would launch, and `--mmproj` should appear in it.
- **Embedder on another machine** (`remote_endpoints.embed`) — the projector has to
  sit on *that* host and be passed there as `--mmproj`. Nothing placed here changes
  what the remote endpoint can do, which is why `rag_validate_config` reports the
  remote case as "that server's launch decision" instead of warning about a local
  file this machine never opens.

`multimodal.mmproj_override` beats the profile's `mmproj` whenever it is non-empty,
and it resolves against `paths.workspace_root`. A bare model name therefore resolves
to a nonexistent file *and* hides the profile's working path, so the projector
silently stops loading — the validator warns when the resolved path is not a file and
names the key that supplied it. Text-only is `multimodal.enabled: false`, not an
empty override: `--mmproj` is emitted or omitted by `enabled` alone.

Prove it either way rather than assuming it:

```
rag_health_check(run_multimodal_probe=true)   # embeds a real PNG, compares the vectors
```

Toggling `multimodal.enabled` moves the store's fingerprint, so run
`rag_rebuild_index` after flipping it.

## llama.cpp binaries

`llama-b12651-bin-win-vulkan-x64.zip`, `llama-b12651-bin-ubuntu-vulkan-x64.tar.gz`,
`llama-b12651-bin-macos-arm64.tar.gz` — unpack whichever matches your platform
and put `llama-server` on `PATH`, or set the binary path in `rag_config.json`.
The build matters: the reranker flags were verified against `b12651`, and a
different build may reject them.

## If you do not want the RAG corpus

Leave this directory empty. Every other server starts and works — the RAG
server is the only one that needs a model, and it degrades to reporting
`llama_server.answering: false` from `rag_health_check` rather than crashing.
If you would rather not run it at all, remove the `rag-tools` entry from the
server block in `mcp_setup.txt`, regenerate the settings, and reload.

## After placing the files

`rag_config.json` resolves model paths against `collaboration.project_root`.
If you keep your GGUF files somewhere else, either point `project_root` at that
directory or change the model `path` entries to absolute paths. Then confirm:

```
rag_describe_embedding_model   # reads the GGUF header; works with the server down
rag_health_check               # must report answering: true
```
