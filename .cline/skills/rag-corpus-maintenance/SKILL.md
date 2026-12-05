---
name: rag-corpus-maintenance
description: Audit and repair the shared RAG corpus. Use when the index has stale or deleted sources, when nothing is being recorded, when a colleague's contribution is not showing up, or when deciding whether auto-capture is working. Covers health check, sweep, re-index versus tombstone, and note seeding.
---

# RAG Corpus Maintenance

The corpus does not maintain itself. The server is passive: it never sees a prompt,
retrieves nothing unless called, and records nothing unless called.

## 1. Establish the truth before changing anything

Call `rag_health_check` once. Then `rag_report_store` and `rag_sweeper_status`.

Read these fields, they answer different questions:

- `sweeper.running` + `ticks` — is the periodic sweep alive. **`ticks: 0` on a
  freshly started process is startup, not breakage**: the thread starts on the first
  tool call.
- `sweeper.last_ok` / `last_error` — did the last tick succeed.
- `shard_scope.other_user_folders` — if 0, "shared" currently means shared with
  nobody, and the vote/standing machinery is unexercised.
- `stale_sources[].reason` — **this decides which repair to run. See step 2.**

## 2. Re-index versus tombstone: do not confuse these

A stale source has one of two causes, and the wrong repair destroys good data.

| `reason` | Meaning | Correct repair |
| --- | --- | --- |
| `content hash changed since indexing` | File exists, content moved on | `rag_reindex_stale` |
| `cannot re-read: ... No such file` | File is gone | `rag_remove_source` |

Running `rag_remove_source` on a merely-changed file deletes a live source's chunks.
Run `rag_reindex_stale` first; it reports `unreadable` separately, which is the
actual tombstone list.

## 3. Verify before deleting

Do not tombstone from the report alone. Enumerate sources whose `file:` path no
longer exists and confirm the count. Note the schema is `entry` / `chunk`
**singular**, and driving off `entry` is required so zero-chunk sources still
appear — probe debris is exactly the kind of source that has rows in one table and
not the other.

`rag_remove_source` only works on your own sources and appends a tombstone; the log
is append-only, so nothing is erased. Deleting a shard file off the share does not
remove content from anyone's index — it produces a vanished-shard report and the
records stay.

## 4. Confirm auto-capture actually fires

`watch_roots` auto-captures files dropped into those directories. Call
`rag_sweep_now` and read `capture.roots[].{files,indexed,unchanged}`. If
`unchanged` equals `files`, capture is working and everything was already indexed.

## 5. Seed notes for work that cost something

`rag_contribute_note` with `question`, `answer`, and `sources`. Record: a fix found
by ruling things out, a contradiction in the corpus, a decision with rejected
alternatives, a trap that produced a plausible wrong answer. **Negative results
count** — "approach X fails because Y" is what people re-derive most expensively.

Standing starts at `candidate` and moves only on other people's votes. You cannot
confirm your own claim; that is what makes `confirmed` mean anything.

## 6. After config changes

Changing chunk size, prefixes, pooling, the model, or the `remote_endpoints.embed`
host invalidates every vector. Run `rag_validate_config` first and fix what it
reports, then `rag_rebuild_index` once, then `rag_evaluate_retrieval`. A fingerprint
mismatch is a hard error, not something to search through: vectors from two
configurations are not comparable, and querying a mismatched store returns a ranked
list that is quietly worse instead of failing. It blocks `rag_search_keyword` too,
even though that path never uses a vector — the store declines to answer at all while
its own numbers are stale. Rebuild once, after the config is final; a rebuild after
each tweak just re-embeds the same corpus twice.

`rag_evaluate_retrieval` reports `NOT_CONFIGURED` rather than inventing a score, so
never describe a chunking or fusion change as an improvement without it.
