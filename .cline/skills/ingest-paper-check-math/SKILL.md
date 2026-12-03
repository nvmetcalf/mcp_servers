---
name: ingest-paper-check-math
description: Ingest a research PDF and turn its equations into verified code. Use when downloading a paper, extracting text or tables from it, implementing a formula from it, or checking whether a transcription is correct. Enforces the extractability-first and numeric-check order.
---

# Ingesting a Paper and Checking Its Math

A PDF is a rendering, not a source of truth. Nothing extracted from one should reach
code without saying what it could not recover.

## 1. Get the file legally, then prove what you got

`find_local_paper` first — it answers "do I already have this?" against the
provenance sidecars, so no request leaves the machine. Read `verification`: only
`VERIFIED` reaches `usable_pdf_paths`; `HASH_MISMATCH`, `NOT_A_PDF` and
`MISSING_FILE` are reported rather than hidden.

Then `resolve_open_access_pdf` for "where may I legally read this". Prefer its
`usable_pdf_urls` over a publisher URL — most paywalled papers have an arXiv, PubMed
Central or repository copy that downloads without a challenge. Cite the `version`
you actually read; a `submittedVersion` preprint can differ from the version of
record.

If it reports no usable copy, **that is the answer**. Do not retry a blocked
publisher URL, defeat a bot challenge, solve a CAPTCHA, or spoof a fingerprint.

`download_paper_pdf` refuses an HTML body even when the URL ends `.pdf` — that is
what a paywall or bot check looks like.

## 2. Check extractability before any text tool

`audit_pdf_extractability` is always the first call. It returns EXTRACTABLE,
PARTIAL, IMAGE_ONLY, ENCRYPTED or CORRUPT. A scan reports IMAGE_ONLY with
`ocr_needed` true and every text tool here returns nothing from it, so do not call
them anyway to "just check".

## 3. Extract with anchors, and check the arithmetic

`extract_paper_text_anchored` returns reading-ordered blocks with a page-and-bbox
anchor. Quote a paper only from a block whose anchor you can name. Check
`accounting_exact` before trusting a clean run — the tool counts every character in,
out and deliberately dropped, so lost text fails the arithmetic instead of vanishing.

**Two-column layout is the classic silent corruption.** Sorting top-to-bottom
interleaves the columns line by line and the result still reads like English, so
nothing announces the damage. Read across the gutter yourself before relying on
order.

## 4. Tables and figures are separate extractions

`extract_paper_tables` reports the caption it matched and which side it found it on;
read `flags` — a table with no matched caption may have been cut in the wrong place.
`extract_paper_figures` crops vector drawings as well as embedded images and excludes
ruled tables.

## 5. Formulas: bind symbols explicitly

`parse_math_to_sympy` binds every identifier as a plain symbol unless you declare it
a function or constant, and reports what each name was rebound from. This matters:
SymPy's own parser reads `pi` as the circle constant and `beta` as the Beta function,
so `pi*r**2` comes back with no free symbol called `pi` and any code generated from
it silently drops the factor. **Read `symbol_bindings` before using a result.**

A `PARSE_FAILED` carrying a `refused` list is a correct answer, not an obstacle to
route around. What the tool declined to do was hand back something plausible and
wrong. Rewrite in the spelling the refusal suggests, or implement that part by hand.

`extract_equations_from_pdf` reconstructs scripts from vertical glyph offsets, but a
fraction typeset as two stacked lines cannot be rebuilt from a text layer — verify
such a candidate against a rendered crop before implementing from its string.

## 6. Two checks that make a formula earn the right to be called correct

- `verify_equation_roundtrip` re-renders to LaTeX and reads it back. `LOSSY` means
  the translation changed or lost structure.
- `check_equation_against_numeric_example` substitutes the worked example from the
  paper and compares. `INCOMPLETE` means two or more symbols were left unbound —
  exactly how a check passes by accident.

`compare_notation_across_sources` flags one Greek letter carrying two meanings across
papers, which is a real risk of fusing two papers' symbols into one implementation.
