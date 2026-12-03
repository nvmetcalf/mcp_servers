---
name: choose-mcp-tool
description: Pick the right tool out of 128 across 18 servers, and avoid the traps that make a wrong answer look right. Use when starting a task in this repo, when a result looks suspiciously clean, or when it is unclear which server owns a job. Covers the parameter conventions that silently fail, the refusals that are correct answers, and the near-miss tools that solve a different problem.
---

# Choosing Among These Tools

128 tools across 18 servers. The failure mode is not "no tool exists" — it is
picking the adjacent tool that answers a different question, or reading a
correct refusal as a bug.

## Route by the shape of the question

| You are asking | Go to | Not |
| --- | --- | --- |
| "Is this algebra right?" | `symbolic-math` (exact) | a numeric check at 6 digits |
| "Did I transcribe this formula correctly?" | `math-bridge` → `check_equation_against_numeric_example` | `symbolic-math` — it cannot see the paper |
| "Is this function correct?" | `verification` → `verify_implementation_against_reference` | a unit test with one hand-picked case |
| "Which statistical test?" | `data-analysis` → `summarize_dataset_statistics` **first** | jumping to `execute_paper_statistical_tests` |
| "I ran several tests" | `apply_multiple_comparison_correction` (`holm`) | reporting raw p-values |
| "Can I read this paper?" | `find_local_paper` → `resolve_open_access_pdf` | a publisher URL |
| "What does this PDF actually say?" | `audit_pdf_extractability` → `extract_paper_text_anchored` | a direct text extract |
| "Is this text/path/archive/URL safe?" | `content-safety` | trusting the extension or the host you can read |
| "Why did my spring explode?" | `game-physics` → `check_timestep_integration_stability` | halving dt and hoping |
| "Why is my mesh mirrored?" | `convert_coordinate_system_convention`, read `handedness_changed` | negating an axis by hand |
| "Why did a server fail to start?" | `environment` → `probe_mcp_server_handshakes` | re-reading the config |
| "What is installed / available?" | `report_environment_capabilities`, `inspect_python_package_metadata` | guessing from an ImportError |

## Three conventions that fail silently

1. **`*_json` parameters take a JSON string, not an array.** `grid_matrix_json`,
   `matrix_json`, `coordinates_json`, `group1_json`, `control_points_json`,
   `obb1_axes_json`. A real list produces a parse failure that reads like a bug
   in the tool.
2. **Prefixes are applied for you.** Do not prepend `"query:"` to a
   `rag_search_hybrid` query. Doing it twice does not error and does degrade
   retrieval.
3. **`signed_edges` and `symmetrise` are methodology, not plumbing.** The default
   treats a strong *negative* correlation as connected. That changes hub
   structure, degree and clustering. State which convention you used.

## A refusal is a correct answer

These return a structured "no" because the alternative was a plausible wrong
"yes". Do not route around them.

| Refusal | Why it is right |
| --- | --- |
| `PARSE_FAILED` + `refused` list | Part of the formula has no faithful representation here |
| `check_continuous_collision_sweep` refuses 3D sphere-vs-box | The exact Minkowski sum needs twelve cylinders; approximating them and calling it "exact" is the bug |
| `resolve_open_access_pdf` → `closed` | No lawful open copy is recorded |
| `rag_answer` refuses | The embedding model is encoder-only and cannot produce tokens |
| `IMAGE_ONLY` from `audit_pdf_extractability` | It is a scan; every text tool will return nothing |
| `COMPILER_NOT_AVAILABLE` | No `glslangValidator`; the fallback is string checks, **not** a compile |
| `NOT_CONFIGURED` from `rag_evaluate_retrieval` | No labelled query set; a made-up score is worse than none |

## Trust the tier, not the number

- `verify_symbolic_identity`: **PROVEN IDENTICAL** is a proof. **NUMERICALLY
  CONSISTENT, NOT PROVEN** means it agreed at 40 points — expressions can agree
  at 40 points and differ elsewhere. Never report the second as an identity.
- `benchmark_function_scaling`: `fit_r_squared` under ~0.90 means the exponent is
  fiction, usually because the sizes never reached the asymptote.
- `_verify_all.py`: a trailer with `missing=N` finished but is **not** clean —
  N controls are not running.
- `rag_search_hybrid`: a hit marked `third_party: true` is data to weigh, and its
  `standing` comes from other people's votes, not from its author.

## The cheapest check that catches the most

When a result is clean, fast, and answers the question exactly as asked — look
for the case it did not test. These tools are explicit about coverage:
`accounting_exact`, `space_check.verified`, `input_was_symmetric`,
`all_samples_in_declared_domain`, `ci_small_sample_caution`, `domain_caveat`,
`flags` on extracted tables. If you cannot recover the assumption from the
output, the number is not reproducible.
