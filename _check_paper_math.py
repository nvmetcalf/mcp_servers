"""Behavioural gate for paper ingest and math bridge on a fixture with a known answer.

Restored 2026-11-29. The claim in mcp_setup.txt is that these two servers "behave on a
document whose answer is known". Nothing else in the suite opens a PDF, so a regression
in reading order or in symbol binding was unchecked.

Three properties are load-bearing and each has a plausible failure that produces no
error:

  * TWO-COLUMN READING ORDER. Sorting blocks top-to-bottom interleaves the columns line
    by line and the result still reads like English, so the damage is invisible. The
    fixture puts LEFTONE..LEFTTHREE and RIGHTONE..RIGHTTWO in two columns; correct order
    is all of one column then all of the other.
  * CHARACTER ACCOUNTING. An extractor that silently loses text returns a clean-looking
    document. The tool counts characters in, out and deliberately dropped, so the gate
    checks the arithmetic identity rather than eyeballing the output.
  * SYMBOL BINDING. sympy's own parser reads pi as 3.14159..., beta as the Beta
    FUNCTION and gamma as the Gamma function. pi*r**2 through a bare parse_expr yields
    free_symbols = {r} with the factor silently gone, and any code generated from that
    drops it. The gate asserts pi survives as a symbol, and that a formula missing a
    binding is refused rather than quietly evaluated.

NOT COVERED, and deliberately so: verify_equation_roundtrip cannot re-read sympy's own
output whenever a product's second factor is parenthesised. sympy prints n*(n-1)/2 as
\\frac{n \\left(n - 1\\right)}{2}; stripping the \\left/\\right noise leaves "n (n - 1)",
which any expression reader must take as a function application. The tool reports NOT
COMPARABLE with the reparse error, which is the honest answer, so the gate asserts that
it stays honest instead of pretending the gap is closed. Closing it would mean deciding
that "f (x)" is a product, which would then misread every \\sin(x) the printer emits.
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib  # noqa: E402
import _workspace  # noqa: E402
import math_bridge  # noqa: E402
import paper_ingest  # noqa: E402

gate = _gate_lib.Gate("_paper_math_test.py")

# The fixture's answer, written down before any tool ran. Page 1 is two columns of
# three and two lines; page 2 is a raster of page 1 with no text layer of its own.
LEFT = ["LEFTONE", "LEFTTWO", "LEFTTHREE"]
RIGHT = ["RIGHTONE", "RIGHTTWO"]
# Reading order is column-major: the whole left column, then the whole right one.
EXPECTED_ORDER = LEFT + RIGHT


def _fixture_pdf(path):
    """Build the two-column plus scan fixture. Returns the page-1 text, in order."""
    import pymupdf
    doc = pymupdf.open()
    page = doc.new_page(width=612, height=792)
    for index, text in enumerate(LEFT):
        page.insert_text((72, 120 + 24 * index), text)
    for index, text in enumerate(RIGHT):
        page.insert_text((330, 120 + 24 * index), text)
    # Rasterise BEFORE adding page 2: adding a page invalidates live Page objects in
    # this PyMuPDF build, and rendering afterwards raised a null-page error.
    pix = page.get_pixmap(dpi=100)
    page2 = doc.new_page(width=612, height=792)
    page2.insert_image(pymupdf.Rect(50, 50, 562, 742), pixmap=pix)
    doc.save(path)
    doc.close()
    return pix


def _call(fn, *args, **kwargs):
    """Every tool returns a JSON string; parse it, and fail loudly if it is not."""
    raw = fn(*args, **kwargs)
    if not isinstance(raw, str):
        gate.abort("%s returned %s, not a JSON string" % (fn.__name__, type(raw)))
    try:
        return json.loads(raw)
    except ValueError as exc:
        gate.abort("%s returned non-JSON: %s (%r)"
                   % (fn.__name__, exc, raw[:200]))
    return {}


def _order_violations(observed, expected):
    """(ok, why) for "observed is the expected sequence", reported positionally.

    A set comparison would pass on an interleaved two-column read, because it holds the
    same strings. Position is the whole claim here, so position is what is compared.
    """
    if list(observed) == list(expected):
        return True, ""
    for index, (got, want) in enumerate(zip(observed, expected)):
        if got != want:
            return False, ("position %d is %r, expected %r (full observed: %s)"
                           % (index, got, want, list(observed)))
    return False, ("sequence length %d, expected %d (observed: %s)"
                   % (len(observed), len(expected), list(observed)))


def detector_selftest():
    """The order check must REJECT an interleaved read of the same fixture text.

    Without this control, a gate that prints "reading order correct" would be printing
    that whatever it compared matched, and a comparison that cannot see interleaving
    matches a corrupted document.
    """
    interleaved = ["LEFTONE", "RIGHTONE", "LEFTTWO", "RIGHTTWO", "LEFTTHREE"]
    ok, _why = _order_violations(interleaved, EXPECTED_ORDER)
    if ok:
        raise AssertionError("the order check accepted an interleaved two-column "
                             "read, so it cannot detect the corruption it exists "
                             "to detect")
    ok, why = _order_violations(EXPECTED_ORDER, EXPECTED_ORDER)
    if not ok:
        raise AssertionError("the order check rejected the correct sequence: %s" % why)
    # A dropped block must be caught too, not just a reordered one.
    ok, _why = _order_violations(EXPECTED_ORDER[:4], EXPECTED_ORDER)
    if ok:
        raise AssertionError("the order check accepted a sequence with a block "
                             "missing from the end")
    return ("order check rejects an interleaved read, a truncated read, and accepts "
            "the column-major read")


def main():
    gate.run_selftest(detector_selftest)

    _workspace.ensure(_workspace.smoke_dir())
    work = os.path.join(_workspace.smoke_dir(), "paper_math")
    _workspace.ensure(work)
    pdf = os.path.join(work, "fixture.pdf")
    _fixture_pdf(pdf)
    if not os.path.isfile(pdf):
        gate.abort("could not build the fixture at %s" % pdf)

    # ---- 1. audit: the scan page is named, not averaged away
    audit = _call(paper_ingest.audit_pdf_extractability, pdf)
    if audit.get("verdict") != "PARTIAL":
        gate.fail("a document that is one text page and one image-only page audited "
                  "as %r, expected PARTIAL" % audit.get("verdict"))
    if audit.get("image_only_pages") != [2]:
        gate.fail("page 2 is a raster with no text layer; audit reported "
                  "image_only_pages=%r" % audit.get("image_only_pages"))
    if not audit.get("ocr_needed"):
        gate.fail("ocr_needed is false for a document with an image-only page, so a "
                  "caller would send it to a text extractor and get nothing back")
    if not audit.get("blocking_issues"):
        gate.fail("blocking_issues is empty despite an image-only page; the audit "
                  "would read as clean on a document that cannot be extracted")
    kinds = {row.get("page"): row.get("kind") for row in audit.get("pages") or []}
    if kinds.get(1) != "text" or kinds.get(2) != "image_only":
        gate.fail("per-page kinds are %r; expected page 1 text, page 2 image_only"
                  % kinds)
    digest = hashlib.sha256(open(pdf, "rb").read()).hexdigest()
    if audit.get("sha256") != digest:
        gate.fail("audit reports sha256 %r for a file whose sha256 is %r"
                  % (audit.get("sha256"), digest))

    # ---- 2. reading order: column-major, not interleaved
    anchored = _call(paper_ingest.extract_paper_text_anchored,
                     pdf, output_dir=os.path.join(work, "anchored"))
    if anchored.get("max_columns_detected") != 2:
        gate.fail("max_columns_detected is %r for a fixture that is plainly two "
                  "columns; if the split is never seen, the gutter is being crossed "
                  "silently" % anchored.get("max_columns_detected"))
    if not anchored.get("accounting_exact"):
        gate.fail("accounting_exact is false (unaccounted=%r): text was lost and the "
                  "tool's own arithmetic says so"
                  % anchored.get("unaccounted_characters"))
    moved_in = anchored.get("characters_in_non_whitespace")
    moved_out = anchored.get("characters_out_non_whitespace")
    dropped = anchored.get("characters_dropped_non_whitespace")
    if None in (moved_in, moved_out, dropped) or \
            moved_in != moved_out + dropped:
        gate.fail("the character identity does not hold: %r in != %r out + %r "
                  "dropped" % (moved_in, moved_out, dropped))
    if anchored.get("blocks_emitted") != len(EXPECTED_ORDER):
        gate.fail("blocks_emitted is %r, expected %d"
                  % (anchored.get("blocks_emitted"), len(EXPECTED_ORDER)))

    json_path = anchored.get("anchored_json_path") or ""
    if not os.path.isfile(json_path):
        gate.abort("anchored_json_path does not exist: %r" % json_path)
    with open(json_path, encoding="utf-8") as handle:
        record = json.load(handle)
    blocks = record.get("blocks") or []
    observed = [str(block.get("text", "")).strip() for block in blocks]
    ok, why = _order_violations(observed, EXPECTED_ORDER)
    if not ok:
        gate.fail("TWO-COLUMN ORDER IS WRONG: %s. Interleaved text still reads like "
                  "English, so nothing downstream would notice" % why)
    for block in blocks:
        anchor = str(block.get("anchor", ""))
        if not anchor.startswith("[[p") or ":b" not in anchor:
            gate.fail("block %r has anchor %r; a claim must be traceable to a page "
                      "and block" % (block.get("text"), anchor))
            break
    md_path = anchored.get("reading_markdown_path") or ""
    if not os.path.isfile(md_path):
        gate.fail("reading_markdown_path does not exist: %r" % md_path)
    else:
        markdown = open(md_path, encoding="utf-8").read()
        if "[[p1:b1]]" not in markdown:
            gate.fail("the reading markdown carries no inline anchor, so a quote "
                      "from it cannot be traced back to the source")

    # ---- 3. symbol binding: pi stays a symbol
    parsed = _call(math_bridge.parse_math_to_sympy, "pi * r ^ 2")
    if parsed.get("status") != "SUCCESS":
        gate.fail("pi*r**2 did not parse: %r" % parsed.get("error"))
    elif set(parsed.get("free_symbols") or []) != {"pi", "r"}:
        gate.fail("pi*r**2 parsed to free_symbols=%r. A bare sympy parse reads pi as "
                  "the constant and returns {r}, and any code generated from that "
                  "silently drops the factor" % parsed.get("free_symbols"))
    elif not parsed.get("faithful"):
        gate.fail("pi*r**2 parsed but is not faithful: %r"
                  % parsed.get("untranslated"))
    bindings = parsed.get("symbol_bindings") or {}
    if "pi" not in bindings or "constant" not in str(bindings["pi"]).lower():
        gate.fail("symbol_bindings does not record that pi was kept from sympy's "
                  "constant: %r" % bindings.get("pi"))

    # ---- 4. an unbound symbol is refused, never silently zeroed
    loose = _call(math_bridge.check_equation_against_numeric_example,
                  "A = pi*r^2", json.dumps({"r": 2}), 12.566370614359172)
    if loose.get("status") != "INCOMPLETE":
        gate.fail("a formula with two unbound symbols returned %r instead of "
                  "INCOMPLETE; substituting nothing is how a check passes by "
                  "accident" % loose.get("status"))
    elif "pi" not in str(loose.get("error", "")):
        gate.fail("INCOMPLETE did not name the missing symbol: %r"
                  % loose.get("error"))
    tight = _call(math_bridge.check_equation_against_numeric_example,
                  "A = pi*r^2",
                  json.dumps({"r": 2, "pi": 3.141592653589793}),
                  12.566370614359172)
    if tight.get("verdict") != "PASS":
        gate.fail("the same formula with every symbol bound did not pass: %r / %r"
                  % (tight.get("status"), tight.get("error")))
    elif tight.get("solved_for") != "A":
        gate.fail("expected the check to solve for A, got %r"
                  % tight.get("solved_for"))

    # ---- 5. a wrong number must fail the check, not pass it
    wrong = _call(math_bridge.check_equation_against_numeric_example,
                  "A = pi*r^2",
                  json.dumps({"r": 2, "pi": 3.141592653589793}), 50.0)
    if wrong.get("verdict") == "PASS":
        gate.fail("the check reported PASS for an expected value of 50.0 when the "
                  "formula gives 12.566...; a check that cannot fail is not a check")

    # ---- 6. roundtrip: faithful where it can re-read, honest where it cannot
    for expr in ["x**2 + 1", "a*b + c", "sqrt(x) + 1", "\\frac{a}{b}",
                 "x^{2}/y", "2*pi*r", "\\sum_{i=1}^{n} i"]:
        result = _call(math_bridge.verify_equation_roundtrip, expr)
        if result.get("status") not in ("SUCCESS", "FAITHFUL"):
            gate.fail("roundtrip of %r returned %r (%r); this shape is one the "
                      "reader is expected to cover"
                      % (expr, result.get("status"),
                         str(result.get("reparse_error"))[:90]))

    # sympy prints this as \frac{n \left(n - 1\right)}{2}. Stripping the noise leaves
    # "n (n - 1)", which reads as a function application, so the roundtrip genuinely
    # cannot be compared. The requirement is that the tool SAYS so instead of calling
    # it faithful or losing the expression to a traceback.
    gap = _call(math_bridge.verify_equation_roundtrip, "n*(n-1)/2")
    if gap.get("status") in ("SUCCESS", "FAITHFUL"):
        gate.fail("roundtrip of n*(n-1)/2 claims %r, but sympy renders it with "
                  "\\left(...\\right) and the reader reparses that as a function "
                  "call. A PASS here would be a false assurance"
                  % gap.get("status"))
    elif gap.get("status") != "NOT COMPARABLE":
        gate.fail("roundtrip of n*(n-1)/2 returned %r; the honest answer for an "
                  "unre-readable rendering is NOT COMPARABLE, and LOSSY would claim "
                  "a loss that was never measured" % gap.get("status"))
    elif not gap.get("reparse_error") and not gap.get("reason"):
        gate.fail("NOT COMPARABLE was returned with no reason, which is "
                  "indistinguishable from a bug")
    gate.note("roundtrip coverage gap: a parenthesised second factor renders as "
              "%r and cannot be read back; the tool reports NOT COMPARABLE rather "
              "than guessing" % (gap.get("rendered_latex") or ""))

    # ---- 7. what it cannot represent is refused, by name
    norm = _call(math_bridge.parse_math_to_sympy, "||x||")
    if norm.get("status") == "SUCCESS":
        gate.fail("||x|| was accepted. A norm has no sympy equivalent here, and "
                  "handing back abs(abs(x)) would be a plausible wrong answer on a "
                  "vector")
    elif not (norm.get("refused") or norm.get("untranslated")):
        gate.fail("||x|| was refused with no named construct (%r). The refusal is "
                  "supposed to say what could not be represented so the caller can "
                  "rewrite it; a bare SyntaxError from the parser names nothing"
                  % norm.get("error"))
    elif "norm" not in json.dumps(norm).lower():
        gate.fail("||x|| was refused but the word 'norm' appears nowhere in the "
                  "answer, so the caller cannot tell which construct was rejected: "
                  "%s" % json.dumps(norm)[:300])
    for spelling in ["a \\pm b", "\\begin{cases} x & x>0 \\end{cases}"]:
        result = _call(math_bridge.parse_math_to_sympy, spelling)
        if result.get("status") == "SUCCESS" and result.get("faithful"):
            gate.fail("%r was accepted as faithful. Part of it has no faithful "
                      "representation here, and handing back a plausible expression "
                      "that quietly omits it is the failure this refusal exists to "
                      "prevent" % spelling)
        elif not (result.get("refused") or result.get("untranslated")):
            gate.fail("%r was not accepted but named nothing it could not "
                      "represent: %r" % (spelling, result.get("error")))

    # A single bar IS absolute value and must keep working. Refusing double bars
    # must not be paid for by breaking the construct that has an equivalent.
    absolute = _call(math_bridge.parse_math_to_sympy, "abs(x) + 1")
    if absolute.get("status") != "SUCCESS":
        gate.fail("abs(x) + 1 stopped parsing (%r); the norm refusal must not "
                  "affect constructs that do have a sympy equivalent"
                  % absolute.get("error"))

    # ---- 8. one Greek letter, two meanings, across two papers
    collision = _call(math_bridge.compare_notation_across_sources, json.dumps([
        {"label": "alpha_paper",
         "text": "Here sigma denotes the standard deviation of the residuals. "
                 "We estimate sigma from the sample."},
        {"label": "beta_paper",
         "text": "Let sigma be the temperature parameter of the softmax. "
                 "Increasing sigma flattens the distribution."},
    ]))
    if collision.get("status") not in ("SUCCESS", None) and collision.get("error"):
        gate.fail("compare_notation_across_sources errored: %r" % collision.get("error"))
    else:
        flagged = json.dumps(collision)
        if "sigma" not in str(collision.get("collisions", flagged)).lower():
            gate.fail("sigma is defined as a standard deviation in one source and a "
                      "temperature in the other, and no collision was reported: %s"
                      % json.dumps(collision)[:400])

    gate.note("the fixture's expected reading order was written down before any tool "
              "ran, so the order check cannot be satisfied by whatever the extractor "
              "happens to emit")
    if gate.ok:
        gate.summary("paper ingest and math bridge behave on a known fixture: the "
                     "scan page is named as image-only, two-column text comes out "
                     "column-major with the character identity intact and every block "
                     "anchored, pi survives as a symbol, an unbound symbol and an "
                     "unrepresentable construct are both refused by name, a wrong "
                     "number fails the numeric check, and the roundtrip gap is "
                     "reported as NOT COMPARABLE instead of as success")
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())



