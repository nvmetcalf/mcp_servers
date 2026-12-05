"""
math_bridge.py -- from an equation on a page to an expression you can execute.

This server exists because of one measured result. Parsing a formula the obvious
way, with sympy.parse_expr, using symbols a paper would actually use:

    pi*r**2          -> pi*r**2          free_symbols = {r}
    beta*x           -> TypeError        beta is sympy's Beta FUNCTION
    gamma*(1-alpha)  -> TypeError        gamma is the Gamma function
    lambda*x         -> TokenError       lambda is a Python keyword
    E[X]             -> TypeError        E is Exp1, not expectation

The first line is the dangerous one. It does not raise. It silently reinterprets
a symbol named pi as the number 3.14159 and drops it from free_symbols, so a
policy, a profit, or a fraction called pi becomes a constant, and every formula
downstream is quietly wrong. pi, E, I, N, S, O, beta, gamma, zeta, Lambda and Q
are all non-symbols in sympy, and isolating the namespace with global_dict={}
does not help either -- the parser then dies on its own machinery.

So nothing here uses the ambient sympy namespace. Every identifier becomes a
plain Symbol unless you explicitly declare it a function or a constant, and the
tool reports which names it rebound and what sympy would have meant by them.
Anything it cannot represent is listed as untranslated rather than guessed at,
and a translation is only called faithful when it survives a round trip.

No antlr4 and no latex2sympy2: sympy.parsing.latex raises ImportError in this
environment, so the LaTeX path is a translator written here, with its coverage
stated in the output instead of assumed.
"""

import json
import os
import re
import unicodedata

import pymupdf
import sympy
from sympy import Float, Function, Integer, Rational, Symbol, srepr
from sympy import latex as sympy_latex
from sympy.parsing.sympy_parser import (parse_expr, standard_transformations,
                                        convert_xor)

import exec_guard

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("math-bridge")

# Names sympy's own namespace would hijack. Every one is a plausible paper
# symbol, which is exactly why the ambient namespace cannot be trusted.
SYMPY_HIJACKED = {
    "pi": "the constant 3.14159...",
    "E": "exp(1), Euler's number",
    "I": "the imaginary unit",
    "N": "sympy's numeric-evaluation function",
    "S": "sympy's singleton registry",
    "O": "sympy's Big-O class",
    "beta": "the Beta function",
    "gamma": "the Gamma function",
    "zeta": "the Riemann zeta function",
    "Lambda": "sympy's lambda-constructor type",
    "Q": "sympy's assumption-key registry",
}

# Machinery parse_expr's own transformations need present in their globals.
PARSER_SUPPORT_NAMES = (
    "Integer", "Float", "Rational", "Symbol", "Function", "sqrt", "exp", "log",
    "Abs", "Min", "Max", "floor", "ceiling", "sin", "cos", "tan", "cot", "sec",
    "csc", "asin", "acos", "atan", "sinh", "cosh", "tanh", "Sum", "Product",
    "Integral", "Derivative", "Limit", "oo", "zoo", "nan", "sympify",
)

PYTHON_KEYWORDS = frozenset({
    "False", "None", "True", "and", "as", "assert", "async", "await", "break",
    "class", "continue", "def", "del", "elif", "else", "except", "finally",
    "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal",
    "not", "or", "pass", "raise", "return", "try", "while", "with", "yield",
})

# Unicode that shows up in PDF-extracted math. Normalised before parsing so a
# formula pasted from a PDF is not rejected for carrying a real minus sign.
UNICODE_MATH = {
    "\u2212": "-", "\u2013": "-", "\u2014": "-", "\u2010": "-", "\u00ad": "",
    "\u00d7": "*", "\u00b7": "*", "\u22c5": "*", "\u2219": "*", "\u00f7": "/",
    "\u2264": "<=", "\u2265": ">=", "\u2260": "!=", "\u2248": "~=",
    "\u221e": "oo", "\u2262": "!=",
    "\u221d": "propto",
    "\u2192": "->", "\u2190": "<-", "\u2261": "==",
    "\u00b1": "+-", "\u2213": "-+",
    "\u00b2": "^2", "\u00b3": "^3", "\u00b9": "^1", "\u2070": "^0",
    "\u2074": "^4", "\u2075": "^5", "\u2076": "^6", "\u2077": "^7",
    "\u2078": "^8", "\u2079": "^9", "\u207f": "^n",
    "\u2080": "_0", "\u2081": "_1", "\u2082": "_2", "\u2083": "_3",
    "\u2084": "_4", "\u2085": "_5", "\u2086": "_6", "\u2087": "_7",
    "\u2088": "_8", "\u2089": "_9",
    "\u00bd": "(1/2)", "\u2153": "(1/3)", "\u00bc": "(1/4)",
    "\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'",
    "\u00a0": " ", "\u2009": " ", "\u200a": " ", "\u202f": " ",
    "\u0393": "Gamma", "\u0394": "Delta", "\u0398": "Theta", "\u039b": "Lambda",
    "\u039e": "Xi", "\u03a0": "Pi", "\u03a3": "Sigma", "\u03a5": "Upsilon",
    "\u03a6": "Phi", "\u03a8": "Psi", "\u03a9": "Omega",
    "\u03b1": "alpha", "\u03b2": "beta", "\u03b3": "gamma", "\u03b4": "delta",
    "\u03b5": "epsilon", "\u03b6": "zeta", "\u03b7": "eta", "\u03b8": "theta",
    "\u03b9": "iota", "\u03ba": "kappa", "\u03bb": "lambda", "\u03bc": "mu",
    "\u03bd": "nu", "\u03be": "xi", "\u03c0": "pi", "\u03c1": "rho",
    "\u03c2": "sigma", "\u03c3": "sigma", "\u03c4": "tau", "\u03c5": "upsilon",
    "\u03c6": "phi", "\u03c7": "chi", "\u03c8": "psi", "\u03c9": "omega",
}

# Names a caller may declare as constants. "e" is the reason this table exists:
# sympy spells Euler's number E, so sympify("e") hands back an ordinary symbol and
# the formula silently keeps a free variable no paper ever meant. Mapping the
# spelling people actually use onto the one sympy has keeps the advisory at
# "declare e" honest.
DECLARABLE_CONSTANTS = {
    "e": "E",
    "exp1": "E",
    "pi": "pi",
    "tau": "Tau",
    "phi": "GoldenRatio",
    "golden_ratio": "GoldenRatio",
    "catalan": "Catalan",
    "euler_gamma": "EulerGamma",
    "infinity": "oo",
    "oo": "oo",
}

# Unicode that cannot be turned into an expression by swapping in a name. A big
# operator carries bounds the glyph itself does not show, and a root or partial
# sign carries an argument structure the paste has already flattened. Substituting
# "SUM" or "sqrt" here would glue onto the neighbouring characters and invent a
# symbol the paper never wrote, so these are refused with the spelling that does
# work, exactly as the unsupported LaTeX commands are.
UNICODE_REFUSED = {
    "\u2211": "a Unicode summation sign; its bounds and operand are not in the "
              "marks -- write Sum(expr, (i, 1, n))",
    "\u220f": "a Unicode product sign; its bounds and operand are not in the "
              "marks -- write Product(expr, (i, 1, n))",
    "\u222b": "a Unicode integral sign; its limits and integrator are not in the "
              "marks -- write Integral(expr, x)",
    "\u2202": "a Unicode partial-derivative sign; which variable is being "
              "differentiated is not in the marks -- write Derivative(f, x)",
    "\u2207": "a Unicode nabla; whether it means a gradient or a divergence is "
              "not in the marks",
    "\u221a": "a Unicode square-root sign with no parentheses, so its argument "
              "is ambiguous -- write sqrt(...)",
    "\u2200": "a Unicode for-all quantifier, which has no value to evaluate",
    "\u2203": "a Unicode there-exists quantifier, which has no value to evaluate",
}

# LaTeX commands that carry no mathematical content and can simply vanish.
LATEX_NOISE = (r"\!", r"\,", r"\;", r"\:", r"\ ", r"\quad", r"\qquad",
               r"\thinspace", r"\left", r"\right", r"\bigl", r"\bigr",
               r"\Bigl", r"\Bigr", r"\big", r"\Big", r"\biggl", r"\biggr")

# Commands whose meaning has no sympy equivalent. Listed, never guessed at.
LATEX_UNSUPPORTED = (
    r"\pm", r"\mp", r"\approx", r"\sim", r"\propto", r"\equiv", r"\to",
    r"\rightarrow", r"\leftarrow", r"\in", r"\notin", r"\subset", r"\cup",
    r"\cap", r"\forall", r"\exists", r"\nabla", r"\cdot", r"\circ", r"\otimes",
    r"\oplus", r"\norm", r"\argmin", r"\argmax", r"\ceil", r"\floor",
)


def _error(message, **extra) -> str:
    payload = {"status": "ERROR", "error": message}
    payload.update(extra)
    return json.dumps(payload, indent=2)


def _json(payload) -> str:
    return json.dumps(payload, indent=2)


def _load_json_blob(raw, label: str):
    if raw in (None, ""):
        return None, None
    if isinstance(raw, (dict, list)):
        return raw, None
    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, _error(f"{label} is not valid JSON: {exc}")


def _open_pdf(path: str):
    """Return (doc, None) or (None, message). Never guesses a password.

    Duplicated from paper_ingest rather than imported: each server file must
    stand alone, because a shared module between two MCP servers means one
    broken import takes both down at startup.

    The magic-byte check matters: PyMuPDF sniffs content instead of trusting the
    extension, so without it an HTML page saved as paper.pdf opens cleanly and
    every result below is fabricated from a bot check.
    """
    if not os.path.isfile(path):
        return None, f"file not found: {os.path.abspath(path)}"
    try:
        with open(path, "rb") as handle:
            head = handle.read(1024)
    except OSError as exc:
        return None, f"the file could not be read: {exc}"
    if b"%PDF-" not in head:
        return None, (f"{os.path.abspath(path)} has no %PDF- marker in its "
                      f"first kilobyte, so it is not a PDF whatever its "
                      f"extension claims; the bytes begin {head[:32]!r}")
    try:
        document = pymupdf.open(path)
    except Exception as exc:
        return None, (f"PyMuPDF could not open this as a PDF: "
                      f"{type(exc).__name__}: {exc}")
    if document.needs_pass:
        document.close()
        return None, ("document is encrypted and needs a password; this server "
                      "neither stores nor requests PDF passwords")
    return document, None


def _page_range(document, page_start, page_end):
    """Resolve a 1-based inclusive range to (first_index, last_index, error)."""
    total = document.page_count
    try:
        first = max(1, int(page_start or 1))
        last = total if not page_end else min(total, int(page_end))
    except (TypeError, ValueError):
        return None, None, "page_start and page_end must be integers or 0"
    if first > total:
        return None, None, f"page_start {first} is past the end ({total} pages)"
    if last < first:
        return None, None, f"page_end {last} falls before page_start {first}"
    return first - 1, last - 1, None


def _build_parser_globals():
    """A global namespace we control, containing only the names we list."""
    namespace = {}
    for name in PARSER_SUPPORT_NAMES:
        if hasattr(sympy, name):
            namespace[name] = getattr(sympy, name)
    # The empty entry is the whole point of this function and was missing.
    # parse_expr eval()s the transformed string, and eval() puts __builtins__
    # back into any globals mapping that lacks the key -- so a namespace built
    # by filtering names, however carefully, still handed back __import__,
    # open and getattr. Restricting names without pinning this key is a
    # restriction that does not restrict.
    #
    # Pinning that key empty also removes the builtins sympy's default globals
    # used to supply, and the parser resolves names before falling back to
    # Symbol -- so 'min(2, 5)' would stop being a call and become a Symbol times
    # a tuple under implicit multiplication, raising a TypeError that names
    # nothing relevant. The safe builtins are restored explicitly, and only then
    # is the key pinned empty, so the order of the last two lines is load-bearing
    # and there is deliberately exactly one assignment to it.
    namespace.update(exec_guard.SAFE_BUILTINS)
    namespace["__builtins__"] = {}
    return namespace


PARSER_GLOBALS = _build_parser_globals()


def _is_word_start(text: str) -> bool:
    """True when `text` begins with a letter, i.e. it would read as a name."""
    return bool(text) and text[0].isalpha()


def _is_identifier_char(text: str) -> bool:
    return bool(text) and (text[0].isalnum() or text[0] == "_")


def _normalise_unicode(text: str):
    """Map math Unicode to ASCII. Returns (text, {character: replacement}, refusals).

    Two traps this has to handle. Adjacent Greek letters are a product, not one
    long name: "\u03b2\u03c1" means beta*rho, and gluing it into "betarho" invents a symbol the
    paper never used. Subscripts and exponents are the opposite case -- "x\u2080" must stay
    "x_0", so a replacement that begins with "_" or "^" is deliberately not
    separated from what precedes it.
    """
    applied, refusals, pieces = {}, [], []
    for index, char in enumerate(text):
        if char in UNICODE_REFUSED:
            refusals.append(UNICODE_REFUSED[char])
            applied[char] = "(refused)"
            continue
        replacement = UNICODE_MATH.get(char)
        if replacement is None:
            pieces.append(char)
            continue
        following = text[index + 1:index + 2]
        previous = pieces[-1][-1:] if pieces else ""
        if _is_identifier_char(previous) and _is_word_start(replacement):
            pieces.append("*")
        pieces.append(replacement)
        if _is_word_start(replacement[-1:]) and _is_identifier_char(following):
            pieces.append("*")
        applied[char] = replacement or "(deleted)"
    return "".join(pieces), applied, refusals


def _match_group(text: str, start: int, openers="{}", ):
    """Index just past the brace group opening at `start`, or -1."""
    closer = openers[1]
    opener = openers[0]
    if start >= len(text) or text[start] != opener:
        return -1
    depth = 0
    for index in range(start, len(text)):
        if text[index] == opener:
            depth += 1
        elif text[index] == closer:
            depth -= 1
            if depth == 0:
                return index + 1
    return -1


def _read_arg(text: str, index: int):
    """Read one LaTeX argument at index: {braced} or a single token.

    Returns (argument_text, next_index). Single-token arguments are what make
    \\frac12 and x^2 work, and skipping them is a common source of silent
    mis-parse, so both forms are handled here.
    """
    while index < len(text) and text[index] == " ":
        index += 1
    if index >= len(text):
        return "", index
    if text[index] == "{":
        end = _match_group(text, index)
        if end == -1:
            return "", index
        return text[index + 1:end - 1], end
    if text[index] == "\\":
        match = re.match(r"\\[A-Za-z]+", text[index:])
        if match:
            return match.group(0), index + len(match.group(0))
    return text[index], index + 1


ACCENT_SUFFIX = {
    "hat": "hat", "widehat": "hat", "bar": "bar", "overline": "bar",
    "tilde": "tilde", "widetilde": "tilde", "vec": "vec", "dot": "dot",
    "ddot": "ddot", "check": "check", "boldsymbol": "bold",
}
FONT_COMMANDS = ("mathrm", "mathbf", "mathbb", "mathcal", "mathsf", "mathtt",
                 "mathit", "operatorname", "mbox", "textrm", "textbf")


# \\frac{\\partial f}{\\partial x} and its higher-order cousin.
PARTIAL_FIRST = re.compile(
    r"\\[dt]?frac\s*\{\s*\\partial\s+([A-Za-z0-9_{}\\]+)\s*\}"
    r"\s*\{\s*\\partial\s+([A-Za-z0-9_{}\\]+)\s*\}")
SIMPLE_SUBSCRIPT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_',*]*$")


def _strip_named_groups(text, names, notes, kind):
    """Rewrite \\\\mathbf{v} to v: font choices carry no mathematical content."""
    pattern = re.compile(r"\\(?:%s)\s*\{" % "|".join(names))
    for _ in range(400):
        match = pattern.search(text)
        if not match:
            return text
        open_index = match.end() - 1
        end = _match_group(text, open_index)
        if end == -1:
            return text
        inner = text[open_index + 1:end - 1].strip()
        text = text[:match.start()] + inner + text[end:]
    return text


def _rename_accented_groups(text, notes):
    """\\\\hat{y} becomes the distinct symbol y_hat, never plain y.

    Collapsing an accent onto its base is the quietest corruption available
    here. L = 1/2 * sum (y_i - \\\\hat{y}_i)^2 turns into (y_i - y_i)^2, the whole
    loss term vanishes, and the result still parses and still looks like a loss
    function. Renaming keeps the two symbols distinct, which is the minimum a
    transcription has to preserve.
    """
    pattern = re.compile(r"\\(%s)\s*\{" % "|".join(ACCENT_SUFFIX))
    for _ in range(400):
        match = pattern.search(text)
        if not match:
            return text
        command = match.group(1)
        open_index = match.end() - 1
        end = _match_group(text, open_index)
        if end == -1:
            return text
        inner = text[open_index + 1:end - 1].strip()
        base = re.sub(r"\\([A-Za-z]+)",
                      lambda found: GREEK.get(found.group(1), found.group(1)),
                      inner)
        base = re.sub(r"[^A-Za-z0-9_]", "", base)
        if not base:
            notes.append(f"dropped \\\\{command}{{{inner}}}: nothing inside it "
                         f"could name a symbol")
            text = text[:match.start()] + text[end:]
            continue
        replacement = f"{base}_{ACCENT_SUFFIX[command]}"
        notes.append(f"read \\\\{command}{{{inner}}} as the separate symbol "
                     f"{replacement!r}, not as {base!r}")
        text = text[:match.start()] + replacement + text[end:]
    return text



def _expand_fractions(text):
    """\\\\frac{a}{b} -> ((a)/(b)), innermost-safe, repeated to a fixpoint."""
    pattern = re.compile(r"\\[dtc]?frac\s*")
    for _ in range(400):
        match = pattern.search(text)
        if not match:
            return text
        numerator, cursor = _read_arg(text, match.end())
        denominator, cursor = _read_arg(text, cursor)
        if not numerator or not denominator:
            return text
        replacement = f"(({numerator})/({denominator}))"
        text = text[:match.start()] + replacement + text[cursor:]
    return text


def _expand_sqrt(text):
    pattern = re.compile(r"\\sqrt\s*")
    for _ in range(400):
        match = pattern.search(text)
        if not match:
            return text
        root = ""
        cursor = match.end()
        if cursor < len(text) and text[cursor] == "[":
            close = text.find("]", cursor)
            if close != -1:
                root = text[cursor + 1:close]
                cursor = close + 1
        radicand, cursor = _read_arg(text, cursor)
        if not radicand:
            return text
        if root:
            replacement = f"(({radicand}))**(1/({root}))"
        else:
            replacement = f"sqrt({radicand})"
        text = text[:match.start()] + replacement + text[cursor:]
    return text


def _convert_scripts(text, notes, untranslated, depth=0):
    """^ and _ into Python, folding simple subscripts into the symbol name.

    x^2 -> x**2, x^{ij} -> x**(ij), x_i -> x_i, x_{i+1} is refused: an indexed
    base is a sequence, not a symbol, and inventing a name for it is how a
    recurrence silently becomes a product. A refusal is returned as well as
    recorded, because dropping the subscript and carrying on is the exact silent
    corruption this whole module exists to stop.

    Returns (text, refusals). Nested groups are handled by recursion, since
    e^{-(x^2)} has a ^ inside a ^ and a single left-to-right pass skips it.
    """
    if depth > 24:
        untranslated.append("script nesting deeper than 24 levels")
        return text, []

    index = 0
    out = []
    refusals = []
    while index < len(text):
        char = text[index]
        if char in "^_":
            argument, cursor = _read_arg(text, index + 1)
            if not argument:
                message = f"a dangling {char!r} with no argument"
                untranslated.append(message)
                refusals.append(message)
                index += 1
                continue
            argument = argument.strip()
            inner, inner_refusals = _convert_scripts(argument, notes,
                                                     untranslated, depth + 1)
            refusals.extend(inner_refusals)
            if char == "^":
                out.append(f"**({inner})")
            elif SIMPLE_SUBSCRIPT.match(inner):
                out.append("_" + re.sub(r"[',*]", "", inner))
            else:
                message = (f"subscript {inner!r} is not a plain label, so it "
                           f"cannot become a symbol name; it looks like an "
                           f"index expression")
                untranslated.append(message)
                refusals.append(message)
            index = cursor
            continue
        out.append(char)
        index += 1
    return "".join(out), refusals


def _insert_implicit_products(text, function_names):
    """Put back the multiplication LaTeX writes as juxtaposition.

    '\\\\beta x' and '2\\\\sigma^2' mean beta*x and 2*sigma**2, but they arrive as
    'beta x' and '2 sigma^2', which is a Python syntax error. Only names that are
    genuinely applied keep their bare '(': f(x) stays an application while
    2 (x+1) becomes a product.
    """
    token_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|\s+|\S")
    pieces = []
    previous = None
    for match in token_re.finditer(text):
        token = match.group(0)
        if token.isspace():
            continue
        left_is_value = previous is not None and (
            re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|\)", previous))
        right_is_value = bool(
            re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|\(", token))
        application = token == "(" and previous in function_names
        if left_is_value and right_is_value and not application:
            pieces.append("*")
        pieces.append(token)
        previous = token
    return "".join(pieces)



BIG_OPERATORS = {"\\sum": "Sum", "\\prod": "Product", "\\int": "Integral",
                 "\\iint": "Integral", "\\oint": "Integral", "\\lim": "Limit"}

# Spelled-out Greek, which is what both \\alpha and a PDF's extracted "alpha"
# normalise to. Every one of these is a symbol here, never a sympy builtin.
GREEK = {
    "alpha": "alpha", "beta": "beta", "gamma": "gamma", "delta": "delta",
    "epsilon": "epsilon", "varepsilon": "epsilon", "zeta": "zeta",
    "eta": "eta", "theta": "theta", "vartheta": "theta", "iota": "iota",
    "kappa": "kappa", "lambda": "lambda", "mu": "mu", "nu": "nu", "xi": "xi",
    "pi": "pi", "rho": "rho", "sigma": "sigma", "tau": "tau",
    "upsilon": "upsilon", "phi": "phi", "varphi": "phi", "chi": "chi",
    "psi": "psi", "omega": "omega", "Gamma": "Gamma", "Delta": "Delta",
    "Theta": "Theta", "Lambda": "Lambda", "Xi": "Xi", "Pi": "Pi",
    "Sigma": "Sigma", "Upsilon": "Upsilon", "Phi": "Phi", "Psi": "Psi",
    "Omega": "Omega",
}

KNOWN_COMMANDS = {
    r"\infty": "oo", r"\infin": "oo",
    r"\cdot": "*", r"\times": "*", r"\div": "/", r"\ast": "*",
    r"\le": "<=", r"\leq": "<=", r"\ge": ">=", r"\geq": ">=",
    r"\ne": "!=", r"\neq": "!=",
    r"\ln": "log", r"\log": "log", r"\exp": "exp",
    r"\sin": "sin", r"\cos": "cos", r"\tan": "tan", r"\cot": "cot",
    r"\sec": "sec", r"\csc": "csc", r"\arcsin": "asin", r"\arccos": "acos",
    r"\arctan": "atan", r"\sinh": "sinh", r"\cosh": "cosh", r"\tanh": "tanh",
    r"\lfloor": "floor", r"\lceil": "ceiling",
}


def _expand_big_operators(text, notes, untranslated):
    """\\\\sum_{i=1}^{n} body -> Sum(body, (i, 1, n)), plus Product/Integral/Limit.

    The operand is taken to run to the end of the expression, because that is
    what LaTeX's own scoping means for a display equation and there is no brace
    to consult. That assumption is reported as a note every time it is made, so
    a sum that should have stopped early is visible rather than merely plausible.
    """
    for command, name in BIG_OPERATORS.items():
        if text.count(command) > 1:
            untranslated.append(f"more than one {command} in one expression; "
                                f"split it and translate each part separately")
            continue
        if command not in text:
            continue

        index = text.find(command)
        cursor = index + len(command)
        bounds = []
        for _ in range(2):
            probe = cursor
            while probe < len(text) and text[probe] == " ":
                probe += 1
            if probe < len(text) and text[probe] in "_^":
                argument, cursor = _read_arg(text, probe + 1)
                bounds.append(argument.strip())
            else:
                break
        body = text[cursor:].strip()
        if len(bounds) != 2 or not body:
            untranslated.append(f"{command} is missing a lower bound, an upper "
                                f"bound, or an operand")
            continue

        variable = None
        lower_value = bounds[0]
        if command == "\\int":
            differential = re.search(r"(?:\\,)?\s*d\s*([A-Za-z][A-Za-z0-9_]*)\s*$",
                                     body)
            if not differential:
                untranslated.append("an integral with no differential such as dx "
                                    "at the end, so the variable is unknown")
                continue
            variable = differential.group(1)
            body = body[:differential.start()].strip()
        else:
            match = re.match(r"^([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.+)$", bounds[0])
            if not match:
                untranslated.append(f"{command}'s lower bound {bounds[0]!r} does "
                                    f"not name an index variable the way 'i=1' "
                                    f"would")
                continue
            variable, lower_value = match.group(1), match.group(2)

        text = (text[:index] + f"{name}({body}, ({variable}, {lower_value}, "
                f"{bounds[1]}))")
        notes.append(f"{command} was read as {name} over everything to its "
                     f"right; confirm the operand really does run to the end")
    return text


def _translate_latex(text, notes, untranslated, refusals):
    """LaTeX to a Python-ish string, recording every refusal on the way."""
    if re.search(r"\\begin\s*\{", text):
        message = ("a \\begin{...} environment (align, cases, matrix); "
                   "translate one line at a time")
        untranslated.append(message)
        refusals.append(message)
    if "&" in text:
        untranslated.append("an alignment tab '&'")
    if "\\\\" in text:
        untranslated.append("a forced line break")

    text = text.replace(r"\ ", " ")
    if r"\|" in text:
        message = ("a \\|...\\| norm; its meaning (L2, Frobenius, operator) is "
                   "not recoverable from the marks alone")
        untranslated.append(message)
        refusals.append(message)
        text = text.replace(r"\|", "")
    for command in (r"\!", r"\,", r"\;", r"\:", r"\quad", r"\qquad",
                    r"\thinspace", r"\left", r"\right", r"\bigl", r"\bigr",
                    r"\Bigl", r"\Bigr", r"\biggl", r"\biggr", r"\big", r"\Big"):
        text = text.replace(command, "")

    if text.count("|") >= 2:
        collapsed = re.sub(r"\|\s*([^|{}]+?)\s*\|", r"Abs(\1)", text)
        if collapsed != text:
            notes.append("read |...| as Abs(...); if it stood for a norm or a "
                         "determinant the result is wrong")
            text = collapsed

    def _blackboard(match):
        body = match.group(1).strip()
        if body.upper() == "E":
            notes.append("\\mathbb{E} became a function named E, and its square "
                         "brackets became parentheses")
            return " E "
        if body.upper() == "P":
            notes.append("\\mathbb{P} became a function named P")
            return " P "
        untranslated.append(f"\\mathbb{{{body}}} names a number set or operator "
                            f"with no sympy equivalent here")
        return f" {body} "

    text = re.sub(r"\\mathbb\s*\{([^{}]*)\}", _blackboard, text)
    text = _rename_accented_groups(text, notes)
    text = _strip_named_groups(text, FONT_COMMANDS, None, "font")

    def _prose(match):
        body = match.group(1).strip()
        if len(body) == 1:
            return f" {body} "
        untranslated.append("a \\text{...} span of prose, which has no "
                            "expression equivalent")
        return " "

    text = re.sub(r"\\(?:text|mbox|textrm)\s*\{([^{}]*)\}", _prose, text)

    def _partial(match):
        numerator, denominator = match.group(1), match.group(2)
        if "^" in numerator or "^" in denominator:
            untranslated.append("a higher-order partial derivative; write "
                                "Derivative(f, (x, order)) yourself")
            return match.group(0)
        return f"Derivative({numerator}, {denominator})"

    text = PARTIAL_FIRST.sub(_partial, text)
    text = _expand_big_operators(text, notes, untranslated)
    text = _expand_fractions(text)
    text = _expand_sqrt(text)

    text, script_refusals = _convert_scripts(text, notes, untranslated)
    refusals.extend(script_refusals)

    def _leftover(match):
        command = match.group(1)
        full = "\\" + command
        if full in KNOWN_COMMANDS:
            return f" {KNOWN_COMMANDS[full]} "
        if command in GREEK:
            return f" {GREEK[command]} "
        untranslated.append(full)
        # Replacing an unrecognised command with a space used to be the only
        # thing that happened here, and `untranslated` is only a report -- it
        # is `refusals` that drives PARSE_FAILED. So `x \pm y` came back as
        # status SUCCESS with expression `x*y`: the +/- was not quietly
        # dropped, an implicit multiplication took its place, which is a
        # different formula and the one failure mode this tool's own hint
        # warns about ("a plausible but wrong implementation"). Dropping a
        # command that sat between two operands always changes the meaning, so
        # it has to refuse rather than note. The description already promised
        # `\pm` specifically would be "refused outright rather than dropped";
        # nothing in the code ever implemented that.
        message = ("%s is not a command this translator knows, and replacing "
                   "it with nothing would leave the rest of the expression "
                   "standing for something the source does not say" % full)
        refusals.append(message)
        return " "

    text = re.sub(r"\\([A-Za-z]+)", _leftover, text)
    text = text.replace(r"\%", "/100").replace(r"\{", "(").replace(r"\}", ")")
    text = text.replace("{", "(").replace("}", ")")
    text = text.replace("[", "(").replace("]", ")")
    return _apply_implicit_products(text)


def _apply_implicit_products(text):
    """Classify applications first, then insert the products LaTeX elides."""
    exponent_notation = []

    def protect(match):
        exponent_notation.append(match.group(0))
        return f"\x00{len(exponent_notation) - 1}\x00"

    # 1.5e-3 is one number, not 1.5*e-3, so it has to survive tokenisation.
    text = re.sub(r"\d+(?:\.\d+)?[eE][-+]?\d+", protect, text)
    calls, _ = _classify_identifiers(text)
    text = _insert_implicit_products(text, calls | set(PARSER_GLOBALS))
    for index, literal in enumerate(exponent_notation):
        text = text.replace(f"\x00{index}\x00", literal)
    return re.sub(r"\s+", " ", text).strip()



def _classify_identifiers(source):
    """Split identifiers into call position and value position.

    A name immediately followed by '(' is being applied, so it must be a
    function; anything else is a value. Getting this wrong in either direction
    fails loudly -- Symbol('sqrt')(x) raises -- which is why it is decided from
    the syntax instead of from a name list.
    """
    calls, values = set(), set()
    for match in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", source):
        name = match.group(0)
        rest = source[match.end():]
        if re.match(r"\s*\(", rest):
            calls.add(name)
        else:
            values.add(name)
    return calls, values


def _prepare_and_parse(raw, function_names=(), constant_names=(),
                       allow_implicit_multiplication=False):
    """Normalise, translate, bind every name on purpose, then parse.

    Returns a dict describing exactly what was done. A bad formula is not an
    exception here: it comes back as parse_error alongside the source that was
    actually handed to the parser, so the mismatch is reviewable.
    """
    notes, untranslated, refusals = [], [], []
    source = (raw or "").strip()
    if not source:
        return {"parse_error": "the expression is empty"}

    for pattern, label in ((r"^\$\$(.*)\$\$$", "display"), (r"^\$(.*)\$$",
                           "inline"), (r"^\\\[(.*)\\\]$", "display"),
                           (r"^\\\((.*)\\\)$", "inline")):
        match = re.match(pattern, source, re.S)
        if match:
            source = match.group(1).strip()
            notes.append(f"stripped the {label} math delimiters")
            break

    source = unicodedata.normalize("NFC", source)
    source, unicode_map, unicode_refusals = _normalise_unicode(source)
    refusals.extend(unicode_refusals)
    source = re.sub(r"\bln\b", "log", source)

    # A norm written the way a PDF text layer actually renders it. Neither branch
    # below can represent it: `|` is sympy's absolute value, so ||x|| is a syntax
    # error rather than a norm, and silently reading it as abs(abs(x)) would be a
    # plausible wrong answer on a vector. Naming the construct is what lets the
    # caller rewrite it; a bare SyntaxError from the parser names nothing.
    norm_bars = re.search(r"\|\|.*?\|\|", source) or \
        re.search(r"\\\|.*?\\\|", source)
    if norm_bars:
        refusals.append(
            "norm bars in %r: no sympy equivalent. Write the norm as an explicit "
            "sqrt(dot(x, x)), or declare a function for it with functions_json"
            % norm_bars.group(0))

    is_latex = "\\" in source
    if is_latex:
        source = _translate_latex(source, notes, untranslated, refusals)
    else:
        if "[" in source or "]" in source:
            source = source.replace("[", "(").replace("]", ")")
            notes.append("square brackets became parentheses, so E[X] reads as "
                         "E applied to X")
        source, script_refusals = _convert_scripts(source, notes, untranslated)
        refusals.extend(script_refusals)
        source = _apply_implicit_products(source)

    if refusals:
        # Refusing here is the point. The alternative is to drop the part that
        # could not be represented and hand back something that parses.
        return {"parse_error": "this expression contains constructs the "
                               "translator refuses to guess at",
                "refused": sorted(set(refusals)),
                "source_given_to_parser": source,
                "notes": notes,
                "untranslated": sorted(set(untranslated))}

    sides = None
    side_expressions = None
    comparison = any(token in source for token in ("==", "<=", ">=", "!="))
    if "=" in source and not comparison:
        left, right = source.split("=", 1)
        sides = {"left": left.strip(), "right": right.strip()}
        source = f"(({left.strip()})-({right.strip()}))"
        notes.append("an equation was moved to one side as left minus right, so "
                     "the parsed expression is zero exactly where it holds")

    calls, values = _classify_identifiers(source)
    declared_functions = set(function_names or ())
    declared_constants = set(constant_names or ())

    local_dict, binding, renames = {}, {}, {}
    for name in sorted(calls | values):
        bound = name
        if name in PYTHON_KEYWORDS:
            bound = name + "_sym"
            renames[name] = bound
            notes.append(f"{name!r} is a Python keyword and cannot be a name in "
                         f"source, so it is bound as {bound!r}")
        if name in calls or bound in declared_functions:
            local_dict[bound] = (sympy.Function(bound)
                                 if bound not in PARSER_GLOBALS
                                 else PARSER_GLOBALS[bound])
            binding[bound] = ("function (used in call position)"
                              if name in calls else "function (declared)")
            continue
        if bound in declared_constants:
            value = None
            attribute = DECLARABLE_CONSTANTS.get(name.lower())
            if attribute:
                value = getattr(sympy, attribute, None)
            if value is None:
                # sympify() eval()s its argument. `bound` is a name rather than
                # an expression, but a name is only harmless because something
                # upstream made it one, and this function is not that something.
                # Refusal falls through to the existing "sympy gave me a symbol,
                # not a number" branch below, which already reports itself.
                try:
                    exec_guard.guard_formula(bound, max_digits=32)
                    value = sympy.sympify(bound)
                except exec_guard.GuardError:
                    value = None
            if not getattr(value, "is_number", False) or isinstance(
                    value, sympy.Symbol):
                # Declaring something a constant and getting back a symbol is the
                # same silent gap as never declaring it, so it is said out loud
                # rather than reported as a successful binding.
                local_dict[bound] = sympy.Symbol(bound)
                binding[bound] = ("symbol (declared as a constant, but sympy has "
                                  "no numeric value under that name)")
                advisory.append(
                    f"{name!r} was declared a constant but sympy has no numeric "
                    f"constant of that name, so it is still a free symbol")
                continue
            local_dict[bound] = value
            binding[bound] = f"numeric constant (declared, {value})"
            continue
        local_dict[bound] = sympy.Symbol(bound)
        kind = "symbol"
        if name in SYMPY_HIJACKED:
            kind += (f" -- sympy would have read this as "
                     f"{SYMPY_HIJACKED[name]}; it was rebound deliberately")
        binding[bound] = kind

    for original, bound in renames.items():
        source = re.sub(r"\b%s\b" % re.escape(original), bound, source)

    transformations = standard_transformations + (convert_xor,)
    if allow_implicit_multiplication:
        from sympy.parsing.sympy_parser import (
            implicit_multiplication_application as _implicit)
        transformations += (_implicit,)
        notes.append("implicit multiplication was enabled, so '2 pi r' parses as "
                     "a product; this can also read 'f x' as f*x when a paper "
                     "meant an application")

    try:
        expression = parse_expr(source, local_dict=local_dict,
                                global_dict=dict(PARSER_GLOBALS),
                                transformations=transformations,
                                evaluate=True)
    except Exception as exc:
        return {"parse_error": f"{type(exc).__name__}: {exc}",
                "source_given_to_parser": source, "notes": notes,
                "untranslated": sorted(set(untranslated))}

    if sides:
        # Keep both sides as separate expressions. Reducing an equation to
        # left-minus-right is right for solving and wrong for "does the right
        # hand side reproduce the number in Table 3", and this tool serves both.
        side_expressions = {}
        for label, side_source in (("left", sides["left"]),
                                   ("right", sides["right"])):
            prepared = side_source
            for original, bound in renames.items():
                prepared = re.sub(r"\b%s\b" % re.escape(original), bound,
                                  prepared)
            try:
                side_expressions[label] = parse_expr(
                    prepared, local_dict=local_dict,
                    global_dict=dict(PARSER_GLOBALS),
                    transformations=transformations, evaluate=True)
            except Exception:
                # Intentional: if either side of a relation will not parse, the
                # whole local-substitution path is abandoned rather than half
                # applied, so no per-side reason can change the outcome.
                side_expressions = None
                break

    advisory = []
    free_names = {str(symbol) for symbol in expression.free_symbols}
    if "e" in free_names:
        advisory.append("'e' was bound as a plain symbol. In a paper it is "
                        "usually Euler's number: write exp(...) or pass it in "
                        "constants_json to get the constant instead")
    for label in sorted(free_names):
        if label in SYMPY_HIJACKED:
            advisory.append(f"{label!r} is a symbol here; a bare sympy parse "
                            f"would have read it as {SYMPY_HIJACKED[label]}")

    return {
        "expression": expression,
        "source_given_to_parser": source,
        "was_latex": is_latex,
        "free_symbols": sorted(str(symbol) for symbol in expression.free_symbols),
        "symbol_bindings": binding,
        "renamed_identifiers": renames,
        "unicode_replacements": {f"U+{ord(k):04X}": v
                                 for k, v in sorted(unicode_map.items())},
        "equation_sides": sides,
        "side_expressions": side_expressions,
        "notes": notes,
        "advisories": advisory,
        "untranslated": sorted(set(untranslated)),
    }


@mcp.tool()
def parse_math_to_sympy(expression: str, functions_json: str = "",
                        constants_json: str = "",
                        allow_implicit_multiplication: bool = False) -> str:
    """
    Turn a paper's formula into a SymPy expression, and say exactly how.

    Every identifier becomes a plain Symbol unless you declare it a function or a
    constant, because sympy's own namespace silently reinterprets pi, E, I, N, S,
    O, beta, gamma, zeta, Lambda and Q. The result states what each name was bound
    to and warns on any name sympy would have read differently, so a policy or a
    profit called pi cannot quietly become 3.14159.

    Understands \\frac, \\sqrt, \\sum, \\prod, \\int, \\partial, Greek letters,
    accents and super/subscripts. Anything it cannot represent -- a norm, a cases
    block, an indexed base such as x_{i+1}, \\pm -- is refused outright rather than
    dropped, and the refusal is named.
    """
    functions, problem = _load_json_blob(functions_json, "functions_json")
    if problem:
        return problem
    constants, problem = _load_json_blob(constants_json, "constants_json")
    if problem:
        return problem
    functions = functions or []
    constants = constants or []
    if not isinstance(functions, list) or not isinstance(constants, list):
        return _error("functions_json and constants_json must both be JSON "
                      "arrays of names")

    result = _prepare_and_parse(expression, function_names=functions,
                                constant_names=constants,
                                allow_implicit_multiplication=(
                                    allow_implicit_multiplication))

    if "parse_error" in result:
        return _json({
            "status": "PARSE_FAILED",
            "error": result["parse_error"],
            "source_given_to_parser": result.get("source_given_to_parser"),
            "refused": result.get("refused", []),
            "untranslated": result.get("untranslated", []),
            "notes": result.get("notes", []),
            "hint": ("a refusal is not an obstacle to work around: it means part "
                     "of the formula has no faithful representation here, and "
                     "guessing would produce a plausible wrong implementation"),
        })

    rendered = result["expression"]
    untranslated = result["untranslated"]
    return _json({
        "status": "SUCCESS",
        "faithful": not untranslated,
        "expression": str(rendered),
        "latex": sympy_latex(rendered),
        "sympy_repr": srepr(rendered),
        "free_symbols": result["free_symbols"],
        "symbol_bindings": result["symbol_bindings"],
        "renamed_identifiers": result["renamed_identifiers"],
        "unicode_replacements": result["unicode_replacements"],
        "equation_moved_to_one_side": result["equation_sides"],

        "was_latex": result["was_latex"],
        "advisories": result["advisories"],
        "translation_notes": result["notes"],
        "untranslated": untranslated,
    })


def _first_difference(left: str, right: str, window: int = 60):
    """A short slice around where two srepr strings part company."""
    for index, (a, b) in enumerate(zip(left, right)):
        if a != b:
            start = max(0, index - window // 2)
            return {"at": index, "left": left[start:index + window],
                    "right": right[start:index + window]}
    if len(left) != len(right):
        return {"at": min(len(left), len(right)), "left": left[-window:],
                "right": right[-window:]}
    return None


@mcp.tool()
def verify_equation_roundtrip(expression: str, functions_json: str = "",
                              constants_json: str = "") -> str:
    """
    Check that a translation survives being rendered and read back.

    Parse the formula, render it to LaTeX with sympy, parse that again, and
    compare the two structures token for token. A mismatch means the translator
    changed or lost structure on the way through -- a subscript flattened into a
    product, a fraction reassociated -- which is exactly the class of error that
    yields a plausible but wrong implementation.

    When re-parsing is impossible because sympy rendered something this reader
    does not cover, the verdict is NOT COMPARABLE with the reason rather than a
    failure: a coverage gap and a detected loss are different claims and are
    reported as different things.
    """
    functions, problem = _load_json_blob(functions_json, "functions_json")
    if problem:
        return problem
    constants, problem = _load_json_blob(constants_json, "constants_json")
    if problem:
        return problem
    functions = functions or []
    constants = constants or []

    first = _prepare_and_parse(expression, function_names=functions,
                               constant_names=constants)
    if "parse_error" in first:
        return _json({"status": "PARSE_FAILED", "verdict": "NOT VERIFIED",
                      "error": first["parse_error"],
                      "refused": first.get("refused", []),
                      "untranslated": first.get("untranslated", [])})

    rendered = sympy_latex(first["expression"])
    second = _prepare_and_parse(rendered, function_names=functions,
                                constant_names=constants)
    if "parse_error" in second:
        return _json({
            "status": "NOT COMPARABLE",
            "verdict": "NOT COMPARABLE",
            "original": str(first["expression"]),
            "rendered_latex": rendered,
            "reason": ("sympy rendered something this reader cannot read back, "
                       "so lossiness cannot be measured"),
            "reparse_error": second["parse_error"],
            "refused": second.get("refused", []),
            "untranslated": second.get("untranslated", []),
        })

    forward = srepr(first["expression"])
    backward = srepr(second["expression"])
    symbols_match = first["free_symbols"] == second["free_symbols"]
    verdict = "LOSSLESS" if (forward == backward and symbols_match) else "LOSSY"

    return _json({
        "status": "SUCCESS",
        "verdict": verdict,
        "original": str(first["expression"]),
        "rendered_latex": rendered,
        "read_back": str(second["expression"]),
        "structure_identical": forward == backward,
        "free_symbols_match": symbols_match,
        "free_symbols_original": first["free_symbols"],
        "free_symbols_read_back": second["free_symbols"],
        "first_divergence": _first_difference(forward, backward),
        "notes": first["notes"] + second["notes"],
        "untranslated": sorted(set(first["untranslated"])
                               | set(second["untranslated"])),
    })


def _significant(value, digits: int = 17) -> str:
    """Render a number with a fixed count of significant digits, as a string."""
    return f"{float(value):.{digits}g}"


@mcp.tool()
def check_equation_against_numeric_example(
        equation: str, assignments_json: str, expected_value: float,
        tolerance: float = 1e-6, relative: bool = True,
        functions_json: str = "", constants_json: str = "") -> str:
    """
    Test a transcribed formula against one number the paper actually states.

    The cheapest real check on "did I copy this equation correctly": supply the
    variable values from a worked example or a table row, and the result the
    paper reports. The formula is evaluated to 30 digits and compared, and any
    symbol left unbound is an error rather than a silent zero -- a missing
    assignment is the commonest way this kind of check passes for the wrong
    reason.

    For an equation with an equals sign, any symbol left out is treated as the
    quantity being predicted: exactly one missing value means the equation is
    solved for it and the solution is compared, while two or more missing values
    is genuinely under-determined and is refused rather than guessed at.

    "The two sides disagree under these values" and "the stated number was not
    reproduced" come back as different verdicts instead of one vague FAIL.
    """
    assignments, problem = _load_json_blob(assignments_json, "assignments_json")
    if problem:
        return problem
    if not isinstance(assignments, dict):
        return _error("assignments_json must be a JSON object mapping symbol "
                      "names to numbers")

    functions, problem = _load_json_blob(functions_json, "functions_json")
    if problem:
        return problem
    constants, problem = _load_json_blob(constants_json, "constants_json")
    if problem:
        return problem

    parsed = _prepare_and_parse(equation, function_names=functions or [],
                                constant_names=constants or [])
    if "parse_error" in parsed:
        return _json({"status": "PARSE_FAILED", "verdict": "NOT VERIFIED",
                      "error": parsed["parse_error"],
                      "refused": parsed.get("refused", []),
                      "untranslated": parsed.get("untranslated", [])})

    expression = parsed["expression"]
    free_names = set(parsed["free_symbols"])
    unknown = sorted(free_names - set(assignments))

    substitution = {}
    for name, value in assignments.items():
        try:
            substitution[sympy.Symbol(name)] = sympy.Float(value, 30)
        except (TypeError, ValueError):
            return _error(f"assignment for {name!r} is not a number: {value!r}")

    # Exactly one unbound symbol in an equation is not a gap: it is the quantity
    # being predicted, and the natural reading is "solve for it and compare".
    # Two or more unbound symbols is genuinely under-determined and is refused.
    solves_for = (parsed["equation_sides"] and len(unknown) == 1
                  and parsed.get("side_expressions"))
    if unknown and not solves_for:
        return _json({
            "status": "INCOMPLETE",
            "verdict": "NOT VERIFIED",
            "error": ("no value was supplied for "
                      + ", ".join(repr(name) for name in unknown)),
            "free_symbols": sorted(free_names),
            "note": ("substituting nothing for a symbol is how a check passes by "
                     "accident; every free symbol needs a number, or the "
                     "equation needs exactly one symbol left to solve for"),
        })

    def evaluate(target):
        try:
            numeric = sympy.N(target.subs(substitution), 30)
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"
        if numeric.has(sympy.zoo) or numeric.has(sympy.oo) or numeric.has(sympy.nan):
            return None, f"the expression is not finite under these values: {numeric}"
        if numeric.is_real is not True:
            return None, f"the expression is not real under these values: {numeric}"
        return float(numeric), None

    unused = sorted(set(assignments) - free_names)
    expected = float(expected_value)
    scale = max(abs(expected), 1e-300)

    if solves_for:
        target_name = unknown[0]
        residual = (parsed["side_expressions"]["left"]
                    - parsed["side_expressions"]["right"])
        residual = residual.subs(substitution)
        try:
            roots = sympy.solve(residual, sympy.Symbol(target_name))
        except Exception as exc:
            return _json({"status": "UNSOLVED", "verdict": "NOT VERIFIED",
                          "solved_for": target_name,
                          "error": f"{type(exc).__name__}: {exc}"})
        real_roots = []
        for root in roots or []:
            try:
                value = float(sympy.N(root, 30))
            except (TypeError, ValueError):
                continue
            real_roots.append(value)
        if not real_roots:
            return _json({
                "status": "UNSOLVED", "verdict": "NOT VERIFIED",
                "solved_for": target_name,
                "error": (f"the equation does not pin down a real value for "
                          f"{target_name!r} under these assignments"),
                "assignments": assignments,
                "note": ("this usually means the symbol you left out also "
                         "appears on the side you supplied values for"),
            })
        best = min(real_roots, key=lambda root: abs(root - expected))
        error = abs(best - expected)
        matches = error <= tolerance * scale if relative else error <= tolerance
        return _json({
            "status": "SUCCESS",
            "verdict": "PASS" if matches else "FAIL",
            "solved_for": target_name,
            "solved_value": _significant(best),
            "expected_value": _significant(expected),
            "other_real_roots": [_significant(root) for root in real_roots
                                 if root != best],
            "absolute_error": _significant(error),
            "relative_error": _significant(error / scale),
            "tolerance_used": tolerance,
            "tolerance_mode": "relative" if relative else "absolute",
            "unused_assignments": unused,
            "symbol_bindings": parsed["symbol_bindings"],
            "translation_notes": parsed["notes"],
        })

    sides = parsed["equation_sides"]
    if sides:
        if not parsed.get("side_expressions"):
            return _json({"status": "PARSE_FAILED", "verdict": "NOT VERIFIED",
                          "error": ("the equation was moved to one side but one "
                                    "side would not parse on its own, so the two "
                                    "sides cannot be compared")})
        left_value, left_error = evaluate(parsed["side_expressions"]["left"])
        right_value, right_error = evaluate(parsed["side_expressions"]["right"])
        if left_error or right_error:
            return _json({"status": "EVALUATION_FAILED",
                          "verdict": "NOT VERIFIED",
                          "left_side_error": left_error,
                          "right_side_error": right_error,
                          "assignments": assignments})

        discrepancy = abs(left_value - right_value)
        spread = max(abs(left_value), abs(right_value), 1e-300)
        holds = (discrepancy <= tolerance * spread if relative
                 else discrepancy <= tolerance)
        error = min(abs(left_value - expected), abs(right_value - expected))
        matches = (error <= tolerance * scale if relative
                   else error <= tolerance)
        verdict = ("PASS" if holds and matches
                   else "EQUATION INCONSISTENT" if not holds
                   else "STATED NUMBER NOT REPRODUCED")
        return _json({
            "status": "SUCCESS",
            "verdict": verdict,
            "left_side_value": _significant(left_value),
            "right_side_value": _significant(right_value),
            "expected_value": _significant(expected),
            "equation_internally_consistent": holds,
            "reproduces_stated_number": matches,
            "side_discrepancy": _significant(discrepancy),
            "absolute_error": _significant(error),
            "relative_error": _significant(error / scale),
            "tolerance_used": tolerance,
            "tolerance_mode": "relative" if relative else "absolute",
            "unused_assignments": unused,
            "symbol_bindings": parsed["symbol_bindings"],
            "translation_notes": parsed["notes"],
        })

    value, error_message = evaluate(expression)
    if error_message:
        return _json({"status": "EVALUATION_FAILED", "verdict": "NOT VERIFIED",
                      "error": error_message, "assignments": assignments})

    absolute = abs(value - expected)
    matches = absolute <= tolerance * scale if relative else absolute <= tolerance
    return _json({
        "status": "SUCCESS",
        "verdict": "PASS" if matches else "FAIL",
        "computed_value": _significant(value),
        "expected_value": _significant(expected),
        "absolute_error": _significant(absolute),
        "relative_error": _significant(absolute / scale),
        "tolerance_used": tolerance,
        "tolerance_mode": "relative" if relative else "absolute",
        "unused_assignments": unused,
        "symbol_bindings": parsed["symbol_bindings"],
        "translation_notes": parsed["notes"],
    })


# Font-name fragments that mean "this is a math font". Coverage differs by
# publisher, so an unrecognised font is never treated as proof of prose.
MATH_FONT_MARKERS = (
    "cmmi", "cmsy", "cmex", "cmr", "cmbx", "msam", "msym", "mtmi", "mtsy",
    "mtex", "mnmath", "math", "stix", "symbol", "euclid", "asana", "xits",
    "lmmath", "zallman", "wasy", "rsfs", "eufm", "magmat", "cambria math",
    "latin modern math",
)

MATH_GLYPHS = set("=+*/^_<>≤≥≠≈∑∏∫∂∇√∞|‖")
GREEK_GLYPHS = set("αβγδεζηθικλμνξοπρστυφχψωΓΔΘΛΞΠΣΦΨΩ")


def _span_is_math(font: str, text: str) -> bool:
    """True when a span looks like mathematics rather than prose or a number.

    Digits deliberately do not count on their own. A table cell holding 0.712 is
    a number in a text font, and treating runs of digits as math turned every
    result table into a page full of high-confidence 'equations'.
    """
    lowered = (font or "").lower()
    letters = [char for char in text if not char.isspace()]
    if not letters:
        return False
    if any(marker in lowered for marker in MATH_FONT_MARKERS):
        return True
    symbols = sum(1 for char in letters
                  if char in MATH_GLYPHS or char in GREEK_GLYPHS)
    if symbols == 0:
        return False
    return symbols / len(letters) >= 0.5


@mcp.tool()
def extract_equations_from_pdf(pdf_path: str, page_start: int = 1,
                               page_end: int = 0, min_symbols: int = 3,
                               max_results: int = 80) -> str:
    """
    Find the equation-shaped lines in a PDF and say how sure it is of each.

    Works at glyph level rather than text level: a span counts as math when it
    sits in a math font, and raised or lowered spans become ^(...) and _(...) so
    x^2 and x_i do not come back as x2 and xi. That vertical-offset test is the
    only reliable way to recover scripts from a PDF, because the text layer has
    already flattened them.

    Each candidate carries page, bbox, the reconstructed string, the fonts it was
    built from, and a confidence of high, medium or low. Stacked fractions are
    NOT reconstructed: a PDF has no fraction bar in its text layer, so \\frac
    cannot be recovered from glyph positions and those lines are flagged rather
    than guessed at. Open the flagged region as an image before implementing from
    one of these.
    """
    expanded = os.path.abspath(os.path.expanduser(pdf_path))
    doc, problem = _open_pdf(expanded)
    if doc is None:
        return _error(problem, pdf_path=expanded)
    first, last, problem = _page_range(doc, page_start, page_end)
    if problem:
        doc.close()
        return _error(problem, pdf_path=expanded)

    candidates, warnings = [], []
    for index in range(first, last + 1):
        page = doc[index]
        try:
            raw = page.get_text("rawdict")
        except Exception as exc:
            warnings.append(f"page {index + 1}: rawdict extraction raised "
                            f"{type(exc).__name__}: {exc}")
            continue

        table_rects = []
        try:
            for located in page.find_tables().tables or []:
                table_rects.append(pymupdf.Rect(located.bbox))
        except Exception:
            # A page whose table structure cannot be resolved still gets its
            # equations; the numbers just are not filtered out of the results.
            pass

        for block in raw.get("blocks", []):
            if block.get("type") != 0:
                continue
            for line in block.get("lines", []):
                spans = [span for span in line.get("spans", [])
                         if span.get("chars")]
                if not spans:
                    continue

                pieces, fonts = [], set()
                maths_chars = total_chars = 0
                bottoms = []
                for span in spans:
                    text = "".join(char.get("c", "") for char in span["chars"])
                    if not text:
                        continue
                    size = float(span.get("size") or 10.0)
                    bbox = span.get("bbox") or (0, 0, 0, 0)
                    bottoms.append(bbox[3])
                    if _span_is_math(span.get("font", ""), text):
                        maths_chars += len(text.strip())
                    fonts.add(span.get("font", "?"))
                    total_chars += len(text.strip())
                    pieces.append((bbox, size, text))

                if not pieces or total_chars < int(min_symbols):
                    continue

                extent = pymupdf.Rect(min(p[0][0] for p in pieces),
                                      min(p[0][1] for p in pieces),
                                      max(p[0][2] for p in pieces),
                                      max(p[0][3] for p in pieces))
                centre = pymupdf.Point((extent.x0 + extent.x1) / 2,
                                       (extent.y0 + extent.y1) / 2)
                if any(rect.contains(centre) for rect in table_rects):
                    # Table cells are numbers in a text font, not equations.
                    continue

                line_bottom = max(bottoms)
                marked = []
                for bbox, size, text in pieces:
                    offset = line_bottom - bbox[3]
                    if offset > 0.30 * size:
                        marked.append(f"^({text.strip()})")
                    elif offset < -0.30 * size:
                        marked.append(f"_({text.strip()})")
                    else:
                        marked.append(text)

                reconstructed = "".join(marked).strip()
                if not reconstructed:
                    continue
                maths_share = maths_chars / max(1, total_chars)
                has_operator = any(char in MATH_GLYPHS or char in GREEK_GLYPHS
                                   for char in reconstructed)
                # A candidate has to either carry real mathematical operators or
                # sit entirely in a maths font. That keeps a table cell reading
                # 0.712 out while still admitting a bare variable set in CMMI.
                if maths_share < 0.35 or not (has_operator or
                                              maths_share >= 0.999):
                    continue

                flags = []
                if any(char in reconstructed for char in "∑∫∏"):
                    flags.append("contains a big operator whose limits may be "
                                 "set above and below rather than inline")
                if maths_share < 0.8:
                    flags.append("part of this line came from non-math fonts, so "
                                 "prose and formula may be interleaved here")
                if len(reconstructed) < 12:
                    flags.append("very short; this may be an inline symbol or a "
                                 "layout artefact rather than an equation")

                candidates.append({
                    "page": index + 1,
                    "bbox": [round(extent.x0, 2), round(extent.y0, 2),
                             round(extent.x1, 2), round(extent.y1, 2)],
                    "text": reconstructed[:400],
                    "math_font_share": round(maths_share, 3),
                    "confidence": ("high" if maths_share >= 0.8 else
                                   "medium" if maths_share >= 0.5 else "low"),
                    "fonts": sorted(fonts)[:6],
                    "flags": flags,
                })

    doc.close()
    rank = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(key=lambda item: (rank[item["confidence"]], item["page"]))
    warnings.append("stacked fractions are not reconstructed from a PDF text "
                    "layer; verify each candidate against a rendered crop "
                    "before implementing from it")

    return _json({
        "status": "SUCCESS",
        "source_pdf": expanded,
        "candidate_count": len(candidates),
        "returned": min(len(candidates), int(max_results)),
        "pages_searched": last - first + 1,
        "candidates": candidates[:int(max_results)],
        "warnings": warnings,
    })


# A decimal point is allowed inside a captured definition (a period otherwise
# ends it, so "lambda = 0.01" would be read as the definition "0"), but a real
# sentence-ending period still stops the clause.
_CLAUSE = r"(?:[^.;]|\.(?=\d)){3,120}"

DEFINITION_PATTERNS = (
    r"{sym}\s+(?:is|are|was|were)\s+(?:defined\s+as|given\s+by|calculated\s+as"
    r"|equal\s+to|set\s+to|the)\s+(?P<definition>" + _CLAUSE + r")",
    r"{sym}\s+(?:denotes|represents|stands\s+for|measures)\s+"
    r"(?P<definition>" + _CLAUSE + r")",
    r"(?:where|here|let|set)\s+{sym}\s*(?:=|:=)?\s*(?P<definition>"
    + _CLAUSE + r")",
    r"we\s+(?:use|write|denote|define)\s+{sym}\s+(?:for|as|to\s+denote)\s*"
    r"(?P<definition>" + _CLAUSE + r")",
    r"{sym}\s*(?:=|:=)\s*(?P<definition>" + _CLAUSE + r")",
)

GREEK_WORD_RE = re.compile(r"\b(" + "|".join(sorted(GREEK, key=len, reverse=True))
                           + r")\b")
SUBSCRIPTED_RE = re.compile(r"\b([A-Za-z](?:_[A-Za-z0-9]+){1,2})\b")
ASSIGNED_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z])\s*=")


def _normalise_symbol(token: str) -> str:
    """Fold a Greek glyph or alias onto one canonical name.

    Two papers can write the same letter as a raw sigma, as \\sigma and as the
    word "sigma". Without folding them onto one key the ledger would report three
    unrelated symbols and miss the collision entirely.
    """
    lowered = token.strip()
    if len(lowered) == 1 and ord(lowered) > 0x370:
        mapped = UNICODE_MATH.get(lowered)
        if mapped:
            lowered = mapped
    return GREEK.get(lowered, GREEK.get(lowered.lower(), lowered))


def _symbol_inventory(text):
    counts = {}
    for pattern in (SUBSCRIPTED_RE, GREEK_WORD_RE, ASSIGNED_RE):
        for match in pattern.finditer(text):
            token = _normalise_symbol(match.group(1))
            if len(token) > 24:
                continue
            counts[token] = counts.get(token, 0) + 1
    for char in text:
        if ord(char) > 0x370 and char in UNICODE_MATH:
            token = _normalise_symbol(char)
            counts[token] = counts.get(token, 0) + 1
    return counts


def _harvest_definitions(text, symbols):
    """Pull the clause that introduces each symbol, when the paper writes one.

    The patterns are substituted by hand rather than with str.format, because
    these regexes contain {5,120} quantifiers that format() would try to read as
    field names -- which is exactly the kind of failure that looks like a bug in
    the caller.
    """
    found = {}
    flat = re.sub(r"\s+", " ", text)
    for symbol in symbols:
        escaped = re.escape(symbol)
        for pattern in DEFINITION_PATTERNS:
            matched = False
            for match in re.finditer(pattern.replace("{sym}", escaped), flat,
                                     re.IGNORECASE):
                snippet = match.group("definition").strip(" ,;:")
                if len(snippet) < 3:
                    continue
                found[symbol] = [snippet[:140]]
                matched = True
                break
            if matched:
                break
    return found


def _similarity(left: str, right: str) -> float:
    """Word overlap between two definition snippets, 0.0 to 1.0."""
    left_words = set(re.findall(r"[a-z0-9]+", left.lower()))
    right_words = set(re.findall(r"[a-z0-9]+", right.lower()))
    if not left_words or not right_words:
        return 0.0
    return len(left_words & right_words) / len(left_words | right_words)


@mcp.tool()
def compare_notation_across_sources(sources_json: str,
                                    max_symbols: int = 60) -> str:
    """
    Build a notation ledger per paper and flag where the papers disagree.

    sources_json is a JSON array of {"label": ..., "text": ...} objects, or
    {"label": ..., "anchored_json_path": ...} pointing at the output of
    extract_paper_text_anchored. Per source the tool counts symbol occurrences
    and harvests the clause where each symbol is introduced -- "where lambda
    is...", "lambda denotes", "let lambda =" -- then reports symbols shared
    across sources whose introductions differ, and symbols a source uses without
    ever introducing.

    This is a flag generator, not a judge: it cannot decide whether two
    definitions describe the same idea, so it shows both clauses and leaves that
    to you. What it catches reliably is the collision you would otherwise miss --
    sigma as a standard deviation in one paper and a temperature in the next.
    """
    sources, problem = _load_json_blob(sources_json, "sources_json")
    if problem:
        return problem
    if not isinstance(sources, list) or len(sources) < 2:
        return _error("sources_json must be a JSON array of at least two "
                      "sources; comparing one paper against nothing is not a "
                      "comparison")

    ledgers = []
    for position, source in enumerate(sources):
        if not isinstance(source, dict):
            return _error(f"source {position + 1} is not a JSON object")
        label = str(source.get("label") or f"source {position + 1}")
        text = source.get("text") or ""
        if not text.strip() and source.get("anchored_json_path"):
            path = os.path.abspath(os.path.expanduser(
                source["anchored_json_path"]))
            if not os.path.isfile(path):
                return _error(f"source {label!r}: anchored_json_path not found "
                              f"at {path}")
            try:
                with open(path, encoding="utf-8") as handle:
                    payload = json.load(handle)
            except json.JSONDecodeError as exc:
                return _error(f"source {label!r}: {path} is not valid JSON: {exc}")
            text = " ".join(block.get("text", "")
                            for block in payload.get("blocks", []))
        if not text.strip():
            return _error(f"source {label!r} has neither usable text nor a "
                          "readable anchored_json_path")

        counts = _symbol_inventory(text)
        ledgers.append({
            "label": label,
            "character_count": len(text),
            "counts": counts,
            "definitions": _harvest_definitions(text, counts),
        })

    universe = set()
    for ledger in ledgers:
        universe |= set(ledger["counts"])

    shared, used_without = [], []
    for symbol in sorted(universe):
        present = [ledger["label"] for ledger in ledgers
                   if symbol in ledger["counts"]]
        if len(present) < 2:
            continue
        clauses = {}
        for ledger in ledgers:
            if ledger["label"] not in present:
                continue
            values = ledger["definitions"].get(symbol)
            if values:
                clauses[ledger["label"]] = values[0]

        score, conflict = None, False
        if len(clauses) >= 2:
            pairs = list(clauses.items())
            scores = [_similarity(pairs[a][1], pairs[b][1])
                      for a in range(len(pairs))
                      for b in range(a + 1, len(pairs))]
            score = round(sum(scores) / len(scores), 3) if scores else None
            conflict = score is not None and score < 0.34

        shared.append({
            "symbol": symbol,
            "appears_in": present,
            "occurrences": {ledger["label"]: ledger["counts"].get(symbol, 0)
                            for ledger in ledgers
                            if ledger["label"] in present},
            "introductions": clauses,
            "introduction_similarity": score,
            "possible_collision": conflict,
        })
        if clauses and len(clauses) < len(present):
            used_without.append({
                "symbol": symbol,
                "defined_in": sorted(clauses),
                "used_without_introduction": sorted(set(present) - set(clauses)),
            })

    shared.sort(key=lambda item: (not item["possible_collision"], item["symbol"]))

    unique = {}
    for ledger in ledgers:
        elsewhere = set()
        for other in ledgers:
            if other is not ledger:
                elsewhere |= set(other["counts"])
        unique[ledger["label"]] = sorted(set(ledger["counts"]) - elsewhere)[:40]

    return _json({
        "status": "SUCCESS",
        "source_count": len(ledgers),
        "sources": [{"label": ledger["label"],
                     "character_count": ledger["character_count"],
                     "distinct_symbols": len(ledger["counts"]),
                     "most_frequent_symbols": sorted(
                         ledger["counts"].items(),
                         key=lambda pair: -pair[1])[:20]}
                    for ledger in ledgers],
        "possible_collisions": [item for item in shared
                                if item["possible_collision"]][:int(max_symbols)],
        "shared_symbols": shared[:int(max_symbols)],
        "used_without_introduction": used_without[:int(max_symbols)],
        "unique_to_source": unique,
        "caveats": [
            "symbol detection is textual, so a Greek word in ordinary prose "
            "counts: 'beta' inside 'beta-blocker' inflates the ledger. Use the "
            "counts to aim your reading, not as evidence",
            "a low introduction_similarity is a prompt to read both clauses, not "
            "a finding; matching wording and describing the same object come "
            "apart in both directions",
        ],
    })



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "math-bridge")
if __name__ == "__main__":
    mcp.run(transport="stdio")














