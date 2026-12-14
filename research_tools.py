"""
research_tools.py -- find sources, then read them.

One unit of work: "I need to discover literature or web pages and get their
content into the conversation." Discovery (search_the_web, fetch_from_arxiv,
fetch_from_pubmed, trace_citation_network) sits next to ingestion
(extract_full_webpage_content, parse_academic_paper)
because you alternate them: search, skim an abstract, fetch the PDF, chase a
reference, fetch that one too.

Moved here from academic_parser.py. peek_signal_matrices left for data_analysis
(it inspects MATLAB arrays, not papers), and the LaTeX tools left for
latex_tools.py (they produce an artifact rather than read a source).

This module previously replaced ssl._create_default_https_context with an
unverified context at import time, which disabled certificate checking for every
outbound request in the process -- including the encrypted XNAT/LONI credential
vaults. It stays removed.
"""

import os
import re
import io
import sys
import json
import gzip
import time
import zlib
import difflib
import urllib.parse
import requests
import pymupdf
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor, as_completed

import arxiv
from Bio import Entrez

# One copy of the SSRF rules, shared with paper_ingest. Importing content_safety
# also constructs its MCPServer, which stays inert unless that module is the one
# actually being run as a server.
from content_safety import (guarded_get, screen_json_payload, screen_text,
                           verdict_banner)

# paper_ingest owns the on-disk library and the provenance sidecar format, so the
# lookup lives there and this server asks it. Checking the disk before the network
# is not just faster: a paper already on disk never has to argue with a bot wall,
# and the copy you cite is the copy you read because its hash is already recorded.
# Importing paper_ingest also constructs its MCPServer, which stays inert unless
# that module is the one actually being run as a server.
from paper_ingest import local_library_status

# DuckDuckGo is one of three search sources, not a hard dependency: the tool
# still answers from OpenAlex + Wikipedia without it. Bind the name to None on
# failure so the call site can branch instead of hitting a NameError.
try:
    from ddgs import DDGS
except ImportError:
    try:
        from duckduckgo_search import DDGS
    except ImportError:
        DDGS = None

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import _mcp_config  # noqa: E402
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("research-tools")


# One stable identity per destination class, not a rotating one.
#
# Rotating User-Agent strings from a single client is a textbook evasion signal:
# it is the behaviour of a bot farm, not a reader, and it makes a WAF more likely
# to block while forfeiting the identification that gets you served. A stable,
# self-describing UA is both more effective and defensible.
#
# The contact address is split out deliberately. OpenAlex's polite queue and
# NCBI both ask for one and throttle callers who omit it, so it is worth sending
# there. It is NOT sent to arbitrary pages being scraped: that would leak the
# operator's address to every host the tool ever touches.
def _error(message, code: str = "INVALID_REQUEST") -> str:
    """The one failure envelope this server emits.

    Refusals used to come back as a bare "Error: ..." string on a result whose
    isError flag was never set, so a client rendered the failure as though it were
    the answer, and a client that json.loads the content got a parse error instead of
    an error object. Every outcome this server models is already JSON, which makes the
    plain-text refusal the inconsistency rather than a design.

    ok:false and status:"ERROR" are both set because this fleet has no single
    convention -- some servers mark failure with ok, others with status -- and a
    caller written against either must not read a refusal as a result. error_code
    names the failure so branching does not require matching English.

    Two normalisations, because this is called both on a fresh message and on one a
    helper already formatted:

    A leading "Error: " is dropped. Internal helpers use a (value, error) tuple
    convention and hand up a sentence carrying that prefix; without the drop the
    caller reads {"error": "Error: ..."}, doubling the marker the envelope replaces.

    An argument that is already an envelope is returned untouched. A helper here may
    produce the refusal and a boundary may wrap it on the way out; without this the
    client gets an error object whose "error" field is a JSON string holding a second
    error object, which parses fine and means nothing.
    """
    if isinstance(message, str):
        if message.startswith("Error: "):
            message = message[len("Error: "):]
        if message.lstrip()[:1] == "{":
            try:
                prior = json.loads(message)
            except ValueError:
                prior = None
            if (isinstance(prior, dict) and prior.get("status") == "ERROR"
                    and "error" in prior):
                return message
    return json.dumps({
        "ok": False,
        "status": "ERROR",
        "error": message,
        "error_code": code,
    }, indent=2)


def fetch_failed(text):
    """True when extract_full_webpage_content() returned a failure, not a page.

    Two conventions have to be recognised, and the second is the reason this
    helper exists rather than a prefix test at each call site. The plain-text
    `Error: ...` form is the older one; the fetch guard now answers with the
    structured envelope that _error() builds above, and that body begins with `{`,
    not with `Error`. Two callers sniffed only the prefix and so kept the refusal
    as though it were the fetched document:

      * rag_tools.rag_index_url published the refusal text into the shared corpus
        and returned ok:true, so a blocked SSRF attempt became a permanent record
        that every teammate's index then tails and retrieval can hand back as an
        answer with confident `url:` provenance;
      * research_tools._fetch_single_candidate kept it as a search hit, so
        search_the_web could return `{"ok": false, "status": "ERROR", ...}` in a
        result's content_preview field.

    Both were found by writing the test that asserted the refusal, not by reading
    the code, which is the argument for asserting refusals at all.

    An empty body counts as a failure: a page with no text cannot be indexed and
    must not become an empty document.
    """
    body = str(text if text is not None else "")
    if not body.strip():
        return True
    stripped = body.lstrip()
    if stripped.startswith("Error:") or stripped.startswith("Error "):
        return True
    if stripped[:1] in "{[":
        try:
            payload = json.loads(body)
        except ValueError:
            # Malformed JSON is not a refusal either -- it is whatever came back,
            # and a caller that wanted bytes still has them.
            return False
        if isinstance(payload, dict):
            return (payload.get("ok") is False
                    or payload.get("status") == "ERROR")
    return False


def _brief(text, limit: int = 200) -> str:
    """Shorten text for a diagnostic line and announce what was left out.

    A silently cut message is indistinguishable from a complete one, which is how
    a long traceback turns into a confident short summary of itself. The omitted
    count travels with the text, so a reader can tell the source said more.
    """
    text = str(text)
    if len(text) <= limit:
        return text
    return text[:limit] + "... [truncated, %d characters omitted]" % (
        len(text) - limit)


def _contact_address() -> str:
    """The contact address for outgoing API requests, or "" when none is set.

    Three places can supply it, in the documented precedence order: the
    OPENALEX_MAILTO variable, then credentials.openalex.mailto in
    mcp_config.json, then NCBI_EMAIL as the long-standing fallback.

    A contact address is not a credential -- it is designed to travel in a
    User-Agent -- but it is still personal data, so it goes to the API and into
    no log, report or error string of ours.
    """
    from_env = (os.environ.get("OPENALEX_MAILTO") or "").strip()
    if from_env:
        return from_env
    cfg, _source, error = _mcp_config.load()
    if not error:
        configured = str(_mcp_config.get(
            cfg, "credentials.openalex.mailto", "") or "").strip()
        if configured:
            return configured
    return (os.environ.get("NCBI_EMAIL") or "").strip()


def _api_user_agent():
    ua = "ClineAcademicMCP/1.0 (non-interactive research assistant)"
    contact = _contact_address()
    return ua + (" contact:" + contact if contact else "")


def _ncbi_email() -> str:
    """Entrez's required contact address.

    Entrez throttles callers that identify nobody, and the old code reached
    straight for an environment variable, so a workspace that configured its
    contact in the config file still sent researcher@localhost on every Entrez
    request and got the throttling that comes with it.
    """
    from_env = (os.environ.get("NCBI_EMAIL") or "").strip()
    if from_env:
        return from_env
    cfg, _source, error = _mcp_config.load()
    if not error:
        configured = str(_mcp_config.get(
            cfg, "servers.research_tools.ncbi_email", "") or "").strip()
        if configured:
            return configured
    return "researcher@localhost"


# Used for arbitrary model-supplied URLs: honest about being a bot, silent about
# who runs it.
BROWSE_USER_AGENT = "ClineAcademicMCP/1.0 (non-interactive research assistant)"


# Hard ceiling so a scraped page can never flood the context window.
MAX_SCRAPE_CHARS = 80000

# Ceiling on what one browse fetch may pull off the wire. The URL is model-supplied,
# so without this the host on the far end decides how much memory this process
# spends -- a chunked response declares no Content-Length, so nothing else bounds
# it. 16 MB sits deliberately above a long open-access PDF: this tool unpacks PDFs
# as well as HTML, and a cap below real papers would trade a memory fix for a
# refusal to read the literature.
MAX_FETCH_BYTES = 16 * 1024 * 1024


def format_math_expressions_for_llm(text: str) -> str:
    """
    Normalise TeX delimiters into Markdown math ($...$ and $$...$$) so that
    equations survive round-trips into a chat context unchanged.
    """
    if not text:
        return ""
    text = re.sub(r"\\\[(.*?)\\\]", r"\n$$\1$$\n", text, flags=re.DOTALL)
    text = re.sub(r"\\\((.*?)\\\)", r"$\1$", text)
    text = re.sub(
        r"(?<!\n)\$\$(.*?)\$\$(?!\n)", r"\n$$\1$$\n", text, flags=re.DOTALL
    )
    return text


def _truncate(payload: str, limit: int) -> str:
    if len(payload) > limit:
        return payload[:limit] + f"\n\n[Truncated at {limit} characters]"
    return payload


def _pdf_bytes_to_text(raw_bytes: bytes) -> str:
    """Extract layout-ordered text from an in-memory PDF payload."""
    blocks = ["[Online Document PDF Stream Extraction]"]
    with pymupdf.open(stream=io.BytesIO(raw_bytes), filetype="pdf") as pdf_doc:
        for page in pdf_doc:
            for block in page.get_text("blocks", sort=True):
                content = block[4].strip()
                if content and block[6] == 0:
                    blocks.append(content.replace("\n", " "))
    return "\n\n".join(blocks)


DEFAULT_PROCESSED = "./processed_research"


def _configured_output(key, requested, built_in_default):
    """Where a tool writes: explicit argument first, then tool_outputs.<key>
    from mcp_config.json, then this server's built-in default.

    Guarded function-local import: mcp_config.json belongs to rag-tools and
    this server must boot without it, so a missing or broken config falls back
    to exactly the path used before the key existed. A relative configured
    value resolves against paths.workspace_root, NOT the process working
    directory -- the built-in default is CWD-relative and scatters when a
    client launches the server from elsewhere.
    """
    text = (requested or "").strip()
    if text:
        return text
    try:
        import _rag_config
        return _rag_config.configured_path("tool_outputs." + key,
                                           built_in_default)
    except Exception:  # noqa: BLE001 - rag config is optional here; the built-in fallback is the point
        return built_in_default


@mcp.tool()
def parse_academic_paper(
    pdf_path: str, output_dir: str = ""
) -> str:
    """
    Extract reading-order text from a local academic PDF into a Markdown file.

    Handles multi-column layout, de-hyphenates wrapped words, drops bare page
    numbers, and normalises TeX math into $...$ / $$...$$. Returns the absolute
    path of the written Markdown, which you should then read in line slices.

    output_dir empty (the default) uses tool_outputs.processed_research from
    mcp_config.json when set, else ./processed_research.
    """
    output_dir = _configured_output("processed_research", output_dir,
                                    DEFAULT_PROCESSED)
    expanded_path = os.path.abspath(os.path.expanduser(pdf_path))
    if not os.path.isfile(expanded_path):
        return _error(f"target file not found: '{expanded_path}'")

    expanded_out_dir = os.path.abspath(os.path.expanduser(output_dir))
    os.makedirs(expanded_out_dir, exist_ok=True)

    clean_base_name = os.path.splitext(os.path.basename(expanded_path))[0]
    output_path = os.path.join(
        expanded_out_dir, f"{clean_base_name}_structured.md"
    )

    try:
        document = [f"# DOCUMENT RECORD: {clean_base_name}\n"]

        with pymupdf.open(expanded_path) as doc:
            for page_num, page in enumerate(doc, start=1):
                document.append(f"\n\n## --- Page {page_num} ---\n\n")

                for block in page.get_text("blocks", sort=True):
                    block_content = block[4].strip()
                    if not block_content or block[6] != 0:
                        continue
                    # Drop running page numbers and short running headers.
                    if block_content.isdigit():
                        continue
                    if (
                        len(block_content) < 4
                        and "page" in block_content.lower()
                    ):
                        continue

                    paragraph = re.sub(
                        r"(\w+)-\n(\w+)", r"\1\2", block_content
                    ).replace("\n", " ")
                    paragraph = format_math_expressions_for_llm(paragraph)

                    is_heading = len(block_content.split("\n")) == 1 and (
                        re.match(r"^[0-9IVX]+\.?\s+[A-Z]", block_content)
                        or block_content.isupper()
                    )
                    if is_heading:
                        document.append(f"\n### {paragraph}\n")
                    else:
                        document.append(f"{paragraph}\n\n")

        with open(output_path, "w", encoding="utf-8") as handle:
            handle.write("".join(document))

        return json.dumps({
            "status": "SUCCESS",
            "markdown_path": output_path,
            "character_count": os.path.getsize(output_path),
        }, indent=2)
    except Exception as exc:
        return _error(f"PDF layout parsing failed: {exc}")


def _fetch_single_candidate(candidate: dict, preview_chars: int):
    """Worker that downloads one search hit and returns a trimmed preview."""
    url = candidate["url"]
    scraped = extract_full_webpage_content(url, max_characters=preview_chars)

    # Drop empty payloads, Cloudflare walls and 403 screens. fetch_failed() and
    # not a startswith("Error:") because the guard now refuses with a JSON
    # envelope, and the prefix test kept that envelope as the page's content.
    if fetch_failed(scraped):
        return None

    return {
        "title": candidate["title"],
        "url": url,
        "snippet": candidate["snippet"],
        "content_preview": scraped[:preview_chars],
    }


@mcp.tool()
def search_the_web(query: str, max_results: int = 5) -> str:
    """
    Multi-source web + academic search returning readable content previews.

    Queries DuckDuckGo, the OpenAlex academic index and Wikipedia concurrently,
    de-duplicates by URL, then fetches the winning pages in parallel. Set
    max_results low (3-5) unless you specifically need breadth; each result
    carries a content preview and costs context.

    Returns {"results": [...], "content_safety": {...}}. The previews are fetched
    pages and are labelled as data, not treated as instructions.

    When a source could not contribute, the payload also carries
    "sources_that_did_not_contribute", and a search that found nothing names what
    every source did. Read that before concluding a topic is undocumented:
    OpenAlex answers anonymous searches with HTTP 429 under load, and until
    recently a 429 was indistinguishable from an index with nothing in it. Set
    credentials.openalex.api_key in mcp_config.json, or export OPENALEX_API_KEY,
    if academic hits matter for the query.

    A per-source note is capped at 200 characters and states how many characters
    it truncated, so a short note is never mistaken for the whole message a source
    returned.
    """
    max_results = max(1, min(int(max_results), 20))
    raw_candidates = []
    seen_urls = set()
    # What each source actually did, kept so an empty or thin result can be told
    # apart from a source that failed. Before this, a 429 from OpenAlex fell
    # through an `if status_code == 200` and produced no candidates, which is the
    # same observable outcome as the index having nothing to say -- and the
    # message the caller got was "No results discovered for this query."
    source_notes = {}

    def add_candidate(title, url, snippet):
        if url and url not in seen_urls:
            seen_urls.add(url)
            raw_candidates.append(
                {"title": title, "url": url, "snippet": snippet}
            )

    if DDGS is not None:
        try:
            ddg_hits = 0
            for hit in DDGS().text(query, max_results=max_results * 2):
                add_candidate(
                    hit.get("title", ""),
                    hit.get("href", ""),
                    hit.get("body", hit.get("snippet", "")),
                )
                ddg_hits += 1
            source_notes["duckduckgo"] = (
                "%d hit(s)" % ddg_hits if ddg_hits
                else "answered normally with 0 hits")
        except Exception as exc:
            source_notes["duckduckgo"] = (
                "failed: %s: %s" % (type(exc).__name__, _brief(exc)))
            print(f"DuckDuckGo search unavailable: {exc}", file=sys.stderr)
    else:
        source_notes["duckduckgo"] = (
            "not installed (ddgs / duckduckgo_search); "
            "fell back to OpenAlex + Wikipedia")
        print(
            "ddgs / duckduckgo_search not installed; "
            "falling back to OpenAlex + Wikipedia.",
            file=sys.stderr,
        )

    try:
        # Routed through _openalex_get rather than issuing its own request, so
        # this path gets the api_key, the polite-queue mailto and the Retry-After
        # backoff instead of being the one call site that silently had none of
        # them -- which it was, and it was also the call agents use most.
        # No select= here on purpose: abstract_inverted_index is what builds the
        # snippet, and the field list the citation tools request does not carry it.
        payload, openalex_err = _openalex_get(
            "/works", {"search": query, "per-page": 5}, timeout=10)
        if payload is None:
            source_notes["openalex"] = openalex_err or "failed for an unknown reason"
        else:
            works = payload.get("results", [])
            for work in works:
                doi = work.get("doi") or ""
                landing = (
                    (work.get("primary_location") or {}).get(
                        "landing_page_url"
                    )
                    or doi
                )
                inverted = work.get("abstract_inverted_index") or {}
                snippet = "Academic publication indexed in OpenAlex."
                if inverted:
                    ordered = sorted(
                        inverted.items(), key=lambda kv: min(kv[1])
                    )
                    snippet = " ".join(word[0] for word in ordered[:40])
                if landing:
                    add_candidate(work.get("title", ""), landing, snippet)
            source_notes["openalex"] = (
                "%d work(s)" % len(works) if works
                else "answered normally with 0 works for this query")
    except Exception as exc:
        source_notes["openalex"] = (
            "failed: %s: %s" % (type(exc).__name__, _brief(exc)))
        print(f"OpenAlex lookup failed: {exc}", file=sys.stderr)

    if len(raw_candidates) < max_results:
        try:
            # NET-EXEMPT: fixed authority -- literal https://en.wikipedia.org; the
            # search term is a query parameter and cannot change the host.
            resp = requests.get(
                "https://en.wikipedia.org/w/api.php",
                params={
                    "action": "query",
                    "list": "search",
                    "srsearch": query,
                    "srlimit": 5,
                    "format": "json",
                },
                headers={"User-Agent": _api_user_agent()},
                timeout=10,
                allow_redirects=False,
            )
            if resp.status_code == 200:
                wiki_items = resp.json()["query"]["search"]
                for item in wiki_items:
                    title = item.get("title", "")
                    clean = re.sub(r"<[^>]*>", "", item.get("snippet", ""))
                    add_candidate(
                        title,
                        "https://en.wikipedia.org/wiki/"
                        + requests.utils.quote(title.replace(" ", "_")),
                        clean,
                    )
                source_notes["wikipedia"] = "%d item(s)" % len(wiki_items)
            else:
                source_notes["wikipedia"] = (
                    "returned HTTP %d" % resp.status_code)
        except Exception as exc:
            source_notes["wikipedia"] = (
                "failed: %s: %s" % (type(exc).__name__, _brief(exc)))
            print(f"Wikipedia lookup failed: {exc}", file=sys.stderr)

    if "wikipedia" not in source_notes:
        source_notes["wikipedia"] = (
            "not queried -- earlier sources already produced enough candidates")

    if not raw_candidates:
        # Naming what each source did is the entire point of this change. "No
        # results discovered for this query" sent people off to reword a query
        # that was fine, when the actual answer was that OpenAlex had returned
        # 429 and ddgs was not installed. An empty index and a failed source are
        # different facts, and only the first means the literature is quiet.
        detail = "; ".join("%s: %s" % (name, note)
                           for name, note in sorted(source_notes.items()))
        return ("No results discovered for this query. What each source did -- "
                "%s. A source that failed is not a source that found nothing."
                % (detail or "no source was queried"))

    validated = []
    preview_chars = max(400, 20000 // max_results)
    fetch_failures = []
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [
            pool.submit(_fetch_single_candidate, cand, preview_chars)
            for cand in raw_candidates
        ]
        for future in as_completed(futures):
            try:
                outcome = future.result()
            except Exception as exc:
                # A candidate whose fetch raised is not a candidate that found
                # nothing. Counted rather than dropped: silently discarding these
                # let "every single fetch threw" come back as a plausible-looking
                # empty search, which is how a broken tool passes for a quiet one.
                fetch_failures.append(f"{type(exc).__name__}: {exc}")
                continue
            if outcome:
                validated.append(outcome)
                if len(validated) >= max_results:
                    break

    # A note describes a failure rather than a quiet source. Matching on the text
    # is safe only because this function writes every note in the dict itself; a
    # note from anywhere else would need a real flag alongside it.
    degraded = {name: note for name, note in sorted(source_notes.items())
                if ("failed" in note.lower() or "http " in note.lower()
                    or "not installed" in note.lower())}

    if not validated:
        detail = "; ".join("%s: %s" % (name, note)
                           for name, note in sorted(source_notes.items()))
        if fetch_failures:
            return (f"Search found candidate URLs but all {len(fetch_failures)} "
                    f"fetches failed; the first said {fetch_failures[0]}. This is "
                    f"a fetch problem, not an empty search. What each source did "
                    f"to produce those candidates -- {detail}.")
        return ("Search found candidate URLs but none could be parsed. What each "
                f"source did -- {detail}.")
    payload = {
        "results": validated,
        "content_safety": screen_json_payload(validated),
    }
    if fetch_failures:
        # Partial success has to be visible: 3 of 8 candidates is not 3 of 3.
        payload["candidates_that_failed_to_fetch"] = len(fetch_failures)
        payload["first_fetch_failure"] = fetch_failures[0]
    if degraded:
        # The result set is what a search returned, not what it could not return.
        # A caller deciding "this topic is thin" from four results has to know
        # that the academic source contributed none of them.
        payload["sources_that_did_not_contribute"] = degraded
    return json.dumps(payload, indent=2)


def _screened(text, max_characters, source):
    """
    Truncate fetched text for context, preceded by a content-safety banner.

    guarded_get already stopped the address being dangerous. This covers the
    other half: bytes that are safe to hold but are written to address the model
    rather than to inform it. The text is never filtered, only labelled, because
    a genuine paper on prompt injection contains the exact strings these rules
    look for and silently dropping them would break the tool for its own subject.
    """
    hits, worst = screen_text(text)
    if worst == "CLEAN":
        return _truncate(text, max_characters)
    banner = verdict_banner({"final_url": source, "screened": True,
                             "worst_severity": worst,
                             "finding_count": len(hits),
                             "findings": hits[:25]})
    return banner + _truncate(text, max_characters)


@mcp.tool()
def extract_full_webpage_content(url: str, max_characters: int = 20000) -> str:
    """
    Fetch a URL and return clean readable text (HTML or PDF auto-detected).

    Strips scripts, styles and navigation from HTML; extracts layout-ordered
    text from PDFs, which Cline's native fetch cannot do. Defaults to 20k
    characters -- raise it only when you actually need the full document.
    """
    max_characters = max(500, min(int(max_characters), MAX_SCRAPE_CHARS))

    doi_match = re.search(
        r"(?:doi/|doi\.org/)(10\.\d{4,}/[-._;()/:A-Za-z0-9]+)", url
    )
    if "doi.org" in url and doi_match:
        clean_doi = doi_match.group(1).rstrip(".,;)")
        try:
            # NET-EXEMPT: fixed authority -- literal https://api.crossref.org; the
            # DOI is interpolated into the path, after the authority is already
            # terminated, so it cannot redirect this to another host.
            api_resp = requests.get(
                f"https://api.crossref.org/works/{clean_doi}",
                headers={"User-Agent": "Cline-Academic-MCP-Client/1.0"},
                timeout=15,
                allow_redirects=False,
            )
            if api_resp.status_code == 200:
                msg = api_resp.json().get("message", {})
                title = (msg.get("title") or ["[untitled]"])[0]
                abstract = re.sub(
                    r"<[^>]*>", "",
                    msg.get("abstract", "No abstract registered."),
                )
                authors = ", ".join(
                    a.get("name", "?") for a in msg.get("author", [])
                )
                return (
                    f"[CrossRef Metadata]\nTitle: {title}\nDOI: {clean_doi}\n"
                    f"Authors: {authors}\n\nAbstract:\n{abstract}"
                )
        except Exception as exc:
            print(f"CrossRef lookup failed: {exc}", file=sys.stderr)

    try:
        headers = {
            "User-Agent": BROWSE_USER_AGENT,
            "Accept":
                "text/html,application/xhtml+xml,application/pdf;q=0.9,*/*;q=0.8",
        }
        # NET-EXEMPT: this session carries headers only. The model-supplied URL is
        # fetched by guarded_get below and never travels on this session.
        with requests.Session() as session:
            session.headers.update(headers)
            # guarded_get, not session.get: `url` is model-supplied, and without
            # a private-address check this reads anything the operator's network
            # can reach -- the 169.254.169.254 metadata endpoint, an admin port
            # on 127.0.0.1 -- and hands the body back to be summarised.
            response, fetch_problem = guarded_get(url, timeout=25,
                                                  headers=headers,
                                                  max_bytes=MAX_FETCH_BYTES)
            if response is None:
                return (_error("refused before any bytes arrived: "
                        f"{fetch_problem}"))

            if response.status_code == 403:
                return _error("HTTP 403 Forbidden (bot protection or paywall).")
            if response.status_code != 200:
                return _error(f"HTTP {response.status_code}")

            raw_bytes = response.content
            content_type = response.headers.get("Content-Type", "").lower()

            if ("application/pdf" in content_type
                    or url.lower().endswith(".pdf")
                    or raw_bytes.startswith(b"%PDF")):
                try:
                    return _screened(_pdf_bytes_to_text(raw_bytes),
                                     max_characters, str(response.url))
                except Exception as pdf_err:
                    return _error(f"could not unpack PDF stream: {pdf_err}")

            unpacked = None
            if raw_bytes.startswith(b"\x1f\x8b"):
                try:
                    unpacked = gzip.decompress(raw_bytes)
                except Exception:
                    # Intentional: the magic bytes were a hint, not a promise. A
                    # body that starts 1f 8b and will not inflate is simply not
                    # gzip, and falling through to treat it as text is the point.
                    unpacked = None
            elif raw_bytes.startswith(b"\x78"):
                try:
                    unpacked = zlib.decompress(raw_bytes)
                except Exception:
                    # Intentional, same reason as the gzip branch above.
                    unpacked = None

            if unpacked is not None:
                html_text = unpacked.decode("utf-8", errors="ignore")
            else:
                if not response.encoding or response.encoding == "ISO-8859-1":
                    response.encoding = response.apparent_encoding or "utf-8"
                html_text = response.text

        lowered = html_text.lower()
        if "cf-challenge" in lowered or "just a moment..." in lowered:
            return _error("anti-bot challenge page, no content available.")
        if not html_text.strip():
            return _error("empty payload.")

        soup = BeautifulSoup(html_text, "html.parser")
        for element in soup(["script", "style", "nav", "footer", "header",
                             "aside", "form", "noscript", "svg"]):
            element.extract()

        blocks = [
            tag.get_text(separator=" ", strip=True)
            for tag in soup.find_all(
                ["h1", "h2", "h3", "p", "code", "pre", "li"]
            )
        ]
        clean_text = re.sub(
            r"\n\s*\n", "\n\n", "\n\n".join(b for b in blocks if b)
        )
        if not clean_text.strip():
            return _error("page contained no extractable text.")
        return _screened(clean_text, max_characters, url)
    except Exception as exc:
        return _error(f"fetch failed: {exc}")


@mcp.tool()
def fetch_from_arxiv(query: str, max_results: int = 3) -> str:
    """
    Search arXiv and return titles, authors, abstracts and PDF links.

    Use this before scraping: the abstract alone is usually enough to decide
    whether a paper is worth a full download.

    Returns {"results": [...], "content_safety": {...}}. An arXiv abstract is text
    the person who posted the paper wrote, so it is screened like any other fetched
    page rather than trusted for arriving as structured records.
    """
    max_results = max(1, min(int(max_results), 20))
    try:
        client = arxiv.Client()
        search = arxiv.Search(
            query=query,
            max_results=max_results,
            sort_by=arxiv.SortCriterion.Relevance,
        )
        results = [
            {
                "title": paper.title,
                "authors": [a.name for a in paper.authors],
                "published": paper.published.strftime("%Y-%m-%d"),
                "abstract": paper.summary.replace("\n", " ").strip(),
                "pdf_url": paper.pdf_url,
                "arxiv_id": paper.get_short_id(),
            }
            for paper in client.results(search)
        ]
        if not results:
            return "No arXiv papers found for this query."
        return json.dumps({
            "results": results,
            "content_safety": screen_json_payload(results),
        }, indent=2)
    except Exception as exc:
        return _error(f"arXiv search failed: {exc}")


@mcp.tool()
def fetch_from_pubmed(query: str, max_results: int = 5) -> str:
    """
    Search PubMed (MEDLINE) and return titles, authors, journal and PMID.

    Renamed from fetch_from_pubmed_or_biorxiv, which was misleading: it only
    ever queried PubMed Central. bioRxiv is not covered by Entrez -- use
    `fetch_web_content` against the Europe PMC REST API for preprints.
    """
    max_results = max(1, min(int(max_results), 50))
    try:
        Entrez.email = _ncbi_email()

        handle = Entrez.esearch(db="pubmed", term=query, retmax=max_results)
        record = Entrez.read(handle)
        handle.close()

        id_list = record.get("IdList", []) if isinstance(record, dict) else []
        if not id_list:
            return f"No PubMed entries found for: '{query}'"

        summary_handle = Entrez.esummary(db="pubmed", id=",".join(id_list))
        summaries = Entrez.read(summary_handle)
        summary_handle.close()

        # esummary returns a LIST of records, not a dict keyed by PMID. The code
        # here did summaries.get(doc_id), which is an AttributeError on every call,
        # and the broad except at the bottom turned that into a tidy "Error:"
        # string -- so the smoke contract ("a clean Error: is an acceptable
        # outcome") recorded a tool that had never once returned a result as a
        # healthy one. Index the list; do not assume a mapping.
        by_pmid = {}
        for doc in (summaries if isinstance(summaries, list) else []):
            if not isinstance(doc, dict):
                continue
            key = str(doc.get("Id") or doc.get("uid") or "").strip()
            if key:
                by_pmid[key] = doc

        results = []
        for doc_id in id_list:
            doc = by_pmid.get(str(doc_id).strip())
            if doc is None:
                continue
            authors = []
            for person in (doc.get("AuthorList") or []):
                if isinstance(person, dict):
                    name = str(person.get("Name") or "").strip()
                    if name:
                        authors.append(name)
            results.append({
                "pmid": str(doc_id),
                # Coerced to plain str: Entrez hands back its own StringElement
                # subclass, and a boring str keeps the payload predictable.
                "title": str(doc.get("Title") or "No Title"),
                "authors": authors,
                "journal": str(doc.get("Source") or "Unknown"),
                "publication_date": str(doc.get("PubDate") or ""),
                "doi": str(doc.get("DOI") or "").strip() or None,
                # Surfaced because it decides whether a download is worth it, and
                # because "0" is truthy in Python -- compare, do not cast.
                "has_abstract": str(doc.get("HasAbstract") or "").strip() in (
                    "1", "Y", "y", "true", "True"),
            })
        if not results:
            return ("Error: PubMed matched %d record(s) but esummary returned no "
                    "readable entries for them." % len(id_list))
        return json.dumps({
            "results": results,
            "content_safety": screen_json_payload(results),
        }, indent=2)
    except Exception as exc:
        return _error(f"PubMed query failed: {exc}")


OPENALEX_BASE = "https://api.openalex.org"
# open_access and best_oa_location are the fields that decide whether a paper can
# be read at all. They were absent, so every lookup returned citation metadata
# while discarding the link to the copy the paper's own authors made free.
OPENALEX_SELECT = ("id,display_name,publication_year,cited_by_count,"
                   "primary_location,doi,open_access,best_oa_location")

# Bounded retry for a throttled response. Both numbers are ceilings, not
# expectations. OpenAlex answers a 429 with a Retry-After in whole seconds and
# sometimes in whole minutes when it is loaded, and a tool that obeyed those
# faithfully would sit holding an MCP call open for a quarter of an hour instead
# of answering. Waiting is only worth it up to the point where failing fast and
# naming the cause helps the caller more than arriving eventually does.
OPENALEX_MAX_ATTEMPTS = 3
OPENALEX_RETRY_BUDGET_SECONDS = 8.0


def _openalex_key() -> str:
    """The OpenAlex API key, or "" when there is none.

    Returned so it can be placed on an outgoing request and for no other reason.
    It must never appear in a log line, an error string or a tool result --
    _openalex_key_status() is the function allowed to describe it to a caller.
    """
    cfg, _source, error = _mcp_config.load()
    key, _origin, _reason = _mcp_config.credential(
        "openalex", env_var="OPENALEX_API_KEY", cfg={} if error else cfg)
    return key or ""


def _openalex_key_status() -> dict:
    """What may be said about the key: that there is one, and from where."""
    cfg, _source, error = _mcp_config.load()
    return _mcp_config.credential_report(
        "openalex", env_var="OPENALEX_API_KEY", cfg={} if error else cfg)


def _openalex_query(params) -> dict:
    """Add the optional identity parameters every OpenAlex request carries.

    mailto is the polite-queue hint and api_key is the authenticated path. They
    are not the same thing and the difference matters when diagnosing a 429: a
    mailto address buys a modest allowance on the anonymous queue and nothing
    near what a key with credits buys. Both are read per call, so an edit to
    mcp_config.json lands without a restart.
    """
    query = dict(params or {})
    contact = _contact_address()
    if contact:
        query["mailto"] = contact
    key = _openalex_key()
    if key:
        query["api_key"] = key
    return query


def _retry_wait(response, seconds_left: float):
    """Seconds to wait before re-sending, or None when retrying is pointless.

    Only 429 and 5xx qualify. A 404 will be a 404 again and a 400 means the query
    itself is malformed, so re-sending either is pure delay against the budget.
    """
    code = response.status_code
    if code != 429 and code < 500:
        return None
    stated = (response.headers.get("Retry-After") or "").strip()
    wait = 1.0
    if stated:
        try:
            wait = max(0.5, float(int(stated)))
        except ValueError:
            # The HTTP-date form of Retry-After. Deciding it properly needs a
            # clock comparison against a parsed date; treating an unreadable hint
            # as "soon" is honest here, because the budget is what really bounds
            # the wait and a second attempt will read the header again.
            wait = 1.0
    if wait > seconds_left:
        return None
    return wait


def _openalex_detail(payload) -> str:
    """OpenAlex's own explanation of a failure, when it sent one.

    The API answers a bad request with error/message/notice fields and usually
    names the parameter it objected to. Dropping them turned "your filter is
    invalid" into "HTTP 400", which is a dead end for whoever reads it next.
    """
    if not isinstance(payload, dict):
        return ""
    parts = []
    for key in ("error", "message", "notice", "detail"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(_brief(value.strip(), 300))
    return (" OpenAlex said: " + " | ".join(parts)) if parts else ""


def _openalex_http_error(response, attempts: int) -> str:
    """A failure that names what happened and what would change it.

    The status code used to be the entire message. That is how a 429 -- a request
    that would very likely have succeeded with a key, or in ten seconds -- reached
    a caller as an unexplained empty result, and why "OpenAlex often returns
    nothing" looked like a property of the index rather than of this client.
    """
    code = response.status_code
    try:
        body = response.json()
    except ValueError:
        body = None
    suffix = _openalex_detail(body)
    if code != 429:
        return "Error: OpenAlex returned HTTP %d.%s" % (code, suffix)

    status = _openalex_key_status()
    if status.get("configured"):
        key_note = ("An API key IS configured (from %s), so this is that key's "
                    "allowance being exhausted, not an unauthenticated request."
                    % status.get("source"))
    else:
        key_note = ("No OpenAlex API key is configured, so this used the "
                    "anonymous queue. Set credentials.openalex.api_key or "
                    "api_key_file in mcp_config.json, or export "
                    "OPENALEX_API_KEY. A mailto address alone is not a "
                    "substitute for a key under load.")
    stated = (response.headers.get("Retry-After") or "").strip()
    waited = (" Retry-After asked for %ss." % stated) if stated else ""
    return ("Error: OpenAlex rate-limited this request (HTTP 429) after %d "
            "attempt(s) inside a %.0fs wait budget.%s %s%s"
            % (attempts, OPENALEX_RETRY_BUDGET_SECONDS, waited, key_note,
               suffix))


def _openalex_get(path: str, params: dict, timeout: int = 25):
    """GET an OpenAlex endpoint. Returns (payload, None) or (None, error).

    A throttled or server-side failure is retried after the delay the service
    asked for, inside OPENALEX_RETRY_BUDGET_SECONDS, and the cause it gave up on
    is named. Everything that is not a 200 comes back as an error string rather
    than as an empty result set, because the two read completely differently to
    whoever is deciding whether the literature contains their topic or whether
    this tool just failed to ask.
    """
    query = _openalex_query(params)
    deadline = time.monotonic() + OPENALEX_RETRY_BUDGET_SECONDS
    transport_error = ""
    for attempt in range(1, OPENALEX_MAX_ATTEMPTS + 1):
        try:
            # NET-EXEMPT: fixed authority -- OPENALEX_BASE is a module literal and
            # every caller passes a path beginning /works, so the authority cannot
            # be altered. api_key is added to the query string, never to the host,
            # and no message below echoes the query dict it lives in.
            response = requests.get(
                f"{OPENALEX_BASE}{path}",
                params=query,
                headers={"User-Agent": _api_user_agent()},
                timeout=timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            transport_error = (f"Error: OpenAlex request failed: "
                               f"{type(exc).__name__}")
            remaining = deadline - time.monotonic()
            if attempt >= OPENALEX_MAX_ATTEMPTS or remaining <= 0:
                return None, transport_error
            time.sleep(min(1.0, remaining))
            continue

        if response.status_code == 200:
            try:
                return response.json(), None
            except ValueError:
                return None, "Error: OpenAlex returned a non-JSON body."

        if response.status_code == 404:
            return None, ("Error: OpenAlex has no record for that identifier. "
                          "Try a title search instead of a DOI.")

        remaining = deadline - time.monotonic()
        wait = _retry_wait(response, remaining)
        if wait is None or attempt >= OPENALEX_MAX_ATTEMPTS:
            return None, _openalex_http_error(response, attempt)
        time.sleep(wait)

    return None, transport_error or "Error: OpenAlex request did not complete."


def _work_brief(work: dict) -> dict:
    """Trim a full OpenAlex work record to what a citation map needs."""
    location = work.get("primary_location") or {}
    source = location.get("source") or {}
    access = work.get("open_access") or {}
    brief = {
        "title": work.get("display_name") or "(untitled)",
        "openalex_id": (work.get("id") or "").rsplit("/", 1)[-1],
        "doi": (work.get("doi") or "").replace("https://doi.org/", ""),
        "year": work.get("publication_year"),
        "cited_by_count": work.get("cited_by_count"),
        "venue": source.get("display_name"),
        "landing_page_url": location.get("landing_page_url"),
    }
    # Surfacing OA status here means a search result already says which hits are
    # freely readable, instead of making you fetch each one to find out.
    if access:
        brief["is_open_access"] = bool(access.get("is_oa"))
        brief["oa_status"] = access.get("oa_status")
    return brief


@mcp.tool()
def trace_citation_network(
    identifier: str, direction: str = "both", max_records: int = 25
) -> str:
    """
    Walk the citation graph around one paper, using OpenAlex.

    identifier: a DOI ('10.1038/nature12373' or a doi.org URL), an arXiv id
    ('2105.00001' or an arxiv.org URL), or a bare title. A title resolves only
    against a record whose own title closely agrees; 'matched_by' says how sure
    that is -- 'title_search_exact', or 'title_search_probable' carrying a
    warning in 'title_match' -- and a title nothing matches closely enough is
    refused with the nearest candidates listed rather than guessed at. Read
    'matched_by' before trusting anything downstream of it.

    direction: 'references' (what it cites), 'citations' (what cites it) or
    'both'. Walk references to find the primary source behind a claim; walk
    citations to see whether a result was replicated, extended or contradicted.

    Metadata only -- no abstracts or full text. Fetch a promising hit with
    extract_full_webpage_content and cite it with format_bibtex_citations.
    """
    direction_key = direction.strip().lower()
    if direction_key not in ("references", "citations", "both"):
        return (_error(f"direction must be 'references', 'citations' or "
                f"'both', got '{direction}'."))

    max_records = max(1, min(int(max_records), 50))
    # Same parser as resolve_open_access_pdf. Two copies of identifier parsing is
    # how one gets fixed and the other quietly keeps getting it wrong.
    work, matched_by, err, info = _resolve_work(identifier)
    if err:
        return _error(err)

    if not isinstance(work, dict) or not work.get("id"):
        return _error("OpenAlex returned a record with no identifier.")

    work_id = work["id"].rsplit("/", 1)[-1]
    referenced = work.get("referenced_works") or []
    references, citations = [], []

    if direction_key in ("references", "both") and referenced:
        take = referenced[:max_records]
        payload, err = _openalex_get("/works", {
            "filter": "openalex_id:" + "|".join(take),
            "per-page": str(len(take)),
            "select": OPENALEX_SELECT,
            "sort": "cited_by_count:desc",
        })
        if err:
            return _error(err)
        references = [_work_brief(w) for w in payload.get("results", [])]

    if direction_key in ("citations", "both"):
        payload, err = _openalex_get("/works", {
            "filter": f"cites:{work_id}",
            "per-page": str(max_records),
            "select": OPENALEX_SELECT,
            "sort": "publication_year:desc",
        })
        if err:
            return _error(err)
        citations = [_work_brief(w) for w in payload.get("results", [])]

    notes = [
        "Reference and citation counts come from OpenAlex and lag Crossref; a "
        "paper published this month will under-report its citations.",
    ]
    if len(referenced) > max_records:
        notes.append(
            f"The work lists {len(referenced)} references but only the "
            f"{max_records} most-cited were resolved. Raise max_records "
            f"(ceiling 50) to see more."
        )
    notes.extend(_match_notes(matched_by, info))

    payload = {
        "matched_by": matched_by,
        "matched_work": _work_brief(work),
        "direction": direction_key,
        "reference_count_reported": len(referenced),
        "citation_count_reported": work.get("cited_by_count"),
        "references": references,
        "citations": citations,
        "notes": notes,
    }
    # The evidence behind the match travels with the result, so a reader three
    # steps down the chain can see it was a title match and how close it was
    # without re-running the lookup to find out.
    if info.get("title_match"):
        payload["title_match"] = info["title_match"]
    if info.get("identifier_note"):
        payload["identifier_note"] = info["identifier_note"]
    # Only the OpenAlex-derived parts are screened. 'notes' is our own prose, and
    # screening it would eventually flag this server for its own warnings.
    payload["content_safety"] = screen_json_payload({
        "matched_work": payload["matched_work"],
        "references": references,
        "citations": citations,
    })
    return json.dumps(payload, indent=2)


# Where a copy sits in the publication lifecycle, ordered by how much of the
# final text it contains. This ordering matters more than people expect: a
# 'submittedVersion' preprint can differ from the edited article in its results,
# so which copy you read is a citation-level fact, not an implementation detail.
_VERSION_RANK = {
    "publishedVersion": 0,
    "acceptedVersion": 1,
    "submittedVersion": 2,
}

# Likelihood that a host serves a challenge page to a plain HTTP client. This is
# not a judgement about permission -- an IEEE Xplore PDF may be perfectly legal to
# read -- it predicts which fetches are likely to fail, so the cheap ones go first.
_LOW_RISK_HOSTS = (
    "arxiv.org", "europepmc.org", "ncbi.nlm.nih.gov", "biorxiv.org",
    "medrxiv.org", "core.ac.uk", "doaj.org", "hdl.handle.net", "dspace",
    "scholarworks", "semanticscholar.org", "openalex.org", "zenodo.org",
)
_HIGH_RISK_HOSTS = (
    "ieee.org", "sciencedirect.com", "linkinghub.elsevier", "springer",
    "wiley.com", "onlinelibrary", "tandfonline.com", "pubs.acs", "iopscience",
    "nature.com", "science.org", "cell.com", "jamanetwork", "sagepub",
)


def _host_risk(url: str) -> str:
    host = urllib.parse.urlsplit(url or "").netloc.lower()
    if any(hint in host for hint in _LOW_RISK_HOSTS):
        return "low"
    if any(hint in host for hint in _HIGH_RISK_HOSTS):
        return "high"
    return "unknown"


def _licence_label(location: dict):
    """OpenAlex changed 'license' from an int code to a list of objects."""
    raw = location.get("license")
    if isinstance(raw, list):
        labels = [(x.get("license") if isinstance(x, dict) else x) for x in raw]
        return [x for x in labels if isinstance(x, str)] or None
    if isinstance(raw, str):
        return [raw]
    return None


def _probe_url(url: str, timeout: int = 20) -> dict:
    """
    Check a candidate is reachable and really is a PDF, without downloading it.

    OpenAlex OA links go stale: the paper moves, the repository renumbers, the
    link turns out to be a landing page. Reporting a dead link as an available
    copy is worse than reporting nothing, so the claim is checked rather than
    asserted. Never raises -- an unreachable candidate is a normal outcome.
    """
    response, err = guarded_get(url, timeout=timeout, stream=True)
    if err:
        return {"reachable": False, "reason": err}
    try:
        content_type = response.headers.get("Content-Type", "")
        declared = response.headers.get("Content-Length", "")
        probe = {
            "reachable": response.status_code == 200,
            "http_status": response.status_code,
            "content_type": content_type.split(";")[0].strip(),
            "declared_bytes": int(declared) if declared.isdigit() else None,
            "looks_like_pdf": ("pdf" in content_type.lower()
                               or url.lower().endswith(".pdf")),
        }
        if not probe["reachable"]:
            probe["reason"] = (f"HTTP {response.status_code}; the copy may have "
                               f"moved, or the host may be challenging clients")
    finally:
        try:
            response.close()
        except Exception:
            # Intentional: the probe's answer is already in `probe`, and a failure
            # while releasing a socket tells us nothing about the URL being probed.
            pass
    return probe


# A DOI suffix is not as tidy as the "10.NNNN/suffix" shorthand implies. Old Wiley
# and IOP registrations genuinely contain angle brackets --
# 10.1002/1097-0142(1991)068<1253::AID-CNCR2820680629 is a registered DOI -- so a
# character class that stops at '<' returns a TRUNCATED DOI for a paper that
# exists, and the lookup 404s. Angle brackets therefore stay inside the class,
# and markup is handled by cutting at a tag start instead of by exclusion.
_DOI_IN_TEXT = re.compile(r"10\.\d{4,9}/[^\s\"']+")
_MARKUP_START = re.compile(r"</?[a-zA-Z]")
# Punctuation that is almost always the end of the sentence rather than of the
# DOI. Only stripped from the tail, so '::AID-CNCR' in the middle survives.
_DOI_TRAILING = ".,;:)"


def _extract_doi(text: str):
    """Pull a DOI out of free text. Returns (doi, note); doi is None if absent.

    The note is not decoration. Every judgement here is a guess about where the
    identifier ends, and a silent guess is how a tool ends up confidently
    describing the wrong paper -- so each one is reported upward instead.
    """
    match = _DOI_IN_TEXT.search(text)
    if not match:
        return None, ""
    doi = match.group(0)
    notes = []

    # A DOI embedded in markup must not swallow the tag. Usually the closing
    # quote stops the match for us; a bare 10.1/ab<def> has no quote to help.
    tag = _MARKUP_START.search(doi)
    if tag:
        notes.append("cut at offset %d where something like an HTML tag begins "
                     "(%r)" % (tag.start(), doi[tag.start():tag.start() + 12]))
        doi = doi[:tag.start()]

    # '#' and '?' are fragment and query delimiters. A lookup addresses the work,
    # never a fragment of it, so they end the DOI. Silently dropping them is the
    # dangerous version: '10.3390/app12031234#fig1' would answer about the whole
    # article, which is a 200 and a real record and not what was asked.
    cut = len(doi)
    for delimiter in ("#", "?"):
        at = doi.find(delimiter)
        if at != -1 and at < cut:
            cut = at
    if cut < len(doi):
        dropped, doi = doi[cut:], doi[:cut]
        notes.append("dropped %r: a DOI lookup addresses the work, not a "
                     "fragment or query of it" % dropped)

    doi = doi.rstrip(_DOI_TRAILING)

    # Angle brackets come in pairs in the DOIs that use them. An unbalanced one
    # at the tail is prose -- "see 10.1234/foo> for details" -- not a suffix.
    while doi and doi[-1] in "<>":
        opposite = "<" if doi[-1] == ">" else ">"
        if doi.count(doi[-1]) == doi.count(opposite):
            break
        doi = doi[:-1].rstrip(_DOI_TRAILING)

    if not doi:
        return None, "matched a DOI-shaped token that was nothing but punctuation"
    return doi, "; ".join(notes)


def _encode_lookup(lookup: str) -> str:
    """Percent-encode an OpenAlex lookup segment so it addresses one work.

    The lookup is interpolated into /works/<lookup>, so any character with
    structural meaning in a URL changes WHICH WORK is fetched rather than causing
    an error. requests leaves '#' and '?' alone inside a path -- both are in its
    safe list -- so 'doi:10.3390/app12031234#fig1' went out with '#fig1' as a
    fragment and OpenAlex answered about the parent article. That is the worst
    shape of bug this server had: a 200, a plausible record, and the wrong one.

    ':' and '/' stay literal because OpenAlex's path form is 'doi:10.NNNN/suffix'
    and the slash there is part of the identifier's addressing, not noise.
    """
    return urllib.parse.quote(lookup, safe=":/")


def _parse_identifier(cleaned: str):
    """
    Map a free-form identifier to (OpenAlex lookup path, matched_by, note).

    A bare '1706.03762' is recognised as an arXiv id. It was not before, so the
    most natural thing to type fell through to a title search -- and OpenAlex
    search returns *something*, so the tool quietly answered about a different
    paper than the one asked for. A wrong answer with no warning is worse than an
    error, which is why this is parsed explicitly rather than left to fall back.

    The returned path is already percent-encoded, so no caller has to remember to.
    """
    doi, note = _extract_doi(cleaned)
    if doi:
        return _encode_lookup("doi:" + doi), "doi", note

    arxiv = re.search(
        r"(?:arXiv:|arxiv\.org/(?:abs|pdf)/)\s*(\d{4}\.\d{4,5})(?:v\d+)?",
        cleaned, re.IGNORECASE)
    if arxiv:
        return (_encode_lookup("doi:10.48550/arXiv." + arxiv.group(1)),
                "arxiv_doi", "")

    bare = re.fullmatch(r"(?:arXiv:)?\s*(\d{4}\.\d{4,5})(?:v\d+)?",
                        cleaned.strip(), re.IGNORECASE)
    if bare:
        return (_encode_lookup("doi:10.48550/arXiv." + bare.group(1)),
                "arxiv_id", "")

    return None, "title_search", ""


# A title search is a guess, and until now the guess was invisible. OpenAlex's
# `search` matches full text as well as titles, so the top hit for a precise title
# can be a paper that merely quotes the phrase. Accepting results[0] without
# checking it meant the tool returned a real record about a different paper, with
# a 200 behind it and nothing in the payload saying so.
_TITLE_CONFIDENT = 0.92
_TITLE_PLAUSIBLE = 0.60
_TITLE_AMBIGUITY_MARGIN = 0.05
# Under this many words, "every query word appears in the candidate" carries no
# information -- 'deep learning' is contained in thousands of titles, and calling
# one of them a confident match is exactly the bug this section exists to stop.
_TITLE_MIN_TOKENS_FOR_CONTAINMENT = 4


def _title_key(text: str) -> str:
    """Case-and-punctuation-folded form used only to compare two titles."""
    return " ".join(re.sub(r"[^a-z0-9 ]+", " ", (text or "").lower()).split())


def _title_similarity(query: str, candidate: str) -> float:
    """How much of the title that was asked for the candidate actually is.

    Three measures, because each one fails alone. SequenceMatcher punishes word
    order, and OpenAlex stores titles whose subtitle sits on the far side of a
    colon. Jaccard rewards a candidate that shares every common word while being a
    different paper. Containment covers the ordinary case of a query that is the
    real title minus a trailing "(Revised)", and is withheld for short queries
    where it would certify anything containing the words.
    """
    a, b = _title_key(query), _title_key(candidate)
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    tokens_a, tokens_b = set(a.split()), set(b.split())
    shared = tokens_a & tokens_b
    union = tokens_a | tokens_b
    scores = [
        difflib.SequenceMatcher(None, a, b).ratio(),
        len(shared) / float(len(union)) if union else 0.0,
    ]
    if len(tokens_a) >= _TITLE_MIN_TOKENS_FOR_CONTAINMENT:
        scores.append(0.97 * len(shared) / float(len(tokens_a)))
    return max(scores)


def _resolve_work(identifier: str, extra_select: str = ""):
    """Turn a DOI / arXiv id / title into (work, matched_by, error, info).

    matched_by is one of doi, arxiv_doi, arxiv_id, title_search_exact,
    title_search_probable, or title_search when nothing resolved. The two
    title_search_* values exist because "found by title" used to cover both "this
    is certainly it" and "this is a guess", and a caller reading one could not
    tell the other apart.

    info carries what may be reported upward about how the match was made.
    """
    cleaned = identifier.strip()
    if not cleaned:
        return None, None, "Error: identifier is empty.", {}

    lookup, matched_by, doi_note = _parse_identifier(cleaned)
    select = OPENALEX_SELECT + ",locations,referenced_works" + extra_select
    info = {}
    if doi_note:
        info["identifier_note"] = doi_note

    if lookup:
        work, err = _openalex_get("/works/%s" % lookup, {"select": select})
        return work, matched_by, err, info

    # Ask for five rather than one. Deciding whether the top hit really is the
    # paper named needs to know how far ahead of the runner-up it is, and
    # per-page=1 discards the only evidence that would separate a clear match from
    # two papers with nearly the same title.
    payload, err = _openalex_get(
        "/works", {"search": cleaned, "per-page": "5", "select": select})
    if err:
        return None, "title_search", err, info
    results = (payload or {}).get("results", [])
    if not results:
        return None, "title_search", (
            "Error: OpenAlex found no work matching '%s'. "
            "Pass a DOI if you have one." % cleaned), info

    scored = [(_title_similarity(cleaned, (w or {}).get("display_name") or ""), w)
              for w in results]
    # Stable sort: an exact-tie run keeps the order OpenAlex ranked it in, so a
    # tie does not silently promote a low-citation record over a real one.
    scored.sort(key=lambda item: item[0], reverse=True)
    best_score, best = scored[0]
    best_name = (best or {}).get("display_name") or ""
    runner_score = scored[1][0] if len(scored) > 1 else 0.0
    runner_name = ((scored[1][1] or {}).get("display_name") or ""
                   if len(scored) > 1 else "")

    info["title_match"] = {
        "queried": cleaned,
        "matched_title": best_name,
        "similarity": round(best_score, 3),
        "runner_up_title": runner_name,
        "runner_up_similarity": round(runner_score, 3),
        "threshold_confident": _TITLE_CONFIDENT,
        "threshold_plausible": _TITLE_PLAUSIBLE,
    }

    if best_score < _TITLE_PLAUSIBLE:
        near = "; ".join("'%s' (%.2f)" % (_brief((w or {}).get("display_name")
                                                 or "(untitled)", 80), score)
                         for score, w in scored[:3])
        return None, "title_search", (
            "Error: no OpenAlex record is close enough to '%s' to be called the "
            "same paper. The closest were: %s. This is a refusal rather than a "
            "best guess -- OpenAlex matches full text as well as titles, so the "
            "top hit for a phrase is often a paper that merely cites it. Pass a "
            "DOI or an arXiv id to resolve it exactly." % (cleaned, near)), info

    # Ambiguity means two DIFFERENT works that are hard to tell apart. OpenAlex
    # stores popular papers more than once, and a live query for "Attention Is
    # All You Need" returns two records with byte-identical titles -- either is
    # the paper asked for, so calling that unresolvable would be noise dressed up
    # as rigour. The duplication is still recorded rather than hidden.
    same_title = bool(runner_name) and (
        _title_key(runner_name) == _title_key(best_name))
    ambiguous = ((best_score - runner_score) < _TITLE_AMBIGUITY_MARGIN
                 and not same_title)
    if same_title:
        info["title_match"]["duplicate_records_with_same_title"] = True

    if best_score >= _TITLE_CONFIDENT and not ambiguous:
        return best, "title_search_exact", None, info

    if ambiguous:
        info["title_match"]["warning"] = (
            "The top two records differ by less than %.2f on title similarity "
            "('%s' vs '%s'), so which one is meant cannot be settled from the "
            "title alone. A DOI would." % (_TITLE_AMBIGUITY_MARGIN,
                                           _brief(best_name, 70),
                                           _brief(runner_name, 70)))
    else:
        info["title_match"]["warning"] = (
            "The best title match is only %.2f similar to what was asked, so this "
            "may not be the paper meant. Check 'matched_work' before relying on "
            "anything derived from it." % best_score)
    return best, "title_search_probable", None, info


def _match_notes(matched_by: str, info: dict) -> list:
    """Notes describing how confidently an identifier resolved, shared by both
    tools that resolve one. Two copies of this prose is how one tool starts
    sounding certain about a guess that the other one flags as uncertain.
    """
    notes = []
    if info.get("identifier_note"):
        notes.append("The identifier was interpreted rather than taken verbatim: "
                     "%s." % info["identifier_note"])
    title = info.get("title_match") or {}
    if matched_by == "title_search_exact":
        notes.append(
            "Resolved by title search, and the best record's title matches the "
            "query closely (similarity %s of %s needed). That is still not an "
            "identifier match -- a DOI is unambiguous where a title is not."
            % (title.get("similarity"), _TITLE_CONFIDENT))
    elif matched_by == "title_search_probable":
        notes.append(title.get("warning") or
                     "Matched by title search with only a loose title match.")
    return notes


@mcp.tool()
def resolve_open_access_pdf(identifier: str, verify: bool = True,
                            max_candidates: int = 6,
                            check_local_first: bool = True) -> str:
    """
    Find every lawful route to read one paper, ranked, before trying to fetch it.

    The purpose is to avoid publisher anti-bot walls rather than fight them. Most
    paywalled papers have a legal open copy -- the author's accepted manuscript in
    an institutional repository, a preprint on arXiv or bioRxiv, a deposit in
    PubMed Central -- and OpenAlex already records where. Resolving those first
    turns "blocked by a challenge page at the publisher" into "downloaded the copy
    that is meant to be downloaded", which is both faster and permitted.

    identifier: a DOI ('10.1038/nature12373' or a doi.org URL), an arXiv id
    ('2105.04141' or an arxiv.org URL), or a bare title. A title is matched only
    when a record's own title closely agrees with it: 'matched_by' comes back
    title_search_exact, title_search_probable (check 'title_match' and its
    warning before trusting the graph), or the call is refused with the closest
    candidates listed. OpenAlex matches full text as well as titles, so the top
    hit for a phrase is often a paper that merely cites it -- this tool will not
    pass that off as the paper you named.

    verify: probe each candidate for reachability and for actually being a PDF.
    Costs one request per candidate; set False to skip and take the metadata on
    trust. OpenAlex links go stale, so an unverified list overstates availability.

    Local before remote. check_local_first defaults to True: if a verified copy is
    already on disk, that IS the answer, and no publisher receives a request for a
    paper this machine already owns. Set it False when you specifically want the
    open-access and licence metadata instead of the local path.

    Pass the chosen 'pdf_url' to paper_ingest.download_paper_pdf. A 'closed'
    result is an answer rather than a failure: it means no open copy is recorded,
    and the notes list the routes that legitimately remain.
    """
    max_candidates = max(1, min(int(max_candidates), 12))

    # Before any network at all. A verified local copy ends the question: it needs
    # no request, cannot be challenged, rate-limited or served a bot page, and its
    # sha256 is already recorded so the copy cited is provably the copy read.
    local = None
    if check_local_first:
        local = local_library_status(identifier)
        if local is None:
            local = {"searched": False,
                     "reason": "the identifier carries no DOI, arXiv id, URL or "
                               "sha256, so there was nothing to match a local copy "
                               "against"}
    else:
        local = {"searched": False,
                 "reason": "check_local_first=False, so the disk was not searched"}
    if local.get("verified_copies"):
        return json.dumps({
            "matched_by": "local_library",
            "already_have_locally": local["verified_copies"],
            "unverified_matches": local.get("unverified_matches", []),
            "searched_directories": local["searched_directories"],
            "metadata_fetched": False,
            "notes": [
                "A verified copy is already on disk, so no HTTP request was made "
                "and no publisher was contacted for a paper you already own.",
                "Read it with paper_ingest.parse_academic_paper or "
                "audit_pdf_extractability, and cite the sha256 so the exact copy "
                "is reproducible.",
                "OpenAlex metadata (OA status, licence, repository) was NOT "
                "fetched. Re-call with check_local_first=False if you need it.",
            ],
            "content_safety": {
                "status": "NOT_APPLICABLE", "finding_count": 0,
                "notes": ["No remote metadata entered the conversation; every "
                          "value here is a local filesystem path."]},
        }, indent=2)

    work, matched_by, err, info = _resolve_work(identifier)
    if err:
        return _error(err)
    if not isinstance(work, dict) or not work.get("id"):
        return _error("OpenAlex returned a record with no identifier.")

    access = work.get("open_access") or {}
    best = work.get("best_oa_location") or {}

    # best_oa_location goes first: OpenAlex has already judged it the most useful
    # copy. The rest of locations[] is still worth walking, because the best-ranked
    # copy is often on the host most likely to serve a challenge page.
    seen, ordered = set(), []
    for location in [best] + list(work.get("locations") or []):
        if not isinstance(location, dict):
            continue
        key = (location.get("pdf_url") or location.get("landing_page_url")
               or id(location))
        if key in seen:
            continue
        seen.add(key)
        ordered.append(location)

    candidates = []
    for location in ordered:
        pdf_url = location.get("pdf_url")
        landing = location.get("landing_page_url")
        if not pdf_url and not landing:
            continue
        source = location.get("source") or {}
        version = location.get("version")
        risk = _host_risk(pdf_url or landing)
        candidates.append({
            "pdf_url": pdf_url,
            "landing_page_url": landing,
            "source": source.get("display_name"),
            "version": version,
            "is_open_access": bool(location.get("is_oa")),
            "licences": _licence_label(location),
            "bot_wall_risk": risk,
            # Version of record first, then a direct PDF over a landing page, then
            # an OA-flagged copy, then a host that will probably answer.
            "_sort": (_VERSION_RANK.get(version, 3),
                      0 if pdf_url else 1,
                      0 if location.get("is_oa") else 1,
                      {"low": 0, "high": 2}.get(risk, 1)),
        })
    candidates.sort(key=lambda c: c["_sort"])
    for candidate in candidates:
        del candidate["_sort"]

    shown = candidates[:max_candidates]
    if verify:
        for candidate in shown:
            target = candidate.get("pdf_url") or candidate.get("landing_page_url")
            candidate["probe"] = (_probe_url(target) if target else
                                  {"reachable": False,
                                   "reason": "this location has no URL"})

    notes = [
        "OpenAlex open-access records lag reality: a location can still be listed "
        "after its file has moved. verify=True checks instead of assuming.",
        "Cite the copy you actually read. A submittedVersion preprint can differ "
        "from the version of record in its results, figures and conclusions.",
        "bot_wall_risk predicts which fetches a plain HTTP client is likely to "
        "lose, so the cheap and permitted copies are tried first.",
    ]
    notes.extend(_match_notes(matched_by, info))
    if len(candidates) > max_candidates:
        notes.append(f"{len(candidates)} locations exist; only the "
                     f"{max_candidates} best-ranked were returned. Raise "
                     f"max_candidates (ceiling 12) to see the rest.")

    usable = [c for c in shown if c.get("pdf_url")
              and (not verify or c.get("probe", {}).get("reachable"))]
    if not usable:
        notes.append(
            "No verified open copy was found. Legitimate routes that remain: "
            "search arXiv, bioRxiv or medRxiv for a preprint under a different "
            "identifier; check Europe PMC and your institution's repository; ask "
            "the author, who will usually send a manuscript on request; or use "
            "interlibrary loan. This tool stops there deliberately -- it will not "
            "work around a paywall or a bot challenge, which would breach the "
            "publisher's terms and is outside what this server is for.")

    payload = {
        "matched_by": matched_by,
        # Echoed even when nothing was found, so "looked, nothing there" stays
        # distinguishable from "did not look".
        "local_library": local,
        "matched_work": _work_brief(work),
        "open_access": {
            "is_open_access": bool(access.get("is_oa")),
            "status": access.get("oa_status"),
            "oa_url": access.get("oa_url"),
            "any_repository_has_fulltext": access.get(
                "any_repository_has_fulltext"),
        },
        "candidate_count": len(candidates),
        "candidates": shown,
        "usable_pdf_urls": [c["pdf_url"] for c in usable],
        "next_step": ("Pass a usable_pdf_url to paper_ingest.download_paper_pdf."
                      if usable else
                      "No verified PDF URL. Read the notes before giving up on "
                      "the paper, and do not retry the publisher directly."),
    }
    if info.get("title_match"):
        payload["title_match"] = info["title_match"]
    if info.get("identifier_note"):
        payload["identifier_note"] = info["identifier_note"]
    # Source names and licence labels come from OpenAlex and ultimately from the
    # depositing repository, so they are remote strings like any other.
    payload["content_safety"] = screen_json_payload({
        "matched_work": payload["matched_work"],
        "candidates": shown,
    })
    return json.dumps(payload, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "research-tools")
if __name__ == "__main__":
    mcp.run(transport="stdio")
