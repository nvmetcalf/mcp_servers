"""
paper_ingest.py -- get the paper, then prove what came out of it is real.

research-tools finds literature. This server turns a PDF into evidence. Three
failure modes motivated every tool here, and all three were observed in this
workspace rather than imagined:

  * A "downloaded PDF" that is really a 1.4 KB Cloudflare interstitial. Every
    extractor downstream then succeeds against HTML, and a whole review gets
    built on nothing. download_paper_pdf refuses to name a file .pdf unless the
    bytes are a PDF that PyMuPDF can actually open.

  * A scanned PDF with no text layer. parse_academic_paper walks zero blocks,
    writes its page headers, and returns SUCCESS with a plausible character
    count. audit_pdf_extractability makes that case a verdict instead of a pass.

  * Two-column layout. get_text("blocks", sort=True) orders blocks by vertical
    position, which interleaves the left and right columns of most papers. The
    result reads like fluent prose, which is exactly why it is dangerous: nothing
    looks broken. extract_paper_text_anchored finds the gutter and walks columns.

Every extractor reports what it dropped, what it joined, and how much of the
input it accounted for, so a degraded result cannot masquerade as a clean one.
Provenance (source URL, sha256, fetch time) is written beside the file, because
the same paper re-fetched from a different mirror is not the same artifact.
"""

import csv
import hashlib
import json
import os
import re
import time

import requests
import pymupdf

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import _mcp_config  # noqa: E402
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("paper-ingest")

# A ceiling on the download, NOT a memory budget. Bytes go straight to disk in
# DOWNLOAD_CHUNK_BYTES pieces, so peak memory is one chunk whatever the file size;
# what this number now bounds is disk and wall-clock, not RAM. It stayed at 200 MB
# because that is still far above any real paper and below an absurd response.
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
DOWNLOAD_CHUNK_BYTES = 1024 * 1024
# Enough of the tail to find the %%EOF trailer. The spec permits trailing
# whitespace, so the check reads the end of the file rather than assuming the
# marker is the last byte; more than this much junk after %%EOF is not a trailer.
PDF_TAIL_BYTES = 1024
PDF_MAGIC = b"%PDF-"

# The fetch guard lives in content_safety so there is exactly one copy of the
# redirect and private-address rules. Importing that module also builds its
# MCPServer object, which is inert unless that server is the one being run.
from content_safety import guarded_get

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36")

# Strings that show up in the HTML a publisher serves *instead* of the article.
# Matched case-insensitively against the head of the payload.
BLOCK_PAGE_SIGNATURES = (
    "just a moment", "cf-browser-verification", "checking your browser",
    "enable javascript and cookies", "access denied", "request blocked",
    "verify you are a human", "are you a robot", "institutional access",
    "sign in to view", "your access has been blocked", "unauthorized",
)

# Characters that mean a font failed to map to Unicode. A page full of these
# extracted "successfully" and is still garbage.
DAMAGED_CODEPOINTS = (0xFFFD, 0xFFFF)
PRIVATE_USE_RANGES = ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD))


def _error(message, **extra) -> str:
    payload = {"status": "ERROR", "error": message}
    payload.update(extra)
    return json.dumps(payload, indent=2)


def _json(payload) -> str:
    # allow_nan stays True here on purpose: the harness strict-parses the result,
    # so a stray NaN surfaces as a gate failure rather than being laundered.
    return json.dumps(payload, indent=2)


def _sha256_of_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _head_of(path: str, size: int) -> bytes:
    """The first `size` bytes of a file, or fewer if it is shorter."""
    try:
        with open(path, "rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def _tail_of(path: str, size: int) -> bytes:
    """The last `size` bytes of a file.

    Exists because a PDF's structure lives at the END of the file -- the cross
    reference table and the %%EOF trailer -- so a download cannot be validated by
    looking only at what arrived first. Reading the tail from disk costs one seek.
    """
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            back = min(int(size), handle.tell())
            handle.seek(-back, os.SEEK_END)
            return handle.read(back)
    except OSError:
        return b""


def _declared_length(response):
    """Content-Length as an int, or None when there is nothing honest to read.

    ADVISORY, never the control. A chunked response declares nothing; a peer can
    declare whatever it likes; and _cap_test.py exists because a cap that trusts a
    declared size was measured letting a peer push 8 MB through a 1 KB limit. The
    enforced limit is always the count of bytes that actually arrived.

    What the header is genuinely good for is refusing a 2 GB response before a single
    body byte is pulled, and reporting declared against received so a silent
    truncation shows up in the payload instead of in a citation six months later.
    """
    raw = response.headers.get("Content-Length")
    if raw is None:
        return None
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def _discard(path: str, attempts: int = 6, pause: float = 0.05):
    """Remove a partial file. Returns None, or the reason it could not be removed.

    The retry is not decoration and neither is the return value. On Windows a delete
    fails with PermissionError for as long as any other handle holds the file -- a
    search indexer, an antivirus scan, a stat from a monitoring thread -- and that
    window is milliseconds wide, so a second attempt usually succeeds. The previous
    version tried exactly once and then `except OSError: pass`, which meant the
    docstring's promise ("a refused download leaves nothing behind") was false in
    precisely the case it mattered: a partial body stayed on disk and the refusal
    payload still read as though cleanup had happened.

    Returning the failure rather than hiding it lets the caller say so. A silently
    swallowed delete error is how a scratch file becomes invisible debris that nobody
    can attribute, which is the same class of bug as a cap that reports the right
    number while buffering everything.
    """
    last = None
    for attempt in range(attempts):
        try:
            os.remove(path)
            return None
        except FileNotFoundError:
            return None  # already absent, which is the outcome that was wanted
        except OSError as exc:
            last = exc
            if attempt < attempts - 1:
                time.sleep(pause)
    return "%s: %s" % (type(last).__name__, last)


def _looks_like_html(raw: bytes) -> bool:
    head = raw[:4096].lstrip().lower()
    return (head.startswith(b"<!doctype html") or head.startswith(b"<html")
            or b"<html" in head or b"<body" in head)


def _blocked_reason(raw: bytes):
    head = raw[:8192].decode("utf-8", "replace").lower()
    for signature in BLOCK_PAGE_SIGNATURES:
        if signature in head:
            return signature
    return None


def _preview(raw: bytes, limit: int = 240) -> str:
    return raw[:limit].decode("utf-8", "replace")


def _open_pdf(path: str):
    """Return (doc, None) or (None, message). Never guesses a password.

    The magic-byte check is not paranoia. PyMuPDF sniffs content rather than
    trusting the extension, so it opens an HTML page saved as paper.pdf, reports
    a page count, and every tool downstream "succeeds" against a publisher's bot
    check. Refusing here is what stops that from being invisible.
    """
    if not os.path.isfile(path):
        return None, f"file not found: {os.path.abspath(path)}"
    try:
        with open(path, "rb") as handle:
            head = handle.read(1024)
    except OSError as exc:
        return None, f"the file could not be read: {exc}"
    if PDF_MAGIC not in head:
        return None, (f"{os.path.abspath(path)} has no %PDF- marker in its "
                      f"first kilobyte, so it is not a PDF whatever its "
                      f"extension claims; the bytes begin {head[:32]!r}")
    try:
        doc = pymupdf.open(path)
    except Exception as exc:
        return None, (f"PyMuPDF could not open this as a PDF: "
                      f"{type(exc).__name__}: {exc}")
    if doc.needs_pass:
        doc.close()
        return None, ("document is encrypted and needs a password; this server "
                      "neither stores nor requests PDF passwords")
    return doc, None



def _page_range(doc, page_start, page_end):
    """Resolve a 1-based inclusive range to (first_index, last_index, error)."""
    total = doc.page_count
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


def _is_damaged_char(char: str) -> bool:
    code = ord(char)
    if code in DAMAGED_CODEPOINTS:
        return True
    # Unmapped glyph slots land in the private use areas.
    for low, high in PRIVATE_USE_RANGES:
        if low <= code <= high:
            return True
    return False


# ---------------------------------------------------------------- local-first
#
# Check the disk before the network. Three reasons, in order of how much they
# matter. It is faster by orders of magnitude. It cannot be blocked, rate-limited
# or served a challenge page, so a paper you already own never re-enters the fight
# with a publisher -- the single most reliable way to lose an argument with a bot
# wall. And it is the reproducible answer: the bytes are already hashed, so "the
# copy you read" and "the copy you cite" are provably the same file rather than two
# downloads that probably matched.
# --------------------------------------------------------------------------


def _normalise_url_for_match(url) -> str:
    """Strip scheme, query, fragment and trailing slash so URLs compare fairly."""
    if not isinstance(url, str):
        return ""
    value = url.strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("?")[0].split("#")[0].rstrip("/")
    return value


def _identifier_keys(text) -> set:
    """
    Every key by which a local copy could be recognised from free text.

    A set rather than one canonical id, because the two sides know different
    things: a provenance record knows the URL it came from and the sha256 it landed
    with, while a caller may arrive holding a DOI, an arXiv id, a bare hash, or the
    same URL spelled another way. Matching on any of them is the point.

    A bare '1706.03762' counts as an arXiv id. Requiring the 'arXiv:' prefix is what
    made the OpenAlex resolver quietly answer about the wrong paper, and the same
    trap is sitting here waiting for the same input.
    """
    keys = set()
    if not isinstance(text, str) or not text.strip():
        return keys
    for match in re.finditer(r"https?://[^\s\"'<>]+", text):
        normalised = _normalise_url_for_match(match.group(0))
        if normalised:
            keys.add("url:" + normalised)
    for match in re.finditer(r"10\.\d{4,9}/[^\s\"'<>]+", text):
        keys.add("doi:" + match.group(0).rstrip(".,;)").lower())
    for match in re.finditer(
            r"(?:arxiv[:/]\s*(?:abs/|pdf/)?|arxiv\.org/(?:abs|pdf)/)"
            r"\s*(\d{4}\.\d{4,5})(?:v\d+)?", text, re.IGNORECASE):
        keys.add("arxiv:" + match.group(1))
    bare = re.fullmatch(r"(?:arXiv:)?\s*(\d{4}\.\d{4,5})(?:v\d+)?",
                        text.strip(), re.IGNORECASE)
    if bare:
        keys.add("arxiv:" + bare.group(1))
    for match in re.finditer(r"\b[0-9a-fA-F]{64}\b", text):
        keys.add("sha256:" + match.group(0).lower())
    return keys


# Built-in output defaults. Each is what this server used before tool_outputs
# existed in mcp_config.json, and what an empty tool_outputs key still means.
# An explicit output_dir argument always wins over both.
DEFAULT_PDF_LIBRARY = "./research_pdfs"
DEFAULT_PROCESSED = "./processed_research"
DEFAULT_FIGURES = "./extracted_figures"
DEFAULT_TABLES = "./extracted_tables"


def _configured_output(key, requested, built_in_default):
    """Where a tool writes: explicit argument first, then tool_outputs.<key>
    from mcp_config.json, then this server's built-in default.

    Guarded function-local import: mcp_config.json belongs to rag-tools and
    this server must boot without it, so a missing or broken config falls back
    to exactly the path this server used before the key existed. A relative
    configured value resolves against paths.workspace_root, NOT the process
    working directory -- which is the point: the built-in defaults are
    CWD-relative and scatter when a client launches the server from elsewhere.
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


def _configured_library_dirs():
    """Extra search directories from mcp_config.json's servers.paper_ingest.

    Accepts a JSON list or a single path-separator-separated string, because both
    spellings are natural to write in a config file and a reader who picked the
    other one should get their corpus searched rather than a silent no-op.
    """
    cfg, _source, error = _mcp_config.load()
    if error:
        return []
    value = _mcp_config.get(cfg, "servers.paper_ingest.paper_library_dir", [])
    if isinstance(value, str):
        return [part for part in value.split(os.pathsep) if part.strip()]
    if isinstance(value, list):
        return [part for part in value if isinstance(part, str) and part.strip()]
    return []


def _library_dirs(output_dir, extra_dirs):
    """Resolve the directories to search.

    Order is: the caller's output_dir, then the extra_dirs argument, then
    PAPER_LIBRARY_DIR, then servers.paper_ingest.paper_library_dir from
    mcp_config.json. The variable REPLACES the config value rather than adding to
    it, because that is the documented precedence and because someone who set it
    to narrow the search would otherwise still get the whole configured corpus
    walked.
    """
    candidates = [output_dir] + list(extra_dirs or [])
    env_dirs = os.environ.get("PAPER_LIBRARY_DIR", "")
    if env_dirs.strip():
        candidates.extend(part for part in env_dirs.split(os.pathsep)
                          if part.strip())
    else:
        candidates.extend(_configured_library_dirs())
    seen, resolved = set(), []
    for candidate in candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        try:
            absolute = os.path.abspath(os.path.expanduser(candidate.strip()))
        except (OSError, ValueError):
            continue
        if os.path.normcase(absolute) not in seen:
            seen.add(os.path.normcase(absolute))
            resolved.append(absolute)
    return resolved


def _library_record(pdf_path, provenance_path, verify_hashes):
    """
    Read one sidecar and RE-VERIFY the file it describes.

    The sidecar is a claim, not the truth. A cache that trusts its own index hands
    back a truncated download, a file replaced since the record was written, or the
    bot-check page that happened to be saved once under a .pdf name -- and reports
    it as a cached success. So the file is re-opened, its magic bytes re-checked and
    its hash recomputed, and the record carries what was found, not what was noted.
    """
    try:
        with open(provenance_path, encoding="utf-8") as handle:
            provenance = json.load(handle)
    except (OSError, ValueError) as exc:
        return {"pdf_path": pdf_path, "provenance_path": provenance_path,
                "verification": "SIDECAR_UNREADABLE",
                "verification_detail": f"{type(exc).__name__}: {exc}",
                "keys": set()}
    if not isinstance(provenance, dict):
        return {"pdf_path": pdf_path, "provenance_path": provenance_path,
                "verification": "SIDECAR_UNREADABLE",
                "verification_detail": "sidecar is not a JSON object",
                "keys": set()}

    record = {
        "pdf_path": pdf_path,
        "provenance_path": provenance_path,
        "source_url": provenance.get("source_url"),
        "final_url": provenance.get("final_url"),
        "recorded_sha256": provenance.get("sha256"),
        "recorded_bytes": provenance.get("bytes"),
        "page_count": provenance.get("page_count"),
        "fetched_utc": provenance.get("fetched_utc"),
        "declared_title": (provenance.get("pdf_metadata") or {}).get("title"),
    }

    # Identity comes from the sidecar, so it is computed before the file is
    # examined and survives every later failure. Dropping the keys for a copy that
    # failed verification would make a bot-check page saved under a .pdf name
    # invisible: the caller would be told "nothing local" and go re-download, which
    # is exactly how a bad cached copy stops being diagnosable. 'verification'
    # already says the copy is unusable; 'usable_pdf_paths' excludes it.
    record["keys"] = _identifier_keys(
        " ".join(str(provenance.get(field) or "")
                 for field in ("source_url", "final_url")))

    if not os.path.isfile(pdf_path):
        record["verification"] = "MISSING_FILE"
        record["verification_detail"] = "the sidecar survives, the PDF does not"
        return record
    try:
        with open(pdf_path, "rb") as handle:
            head = handle.read(len(PDF_MAGIC))
    except OSError as exc:
        record["verification"] = "UNREADABLE"
        record["verification_detail"] = str(exc)
        return record
    if head != PDF_MAGIC:
        record["verification"] = "NOT_A_PDF"
        record["verification_detail"] = (
            "first bytes are %r, not %r, whatever the extension claims"
            % (head, PDF_MAGIC))
        return record

    if not verify_hashes:
        # Hashing is the expensive half of verification, and a caller that only
        # wants to know whether something is present should not have to pay for it.
        # Say plainly that it did not happen rather than calling it VERIFIED.
        record["verification"] = "NOT_HASH_CHECKED"
        record["verification_detail"] = (
            "verify_hashes=False: the file exists and begins with %PDF-, but its "
            "sha256 was not recomputed against the sidecar")
        return record

    actual = _sha256_of_file(pdf_path)
    record["actual_sha256"] = actual
    record["bytes_on_disk"] = os.path.getsize(pdf_path)
    recorded = str(provenance.get("sha256") or "").lower()
    if recorded and recorded != actual:
        record["verification"] = "HASH_MISMATCH"
        record["verification_detail"] = (
            "sidecar records %s..., disk holds %s...; the file changed after it "
            "was recorded" % (recorded[:12], actual[:12]))
        # Keys are still offered. The identity of the paper is not in doubt, the
        # integrity of this particular copy is, and hiding the match would stop the
        # caller from making that judgement.
    else:
        record["verification"] = "VERIFIED"
    if len(actual) == 64:
        record["keys"].add("sha256:" + actual)
    return record


def local_paper_matches(identifier, dirs, verify_hashes=True, limit=4000):
    """
    Find local copies matching an identifier. Returns (matches, dirs_searched).

    Reusable from the other servers: resolve_open_access_pdf consults this before it
    probes a single URL, so a paper already on disk costs one directory walk instead
    of six requests to hosts that may answer with a challenge page.
    """
    wanted = _identifier_keys(identifier)
    matches = []
    for directory in dirs:
        if not os.path.isdir(directory):
            continue
        scanned = 0
        stop = False
        for root, _subdirs, files in os.walk(directory):
            for filename in files:
                if not filename.lower().endswith(".provenance.json"):
                    continue
                scanned += 1
                if scanned > limit:
                    stop = True
                    break
                sidecar = os.path.join(root, filename)
                pdf_path = os.path.join(
                    root, filename[:-len(".provenance.json")] + ".pdf")
                record = _library_record(pdf_path, sidecar, verify_hashes)
                if not wanted:
                    matches.append(record)
                    continue
                hit_keys = sorted(wanted & record.get("keys", set()))
                if hit_keys:
                    record["matched_on"] = hit_keys
                    matches.append(record)
            if stop:
                break
    order = {"VERIFIED": 0, "NOT_HASH_CHECKED": 1, "HASH_MISMATCH": 2,
             "UNREADABLE": 3, "NOT_A_PDF": 4, "MISSING_FILE": 5,
             "SIDECAR_UNREADABLE": 6}
    matches.sort(key=lambda r: (order.get(r.get("verification"), 9),
                                r.get("pdf_path") or ""))
    return matches, dirs


def local_library_status(identifier, output_dir="",
                         verify_hashes=True):
    """
    A compact local-first answer, for other servers to ask before they fetch.

    Public on purpose: research-tools calls this before it probes a single
    publisher URL, so a paper already on disk costs one directory walk instead of
    six requests to hosts that may answer with a challenge page. Returns None when
    the identifier carries nothing to match on -- a bare title has no local key --
    which is different from "searched and found nothing".
    """
    output_dir = _configured_output("pdf_library", output_dir,
                                    DEFAULT_PDF_LIBRARY)
    if not _identifier_keys(identifier):
        return None
    dirs = _library_dirs(output_dir, [])
    matches, searched = local_paper_matches(identifier, dirs, verify_hashes)
    verified = [m for m in matches if m.get("verification") == "VERIFIED"]
    for record in matches:
        record.pop("keys", None)
    return {
        "searched_directories": searched,
        "match_count": len(matches),
        "verified_copies": [
            {"pdf_path": m["pdf_path"],
             "sha256": m.get("actual_sha256"),
             "page_count": m.get("page_count"),
             "bytes_on_disk": m.get("bytes_on_disk"),
             "fetched_utc": m.get("fetched_utc"),
             "source_url": m.get("source_url"),
             "matched_on": m.get("matched_on", [])}
            for m in verified],
        "unverified_matches": [
            {"pdf_path": m["pdf_path"],
             "verification": m.get("verification"),
             "detail": m.get("verification_detail")}
            for m in matches if m.get("verification") != "VERIFIED"][:5],
    }


@mcp.tool()
def find_local_paper(identifier: str, output_dir: str = "",
                     extra_dirs_json: str = "[]",
                     verify_hashes: bool = True) -> str:
    """
    Look for a paper on disk before fetching it from the internet.

    identifier: a DOI, an arXiv id (with or without the arXiv: prefix, bare works),
    a URL, or a bare sha256. Matching runs over the provenance sidecars that
    download_paper_pdf already writes, so it recognises the same paper under a
    different filename or a different URL spelling rather than only the same path.

    Every hit is re-verified rather than trusted: the file is re-opened, its %PDF-
    magic bytes re-checked and its sha256 recomputed against the sidecar. A cached
    copy that is truncated, missing, replaced, or that turns out to have been a
    bot-check page is reported as such instead of served as a success -- check
    'verification' before using a match.

    Absence is not a verdict on the paper. It means "not in the directories
    searched", and those directories are echoed back so the claim stays checkable.

    Set PAPER_LIBRARY_DIR (path-separator separated), or
    servers.paper_ingest.paper_library_dir in mcp_config.json, to search a
    read-only corpus beyond the download directory. The variable replaces the
    config value when both are set.

    output_dir empty (the default) uses tool_outputs.pdf_library from
    mcp_config.json when set, else ./research_pdfs.
    """
    output_dir = _configured_output("pdf_library", output_dir,
                                    DEFAULT_PDF_LIBRARY)
    identifier = (identifier or "").strip()
    if not identifier:
        return _error("identifier is empty. Pass a DOI, an arXiv id, a URL or a "
                      "sha256.")

    extra_dirs = []
    raw = (extra_dirs_json or "").strip()
    if raw:
        try:
            decoded = json.loads(raw)
        except ValueError as exc:
            return _error(f"extra_dirs_json is not valid JSON: {exc}")
        if not isinstance(decoded, list):
            return _error("extra_dirs_json must be a JSON array of directory "
                          "paths, e.g. [\"/data/papers\"].")
        extra_dirs = [d for d in decoded if isinstance(d, str)]

    dirs = _library_dirs(output_dir, extra_dirs)
    matches, searched = local_paper_matches(identifier, dirs, verify_hashes)
    usable = [m for m in matches if m.get("verification") == "VERIFIED"]
    for record in matches:
        record.pop("keys", None)

    payload = {
        "identifier": identifier,
        "matched_keys": sorted(_identifier_keys(identifier)),
        "directories_searched": searched,
        "hashes_verified": bool(verify_hashes),
        "match_count": len(matches),
        "matches": matches,
        "usable_pdf_paths": [m["pdf_path"] for m in usable],
    }
    if not verify_hashes:
        payload["unverified_note"] = (
            "verify_hashes=False, so no sha256 was recomputed and "
            "'usable_pdf_paths' is empty by design: a path whose bytes have not "
            "been re-checked since it was written is not something to cite. Re-run "
            "with verify_hashes=True before relying on a match.")
    if usable:
        payload["next_step"] = (
            "A verified local copy exists. Read it with audit_pdf_extractability "
            "or parse_academic_paper and do not re-download it. Cite the sha256 so "
            "the exact copy is reproducible.")
    elif matches:
        payload["next_step"] = (
            "Local copies were found but none verified. Read "
            "'verification_detail' on each before deciding; HASH_MISMATCH means "
            "the file changed after it was recorded.")
    else:
        payload["next_step"] = (
            "Nothing local. Resolve a lawful open copy with "
            "research-tools.resolve_open_access_pdf, then download it once.")
        if not any(os.path.isdir(d) for d in searched):
            payload["note"] = ("none of the directories searched exist, so this is "
                               "not evidence that the paper is absent from disk")
    return _json(payload)


@mcp.tool()
def download_paper_pdf(url: str, output_dir: str = "",
                       filename: str = "", timeout_seconds: int = 120,
                       force_refetch: bool = False,
                       keep_rejected_payload: bool = False,
                       max_bytes: int = 0) -> str:
    """
    Fetch a paper PDF over HTTP(S) and prove the bytes are a readable PDF.

    Writes <name>.pdf plus a <name>.provenance.json sidecar holding the source
    URL, sha256, byte count, page count and fetch time. A payload that is HTML,
    a captcha or paywall interstitial, truncated, or unreadable by PyMuPDF is
    reported as an error and is never written with a .pdf extension; pass
    keep_rejected_payload=True to keep the raw bytes as .rejected.bin.

    If the target already exists and opens as a valid PDF it is reported as
    already_present and not re-downloaded, unless force_refetch=True. There is
    no resume and no partial rename: bytes land in a temp file and move into
    place only after they pass every check.

    MEMORY: the body is streamed to disk in 1 MB pieces and every check -- magic
    bytes, HTML sniff, %%EOF trailer, sha256, the PyMuPDF open -- reads from that
    file, so peak memory is one chunk regardless of document size. A PDF cannot be
    parsed from a forward-only stream because its cross reference table sits at the
    end of the file, which is why the bytes land on disk before anything reads them.

    max_bytes tightens the ceiling for a known-small paper; it cannot raise it. A
    Content-Length header is used only to refuse an oversized response BEFORE pulling
    its body, and to report declared against received so a silent truncation is
    visible. It is never the limit: a chunked response declares nothing, a peer can
    declare anything, and the enforced cap counts bytes that actually arrive.

    output_dir empty (the default) uses tool_outputs.pdf_library from
    mcp_config.json when set, else ./research_pdfs.
    """
    output_dir = _configured_output("pdf_library", output_dir,
                                    DEFAULT_PDF_LIBRARY)
    if not url or not re.match(r"^https?://", url, re.I):
        return _error(f"url must be an absolute http(s) URL, got {url!r}. "
                      "A file already on disk goes straight to "
                      "audit_pdf_extractability; it does not need this tool.")
    timeout_seconds = max(5, min(int(timeout_seconds), 600))
    # A caller may tighten the ceiling for a known-small paper; it cannot raise it.
    # Raising it once meant raising the process's resident set byte for byte. Bytes
    # now go straight to disk, so this bounds disk and time rather than memory, and
    # the ceiling itself stays fixed here where it can be seen.
    try:
        requested_cap = int(max_bytes) if max_bytes else MAX_DOWNLOAD_BYTES
    except (TypeError, ValueError):
        return _error("max_bytes must be a whole number of bytes, or 0 for the "
                      f"default ceiling of {MAX_DOWNLOAD_BYTES}.")
    cap_bytes = max(1024, min(requested_cap, MAX_DOWNLOAD_BYTES))

    out_dir = os.path.abspath(os.path.expanduser(output_dir))
    os.makedirs(out_dir, exist_ok=True)

    name = (filename or "").strip()
    if not name:
        tail = url.split("?")[0].split("#")[0].rstrip("/").split("/")[-1]
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", tail) or "paper"
    if not name.lower().endswith(".pdf"):
        name += ".pdf"
    target = os.path.abspath(os.path.join(out_dir, name))
    if os.path.normcase(os.path.dirname(target)) != os.path.normcase(out_dir):
        return _error(f"filename {name!r} would escape output_dir; pass a bare "
                      "file name with no path separators")

    if os.path.isfile(target) and not force_refetch:
        existing, _ = _open_pdf(target)
        if existing is not None:
            report = {
                "status": "ALREADY_PRESENT",
                "pdf_path": target,
                "sha256": _sha256_of_file(target),
                "bytes_on_disk": os.path.getsize(target),
                "page_count": existing.page_count,
                "note": ("a valid PDF already sits at this path, so nothing was "
                         "fetched; pass force_refetch=True to replace it"),
            }
            existing.close()
            return _json(report)

    # Same paper, different filename. A verified copy recorded from this URL -- or
    # from the URL it redirected to, or carrying the same DOI or arXiv id -- is the
    # same paper, and re-fetching it merely because the output name differs is how
    # one paper becomes nine files with three hashes. Only a VERIFIED copy
    # suppresses the fetch; anything weaker falls through and says nothing.
    if not force_refetch:
        twins, twin_dirs = local_paper_matches(
            url, _library_dirs(out_dir, []), verify_hashes=True)
        twins = [t for t in twins if t.get("verification") == "VERIFIED"]
        if twins:
            twin = twins[0]
            twin.pop("keys", None)
            return _json({
                "status": "ALREADY_PRESENT_UNDER_ANOTHER_NAME",
                "requested_url": url,
                "existing_copy": twin,
                "directories_searched": twin_dirs,
                "note": ("a verified copy of this paper is already on disk under a "
                         "different name, so nothing was fetched. Cite its sha256 "
                         "rather than re-downloading it; pass force_refetch=True to "
                         "fetch it again regardless."),
            })

    # guarded_get, not requests.get: this URL comes from the model, and a fetch
    # tool is a read primitive for the whole internal network. allow_redirects
    # is handled hop by hop inside it, which is the part that matters -- a
    # public host that 302s to 169.254.169.254 defeats any single-URL check.
    # The cap is counted HERE rather than delegated to guarded_get's max_bytes, and
    # the reason is exception types. Passing max_bytes with stream=True installs
    # _size_capped, which iterates response.raw.stream directly and so bypasses the
    # wrapping requests normally does -- a peer that hangs up mid-body then surfaces
    # as urllib3 ProtocolError, which is not an IOError and would escape this function
    # as a traceback. Counting here keeps requests' own iter_content, whose failures
    # are all IOError subclasses and therefore catchable in one place below.
    response, fetch_problem = guarded_get(
        url, timeout=timeout_seconds, stream=True,
        headers={"User-Agent": USER_AGENT})
    if response is None:
        return _error(f"refused before any bytes arrived: {fetch_problem}",
                      url=url)

    content_type = response.headers.get("Content-Type", "")
    # iter_content yields DECODED bytes, so against a gzipped body the decoded length
    # legitimately exceeds Content-Length. Recorded because it decides whether the
    # declared size may be compared with what arrived at all.
    content_encoding = (response.headers.get("Content-Encoding") or "").strip()
    declared = _declared_length(response)
    temp_path = target + ".part"

    try:
        if response.status_code != 200:
            # One chunk rather than response.content: an error page is chosen by
            # the other side too, and .content would buffer the whole thing before
            # the slice kept 8 KB of it.
            body = next(response.iter_content(chunk_size=8192), b"")
            return _error(f"HTTP {response.status_code} from {response.url}",
                          content_type=content_type,
                          blocked_page=_blocked_reason(body),
                          payload_preview=_preview(body))

        # The one place a declared size is acted on, and it can only make a refusal
        # EARLIER, never later: reject a 2 GB response before pulling any of it. If
        # the header lies downward, the counted cap below still stops the transfer.
        if declared is not None and declared > cap_bytes:
            return _error(
                f"refused before reading the body: this response declares {declared} "
                f"bytes, above the {cap_bytes} byte cap",
                url=url, declared_content_length=declared, byte_cap=cap_bytes,
                note="a declared length is never the limit -- it is an early warning. "
                     "The enforced cap counts bytes that actually arrived.")

        received = 0
        cap_trip = None
        transfer_failure = None
        try:
            with open(temp_path, "wb") as sink:
                for chunk in response.iter_content(
                        chunk_size=DOWNLOAD_CHUNK_BYTES):
                    if not chunk:
                        continue
                    received += len(chunk)
                    if received > cap_bytes:
                        # Counted, never declared -- the only cap that has ever held.
                        # Stop pulling rather than write the rest to disk.
                        cap_trip = (f"response exceeded the {cap_bytes} byte cap "
                                    f"after {received} bytes")
                        break
                    sink.write(chunk)
        except IOError as exc:
            # Every requests.exceptions.* class subclasses IOError, so a peer that
            # hangs up mid-body arrives here too. That is NOT the cap tripping, and
            # the two need separate messages because they mean opposite things: one
            # says the document is absurdly large, the other says the wire failed.
            transfer_failure = f"{type(exc).__name__}: {exc}"
    finally:
        # This response is streamed, so nothing else hands the socket back: the
        # Session that owns the connection pool is unreachable from here, and
        # closing the response is what closes it. Everything below reads only
        # response.url and the headers, both of which survive a close.
        response.close()

    def reject(reason, **extra):
        """Refuse, accounting for whatever actually reached disk."""
        head = _head_of(temp_path, 8192)
        payload = json.loads(_error(
            reason, url=url, final_url=response.url,
            content_type=content_type, bytes_received=received,
            declared_content_length=declared, byte_cap=cap_bytes,
            blocked_page=_blocked_reason(head), payload_preview=_preview(head),
            **extra))
        if keep_rejected_payload and received:
            side = os.path.join(out_dir, name[:-4] + ".rejected.bin")
            os.replace(temp_path, side)
            payload["kept_payload"] = side
        else:
            stuck = _discard(temp_path)
            if stuck:
                # Say it rather than let the payload imply a clean-up that did not
                # happen. The refusal is still the correct verdict -- the body really
                # did breach the cap -- but the caller now knows a partial file is
                # sitting in out_dir and can delete it, instead of discovering it as
                # unattributable debris weeks later.
                payload["leftover_temp_file"] = temp_path
                payload["cleanup_problem"] = stuck
                payload["cleanup_note"] = (
                    "the partial download could not be deleted, so %s exists and is "
                    "NOT a usable document. Delete it. This is reported because a "
                    "refusal that silently leaves a file behind is indistinguishable "
                    "from one that cleaned up." % temp_path)
        return json.dumps(payload, indent=2)

    if cap_trip:
        return reject(cap_trip + ", which is not a normal paper-sized download")
    if transfer_failure:
        return reject(f"the transfer failed part-way: {transfer_failure}",
                      note="a body that never finished arriving is never promoted "
                           "to a .pdf, however plausible its header looks")
    if not received:
        return reject("server returned HTTP 200 with an empty body")

    # Every remaining check reads a bounded slice off the disk rather than a copy of
    # the document. A PDF keeps its cross reference table and its %%EOF trailer at
    # the END, which is why the tail is sought rather than assumed reachable from the
    # front -- and why a PDF cannot be validated from a forward-only stream.
    head = _head_of(temp_path, 8192)
    if _looks_like_html(head):
        return reject("payload is HTML, not a PDF. This is usually a publisher "
                      "landing page, a paywall, or a bot check rather than the "
                      "article itself")
    if not head.startswith(PDF_MAGIC):
        return reject("payload does not begin with the %PDF- magic bytes")
    if not _tail_of(temp_path, PDF_TAIL_BYTES).rstrip().endswith(b"%%EOF"):
        return reject("payload has PDF headers but no %%EOF trailer, so it is "
                      "truncated mid-file",
                      note="a truncated PDF often still opens and silently "
                           "reports fewer pages than the real document")
    # A short body under an honest declaration is a truncated transfer that passes
    # every check above: a cut-off PDF still starts with %PDF- and can still parse.
    # Only comparable when nothing was decoded en route -- a gzipped body arrives
    # longer than its Content-Length, and calling that truncation would be wrong.
    if (declared is not None and not content_encoding
            and received != declared):
        return reject(f"the response declared {declared} bytes but {received} "
                      "arrived, so the transfer is incomplete")

    doc, problem = _open_pdf(temp_path)
    if doc is None:
        os.remove(temp_path)
        return reject(f"bytes claim to be a PDF but cannot be parsed: {problem}")

    page_count = doc.page_count
    metadata = dict(doc.metadata or {})
    doc.close()

    os.replace(temp_path, target)
    digest = _sha256_of_file(target)
    provenance = {
        "source_url": url,
        "final_url": response.url,
        "sha256": digest,
        "bytes": os.path.getsize(target),
        "page_count": page_count,
        "content_type": content_type,
        "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pdf_metadata": {key: metadata.get(key)
                         for key in ("title", "author", "producer",
                                     "creationDate", "modDate")},
    }
    provenance_path = os.path.join(
        out_dir, os.path.splitext(name)[0] + ".provenance.json")
    with open(provenance_path, "w", encoding="utf-8") as handle:
        json.dump(provenance, handle, indent=2, ensure_ascii=False)

    warnings = []
    if not metadata.get("title"):
        warnings.append("the PDF declares no title; do not infer one from the "
                        "filename")
    if page_count == 0:
        warnings.append("PyMuPDF reports zero pages")
    if os.path.getsize(target) < 8192:
        warnings.append("under 8 KB, which is unusually small for a paper")

    return _json({
        "status": "SUCCESS",
        "pdf_path": target,
        "sha256": digest,
        "bytes_on_disk": os.path.getsize(target),
        "bytes_received": received,
        "declared_content_length": declared,
        "content_encoding": content_encoding or None,
        "byte_cap": cap_bytes,
        "page_count": page_count,
        "declared_title": metadata.get("title"),
        "provenance_path": provenance_path,
        "warnings": warnings,
    })


def _union_area(rects) -> float:
    """Exact union area of axis-aligned rects by x-sweep. Counts are small."""
    rects = [r for r in rects if r is not None and not r.is_empty]
    if not rects:
        return 0.0
    edges = sorted({r.x0 for r in rects} | {r.x1 for r in rects})
    total = 0.0
    for left, right in zip(edges, edges[1:]):
        if right <= left:
            continue
        bands = [r for r in rects if r.x0 <= left and r.x1 >= right]
        if not bands:
            continue
        merged = []
        for start, end in sorted((r.y0, r.y1) for r in bands):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        total += (right - left) * sum(end - start for start, end in merged)
    return total


@mcp.tool()
def audit_pdf_extractability(pdf_path: str, max_pages_reported: int = 40) -> str:
    """
    Report whether a PDF's text can actually be extracted, before you trust it.

    Per page: extractable character count, text block count, image count, the
    fraction of the page area those images cover, the embedded fonts, and how
    many characters arrived as replacement or private-use codepoints (the
    signature of a font whose glyphs carry no Unicode mapping).

    verdict is EXTRACTABLE, PARTIAL, IMAGE_ONLY (a scan: it needs OCR, which
    this server does not do), ENCRYPTED, or CORRUPT. blocking_issues lists
    everything that makes the document unsafe to build on. A scanned PDF is not
    a success here -- that distinction is the entire reason this tool exists.
    """
    expanded = os.path.abspath(os.path.expanduser(pdf_path))
    doc, problem = _open_pdf(expanded)
    if doc is None:
        verdict = "ENCRYPTED" if "encrypted" in (problem or "") else "CORRUPT"
        return _json({"status": "AUDIT_FAILED", "verdict": verdict,
                      "pdf_path": expanded, "blocking_issues": [problem]})

    max_pages_reported = max(1, min(int(max_pages_reported), 400))
    pages = []
    total_chars = 0
    total_damaged = 0
    fonts = set()
    image_only_pages = []
    blank_pages = []

    for index in range(doc.page_count):
        page = doc[index]
        text = page.get_text("text") or ""
        blocks = [b for b in page.get_text("blocks") if b[6] == 0]
        infos = page.get_image_info() or []
        rect = page.rect
        page_area = max(1.0, rect.width * rect.height)
        coverage = _union_area([pymupdf.Rect(i["bbox"]) for i in infos
                                if i.get("bbox")]) / page_area
        damaged = sum(1 for ch in text if _is_damaged_char(ch))
        for entry in page.get_fonts() or []:
            if len(entry) > 3 and entry[3]:
                fonts.add(str(entry[3]))

        stripped = text.strip()
        if len(stripped) < 40 and coverage > 0.35:
            kind = "image_only"
            image_only_pages.append(index + 1)
        elif len(stripped) < 40:
            kind = "blank"
            blank_pages.append(index + 1)
        else:
            kind = "text"

        total_chars += len(stripped)
        total_damaged += damaged
        pages.append({
            "page": index + 1,
            "kind": kind,
            "character_count": len(stripped),
            "text_block_count": len(blocks),
            "image_count": len(infos),
            "image_area_fraction": round(coverage, 4),
            "damaged_characters": damaged,
        })

    doc.close()

    page_count = len(pages)
    text_pages = sum(1 for p in pages if p["kind"] == "text")
    damaged_ratio = (total_damaged / total_chars) if total_chars else 0.0
    mean_chars = (total_chars / page_count) if page_count else 0.0

    blocking = []
    if page_count == 0:
        blocking.append("the document reports no pages, so it is either empty "
                        "or truncated before any page object")
    if page_count and text_pages == 0:
        if image_only_pages:
            blocking.append("no page carries an extractable text layer and every "
                            "page is dominated by an image, so this is a scan "
                            "and needs OCR")
        else:
            blocking.append("no page carries an extractable text layer and no "
                            "page holds a substantial image either, so there is "
                            "nothing in here to read")
    elif page_count and text_pages < page_count:
        blocking.append(f"{page_count - text_pages} of {page_count} pages have "
                        "no usable text layer")
    if total_chars and damaged_ratio > 0.02:
        blocking.append(f"{damaged_ratio:.1%} of extracted characters are "
                        "replacement or private-use codepoints, so the embedded "
                        "fonts do not map to Unicode and the text is corrupted "
                        "even though it is non-empty")
    if page_count and text_pages and mean_chars < 200:
        blocking.append(f"only {mean_chars:.0f} characters per page on average, "
                        "well below the 1500-4000 a real text-based paper runs")

    if page_count == 0:
        verdict = "CORRUPT"
    elif blocking:
        verdict = ("IMAGE_ONLY" if image_only_pages and text_pages == 0
                   else "PARTIAL")
    else:
        verdict = "EXTRACTABLE"

    reported = pages[:max_pages_reported]
    return _json({
        "status": "SUCCESS",
        "verdict": verdict,
        "pdf_path": expanded,
        "sha256": _sha256_of_file(expanded),
        "bytes": os.path.getsize(expanded),
        "page_count": page_count,
        "pages_with_text_layer": text_pages,
        "total_extractable_characters": total_chars,
        "mean_characters_per_page": round(mean_chars, 1),
        "damaged_character_ratio": round(damaged_ratio, 5),
        "image_only_pages": image_only_pages,
        "blank_pages": blank_pages,
        "embedded_fonts": sorted(fonts)[:40],
        "ocr_needed": bool(image_only_pages),
        "blocking_issues": blocking,
        "pages": reported,
        "pages_omitted_from_report": max(0, page_count - len(reported)),
    })


def _order_blocks_for_reading(blocks, content_width):
    """Return (blocks in reading order, columns detected).

    get_text("blocks", sort=True) orders by vertical position, which interleaves
    the two columns of a paper line by line. Here a full-width block ends a band,
    and inside a band blocks are grouped by x-overlap and emitted column by
    column, top to bottom -- the order a person actually reads in.

    Only a full-width block breaks a band. Breaking on vertical non-overlap
    instead is the tempting version and it is wrong: two columns of a paper are
    separate flows that a reader finishes one at a time, so aligned paragraphs
    would come out L1 R1 L2 R2 rather than L1 L2 R1 R2.

    Known limit: a block that straddles the gutter without reaching the
    full-width threshold joins whichever column it overlaps, and a full-width
    block sitting mid-column is placed by its own vertical position rather than
    woven between the columns. columns_detected is reported so both stay visible.
    """
    if not blocks:
        return [], 1

    full_threshold = 0.72 * max(1.0, content_width)
    bands, current = [], []
    for block in sorted(blocks, key=lambda b: (b["bbox"][1], b["bbox"][0])):
        width = block["bbox"][2] - block["bbox"][0]
        if width >= full_threshold:
            if current:
                bands.append(current)
                current = []
            bands.append([block])
            continue
        current.append(block)
    if current:
        bands.append(current)

    ordered, columns_seen = [], 1
    for band in bands:
        groups = []
        for block in sorted(band, key=lambda b: b["bbox"][0]):
            for group in groups:
                # Plain interval overlap: two real columns never touch, so no
                # fudge factor is needed and none can bridge a narrow gutter.
                if block["bbox"][0] <= group["right"] + 2.0:
                    group["items"].append(block)
                    group["right"] = max(group["right"], block["bbox"][2])
                    break
            else:
                groups.append({"right": block["bbox"][2], "items": [block]})
        if len(groups) >= 2:
            columns_seen = max(columns_seen, len(groups))
        for group in groups:
            ordered.extend(sorted(group["items"], key=lambda b: b["bbox"][1]))
    return ordered, columns_seen


def _normalise_for_matching(text: str) -> str:
    return re.sub(r"\d+", "#", re.sub(r"\s+", " ", text)).strip().lower()


def _find_running_furniture(pages, page_count):
    """Locate running heads and feet: the same text near an edge on most pages.

    Returns a set of (page_index, block_index). Only blocks sitting in the top or
    bottom 12% of the page qualify, so a repeated sentence in the body is never
    mistaken for furniture and quietly deleted.
    """
    if page_count < 3:
        return set()
    sightings = {}
    for page_index, blocks in enumerate(pages):
        for block_index, block in enumerate(blocks):
            text = block["text"].strip()
            if not text or len(text) > 90:
                continue
            key = _normalise_for_matching(text)
            if not key:
                continue
            near_edge = block["relative_centre_y"] < 0.12 or block["relative_centre_y"] > 0.88
            sightings.setdefault(key, {"pages": set(), "near_edge": near_edge})
            sightings[key]["pages"].add(page_index)
            sightings[key]["near_edge"] = (sightings[key]["near_edge"]
                                           or near_edge)

    threshold = max(3, int(0.4 * page_count))
    repeated = {key for key, info in sightings.items()
                if len(info["pages"]) >= threshold and info["near_edge"]}

    doomed = set()
    for page_index, blocks in enumerate(pages):
        for block_index, block in enumerate(blocks):
            if _normalise_for_matching(block["text"]) in repeated:
                doomed.add((page_index, block_index))
    return doomed


# A hyphen sitting at the end of a line is ambiguous. "com-\nplete" is the word
# "complete" broken by the typesetter and must lose its hyphen; "self-\n
# supervised" is the compound "self-supervised" broken at its own hyphen and
# must keep it. No dictionary is available here, so this short list of prefixes
# that carry their hyphen into the next line decides, and every join is reported
# so a hyphen-heavy paper gets spot-checked rather than trusted.
HYPHEN_RETAINING_PREFIXES = frozenset((
    "self", "non", "anti", "meta", "ultra", "semi", "quasi", "inter", "intra",
    "extra", "infra", "multi", "macro", "micro", "counter", "cross", "sub",
    "pre", "post", "co", "all", "ex", "vice", "electro", "thermo", "hydro",
    "de", "dis", "mis", "over", "under", "out", "up", "down", "well",
))


def _dehyphenate(text: str):
    """Join words a line wrap split with a hyphen. Returns (text, joins).

    Each join is a dict recording the resulting word and whether the hyphen was
    kept, because the two cases differ by exactly one character and getting it
    wrong silently changes the word. The count alone is not enough to audit.
    """
    joins = []

    def replace(match):
        head, tail = match.group(1), match.group(2)
        keep = head.lower() in HYPHEN_RETAINING_PREFIXES
        joins.append({"joined": head + ("-" if keep else "") + tail,
                      "kept_hyphen": keep})
        return head + ("-" if keep else "") + tail

    joined = re.sub(r"([A-Za-z]+)-\n([a-z]+)", replace, text)
    return joined, joins


def _dense_length(text: str) -> int:
    """Character count ignoring whitespace, for exact loss accounting."""
    return len(re.sub(r"\s+", "", text))


@mcp.tool()
def extract_paper_text_anchored(pdf_path: str,
                                output_dir: str = "",
                                page_start: int = 1, page_end: int = 0,
                                drop_running_furniture: bool = True,
                                dehyphenate: bool = True) -> str:
    """
    Extract PDF text in true reading order with a page+bbox anchor per block.

    Every block keeps an anchor like [[p3:b7]] plus its bounding box, so any
    claim drawn from it can be traced to the exact spot in the source -- the
    property that makes cross-paper reconciliation checkable later. Blocks are
    ordered column by column, which is what fixes two-column layout.

    Writes <name>_anchored.json (machine-readable blocks) and <name>_reading.md
    (the same text with anchors inline). The result carries an exact character
    accounting identity -- characters_in equals characters_out plus dropped plus
    hyphens removed -- so silent text loss fails the check instead of hiding.

    output_dir empty (the default) uses tool_outputs.processed_research from
    mcp_config.json when set, else ./processed_research.
    """
    output_dir = _configured_output("processed_research", output_dir,
                                    DEFAULT_PROCESSED)
    expanded = os.path.abspath(os.path.expanduser(pdf_path))
    doc, problem = _open_pdf(expanded)
    if doc is None:
        return _error(problem, pdf_path=expanded)

    page_count = doc.page_count
    first, last, problem = _page_range(doc, page_start, page_end)
    if problem:
        doc.close()
        return _error(problem, pdf_path=expanded, page_count=page_count)

    raw_pages = []
    for index in range(first, last + 1):
        page = doc[index]
        rect = page.rect
        height = max(1.0, rect.height)
        blocks = []
        for item in page.get_text("blocks"):
            if item[6] != 0:
                continue
            text = item[4] or ""
            if not text.strip():
                continue
            y0, y1 = item[1], item[3]
            blocks.append({
                "bbox": [round(item[0], 2), round(y0, 2),
                         round(item[2], 2), round(y1, 2)],
                "text": text,
                "relative_centre_y": ((y0 + y1) / 2.0) / height,
            })
        # get_text("blocks") does not reliably surface image blocks, so the
        # image count comes from the page's own image list. Guessing from the
        # absence of text would call a blank page a scan.
        try:
            image_count = len(page.get_image_info())
        except Exception:
            # None, not 0. Zero is a claim that the page has no images, and the
            # comment above this block exists precisely because mistaking an
            # unknown for a zero makes a real figure look like a blank page.
            # Unknown has to stay distinguishable from empty.
            image_count = None
        raw_pages.append({"page_index": index, "blocks": blocks,
                          "image_count": image_count,
                          "width": rect.width})
    doc.close()

    examined_characters = sum(_dense_length(block["text"])
                              for page in raw_pages for block in page["blocks"])
    if raw_pages and examined_characters == 0:
        # A bare SUCCESS carrying zero blocks is indistinguishable, to anything
        # downstream, from a page range that genuinely held nothing. Say which of
        # the two it is, because the remedy -- OCR, or a different page range --
        # is not something the caller can infer from an empty list.
        pages_with_images = [page["page_index"] + 1 for page in raw_pages
                             if page["image_count"]]
        looks_like_a_scan = len(pages_with_images) == len(raw_pages)
        return _json({
            "status": "NO_TEXT_LAYER",
            "source_pdf": expanded,
            "pages_processed": len(raw_pages),
            "page_range": [first + 1, last + 1],
            "pages_with_image_blocks": pages_with_images,
            "looks_like_a_scan": looks_like_a_scan,
            "blocks_emitted": 0,
            "blocking_issues": [
                ("every examined page is an image with no text layer, so this is "
                 "a scan and needs OCR before any text tool can read it")
                if looks_like_a_scan else
                ("no page in this range carries a text layer and not every page "
                 "is an image, so the range is blank or the text is drawn rather "
                 "than typeset")],
            "next_step": ("run audit_pdf_extractability on this file for the "
                          "full diagnosis; if it reports IMAGE_ONLY, no text "
                          "extraction tool here will succeed on it"),
        })

    furniture = set()
    if drop_running_furniture:
        # Threshold is against the pages actually examined, not the whole
        # document: extracting pages 5-8 of a 30-page paper must still be able
        # to recognise the running head.
        furniture = _find_running_furniture([p["blocks"] for p in raw_pages],
                                            len(raw_pages))

    out_blocks, pages_meta = [], []
    dense_in = dense_out = dense_dropped = 0
    dropped_blocks = max_columns = 0
    hyphen_log = []

    for position, page in enumerate(raw_pages):
        page_number = page["page_index"] + 1
        blocks = page["blocks"]
        dense_in += sum(_dense_length(b["text"]) for b in blocks)

        kept = []
        for block_index, block in enumerate(blocks):
            if (position, block_index) in furniture:
                dense_dropped += _dense_length(block["text"])
                dropped_blocks += 1
                continue
            kept.append(block)

        ordered, columns = _order_blocks_for_reading(kept, page["width"])
        max_columns = max(max_columns, columns)

        block_number = 0
        for block in ordered:
            text = block["text"]
            if dehyphenate:
                text, joins = _dehyphenate(text)
                hyphen_log.extend(joins)
            text = re.sub(r"[ \t]+\n", "\n", text)
            text = re.sub(r"\n{3,}", "\n\n", text).strip()

            if not text or re.fullmatch(r"\d{1,4}", text):
                dense_dropped += _dense_length(block["text"])
                dropped_blocks += 1
                continue

            block_number += 1
            one_line = "\n" not in text
            heading = bool(one_line and (
                re.match(r"^(?:\d+(?:\.\d+)*|[IVXLCDM]+)\.?\s+\S", text)
                or (text.isupper() and len(text) <= 80)))
            dense_out += _dense_length(text)
            out_blocks.append({
                "anchor": f"[[p{page_number}:b{block_number}]]",
                "page": page_number,
                "block": block_number,
                "bbox": block["bbox"],
                "kind": "heading" if heading else "body",
                "text": text,
            })
        pages_meta.append({"page": page_number, "columns_detected": columns,
                           "blocks_emitted": block_number})

    base = os.path.splitext(os.path.basename(expanded))[0]
    out_dir = os.path.abspath(os.path.expanduser(output_dir))
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, base + "_anchored.json")
    markdown_path = os.path.join(out_dir, base + "_reading.md")

    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump({"source_pdf": expanded,
                   "source_sha256": _sha256_of_file(expanded),
                   "page_range": [first + 1, last + 1],
                   "document_page_count": page_count,
                   "blocks": out_blocks},
                  handle, indent=2, ensure_ascii=False)

    lines, current_page = [], None
    for block in out_blocks:
        if block["page"] != current_page:
            current_page = block["page"]
            lines.append(f"\n## Page {current_page}\n")
        if block["kind"] == "heading":
            lines.append(f"### {block['text']}  `{block['anchor']}`\n")
        else:
            body = re.sub(r"\s*\n\s*", " ", block["text"])
            lines.append(f"{body}  `{block['anchor']}`\n")
    with open(markdown_path, "w", encoding="utf-8") as handle:
        handle.write(f"# {base}\n" + "\n".join(lines))

    # Exact identity: every non-whitespace character that came in must either be
    # in the output, be in a block that was deliberately dropped, or be a hyphen
    # that de-hyphenation removed. Anything else is unexplained text loss. The
    # newline a join deletes is whitespace, so it is already outside the count.
    hyphens_removed = sum(1 for join in hyphen_log if not join["kept_hyphen"])
    explained = dense_out + dense_dropped + hyphens_removed
    unexplained = dense_in - explained

    warnings = []
    if not out_blocks:
        warnings.append("no text blocks were emitted for this page range")
    if unexplained:
        warnings.append(f"{unexplained} non-whitespace characters are neither in "
                        "the output nor in a dropped block, so the extractor "
                        "lost text it cannot account for")
    if dense_dropped and dense_dropped > 0.05 * max(1, dense_in):
        warnings.append(f"{dense_dropped} characters were dropped as running "
                        "furniture or bare page numbers; check that was "
                        "furniture and not body text")
    if max_columns > 2:
        warnings.append(f"{max_columns} columns detected on at least one page; "
                        "verify the split is real and not a figure caption "
                        "creating a phantom gutter")
    if len(hyphen_log) > 40:
        warnings.append(f"{len(hyphen_log)} words were rejoined across line "
                        "breaks; the line-break hyphen is ambiguous and only a "
                        "short prefix list decides whether to keep it, so "
                        "spot-check hyphen_join_examples")

    return _json({
        "status": "SUCCESS",
        "anchored_json_path": json_path,
        "reading_markdown_path": markdown_path,
        "source_pdf": expanded,
        "pages_processed": len(raw_pages),
        "blocks_emitted": len(out_blocks),
        "headings_detected": sum(1 for b in out_blocks if b["kind"] == "heading"),
        "max_columns_detected": max_columns,
        "characters_in_non_whitespace": dense_in,
        "characters_out_non_whitespace": dense_out,
        "characters_dropped_non_whitespace": dense_dropped,
        "hyphens_joined": len(hyphen_log),
        "hyphens_removed": hyphens_removed,
        "hyphens_kept": len(hyphen_log) - hyphens_removed,
        "hyphen_join_examples": [join["joined"] for join in hyphen_log[:15]],
        "accounting_exact": unexplained == 0,
        "unaccounted_characters": unexplained,
        "dropped_block_count": dropped_blocks,
        "pages": pages_meta[:60],
        "warnings": warnings,
    })


CAPTION_RE = re.compile(
    r"^\s*(Table|Tab\.|Fig\.?|Figure|Listing|Algorithm|Box)\s*"
    r"([A-Z]?[0-9]+)\s*[.:)]?\s*(.*)", re.IGNORECASE | re.DOTALL)


def _find_caption(page, rect, want_label=None):
    """Nearest 'Table 2' / 'Figure 3' block that horizontally overlaps rect.

    Prefers a caption below the object, which is where papers put them, and
    penalises one above. Requiring horizontal overlap stops a caption from the
    other column being attached to the wrong object.
    """
    best = None
    for item in page.get_text("blocks"):
        if item[6] != 0:
            continue
        text = (item[4] or "").strip()
        match = CAPTION_RE.match(text)
        if not match:
            continue
        label = f"{match.group(1).strip()} {match.group(2)}"
        if want_label and want_label.lower() not in label.lower():
            continue
        try:
            box = pymupdf.Rect(item[:4])
        except Exception:
            # Intentional: this item is one drawing among many on the page, and a
            # malformed bounding box on one of them says nothing about the rest.
            continue
        if min(box.x1, rect.x1) - max(box.x0, rect.x0) <= 0:
            continue
        if box.y0 >= rect.y1 - 2:
            distance, side = box.y0 - rect.y1, "below"
        elif box.y1 <= rect.y0 + 2:
            distance, side = rect.y0 - box.y1, "above"
        else:
            distance, side = 0.0, "overlapping"
        score = distance + (0.0 if side == "below" else 25.0)
        if best is None or score < best[0]:
            best = (score, text, side, label)
    if best is None:
        return None
    return {"text": re.sub(r"\s+", " ", best[1])[:600],
            "side": best[2], "label": best[3], "distance": round(distance, 1)}


def _merge_rects(rects, gap: float = 4.0):
    """Union rects that touch or nearly touch, until nothing more merges.

    A figure drawn as forty separate paths must come back as one figure, and two
    plots side by side must stay two. The gap is deliberately small so the gutter
    between plots survives; the caller flags any result that swallows the page.
    """
    pending = [pymupdf.Rect(r) for r in rects if r and not r.is_empty]
    while True:
        merged_any = False
        outcome = []
        while pending:
            current = pending.pop()
            for index, other in enumerate(pending):
                grown = pymupdf.Rect(current.x0 - gap, current.y0 - gap,
                                     current.x1 + gap, current.y1 + gap)
                if grown.intersects(other):
                    current.include_rect(other)
                    pending.pop(index)
                    merged_any = True
                    break
            outcome.append(current)
        pending = outcome
        if not merged_any:
            return pending


@mcp.tool()
def extract_paper_figures(pdf_path: str,
                          output_dir: str = "",
                          page_number: int = 0, zoom: float = 2.0,
                          min_cluster_area: int = 1200,
                          link_captions: bool = True) -> str:
    """
    Render each figure on a page as its own PNG, with its caption attached.

    page_number=0 sweeps the whole document. Raster images and vector drawings
    are clustered into separate figures, so three plots on one page come out as
    three PNGs rather than one picture of the whole page -- which is what a
    union-of-all-drawings approach produces. Each crop is then grown to absorb
    the short text blocks sitting on it, keeping axis labels and tick numbers
    inside the image instead of cutting them off.

    Every figure reports its source (raster, vector or mixed), bbox, area, the
    caption found near it and a confidence in that match. A crop covering most
    of the page is flagged as a probable full-page scan, not a figure.

    output_dir empty (the default) uses tool_outputs.extracted_figures from
    mcp_config.json when set, else ./extracted_figures.
    """
    output_dir = _configured_output("extracted_figures", output_dir,
                                    DEFAULT_FIGURES)
    expanded = os.path.abspath(os.path.expanduser(pdf_path))
    doc, problem = _open_pdf(expanded)
    if doc is None:
        return _error(problem, pdf_path=expanded)

    zoom = max(0.5, min(float(zoom), 8.0))
    if page_number:
        first, last, problem = _page_range(doc, page_number, page_number)
        if problem:
            # Read page_count before closing: a closed pymupdf document raises
            # ValueError('document closed') on the attribute, which turned every
            # out-of-range page number into a crash inside the error handler
            # instead of the intended error payload.
            page_count = doc.page_count
            doc.close()
            return _error(problem, pdf_path=expanded, page_count=page_count)
    else:
        first, last = 0, doc.page_count - 1

    base = os.path.splitext(os.path.basename(expanded))[0]
    out_dir = os.path.abspath(os.path.expanduser(output_dir))
    os.makedirs(out_dir, exist_ok=True)

    figures, warnings = [], []
    for index in range(first, last + 1):
        page = doc[index]
        page_rect = page.rect
        page_area = max(1.0, page_rect.get_area())

        raster_rects = []
        for info in page.get_image_info() or []:
            bbox = info.get("bbox")
            if bbox:
                raster_rects.append(pymupdf.Rect(bbox))
        vector_rects = []
        try:
            vector_rects = [pymupdf.Rect(r) for r in page.cluster_drawings()
                            or []]
        except Exception as exc:
            warnings.append(f"page {index + 1}: vector clustering raised "
                            f"{type(exc).__name__}: {exc}; line art on that page "
                            f"may be missing from the results")

        if not raster_rects and not vector_rects:
            continue

        table_rects = []
        try:
            for located in page.find_tables().tables or []:
                table_rects.append(pymupdf.Rect(located.bbox))
        except Exception:
            # Intentional: a page whose table structure cannot be resolved still
            # has figures worth locating; the tables simply are not excluded.
            pass

        clusters = _merge_rects(raster_rects + vector_rects)
        clusters = [cluster for cluster in clusters
                    if cluster.get_area() >= int(min_cluster_area)]
        # A ruled table is vector geometry too. Without this filter every results
        # table in the paper comes back as a "figure" with no caption.
        clusters = [cluster for cluster in clusters
                    if not any(rect.contains(pymupdf.Point(
                        (cluster.x0 + cluster.x1) / 2,
                        (cluster.y0 + cluster.y1) / 2))
                               for rect in table_rects)]
        clusters.sort(key=lambda c: (c.y0, c.x0))

        for position, cluster in enumerate(clusters, 1):
            origin = pymupdf.Rect(cluster)
            # Grow the crop to take in label-sized text that overlaps it. Only
            # short blocks qualify, so a body paragraph cannot drag a crop into
            # swallowing half the page.
            grown = pymupdf.Rect(cluster.x0 - 14, cluster.y0 - 14,
                                 cluster.x1 + 14, cluster.y1 + 14)
            for item in page.get_text("blocks"):
                if item[6] != 0:
                    continue
                box = pymupdf.Rect(item[:4])
                if box.is_empty or box.get_area() > 0.12 * page_area:
                    continue
                # Never swallow the caption: absorbing it makes the crop taller
                # than the figure and turns a clean "below" match into a
                # self-overlapping one.
                if CAPTION_RE.match((item[4] or "").strip()):
                    continue
                centre = pymupdf.Point((box.x0 + box.x1) / 2,
                                       (box.y0 + box.y1) / 2)
                if grown.contains(centre):
                    cluster.include_rect(box)
            cluster.intersect(page_rect)
            if cluster.is_empty:
                continue

            touches_raster = any(r.intersects(origin) for r in raster_rects)
            touches_vector = any(r.intersects(origin) for r in vector_rects)
            kind = ("mixed" if touches_raster and touches_vector
                    else "raster" if touches_raster else "vector")

            caption = (_find_caption(page, cluster, "fig")
                       if link_captions else None)
            confidence = "none"
            if caption:
                if caption["side"] == "below" and caption["distance"] <= 40:
                    confidence = "high"
                elif caption["distance"] <= 120:
                    confidence = "medium"
                else:
                    confidence = "low"

            out_path = os.path.join(
                out_dir, f"{base}_pg{index + 1}_fig{position}.png")
            try:
                page.get_pixmap(clip=cluster,
                                matrix=pymupdf.Matrix(zoom, zoom)).save(out_path)
            except Exception as exc:
                warnings.append(f"page {index + 1} figure {position}: render "
                                f"failed ({type(exc).__name__}: {exc})")
                continue

            fraction = cluster.get_area() / page_area
            flags = []
            if fraction > 0.8:
                flags.append(f"crop covers {fraction:.0%} of the page, which is "
                             "usually a scanned page rather than a figure")
            if caption is None:
                flags.append("no 'Figure N' caption near this crop; it may be a "
                             "decorative rule, a header logo, or a figure whose "
                             "caption is itself an image")

            figures.append({
                "page": index + 1,
                "figure_on_page": position,
                "png_path": out_path,
                "bbox": [round(v, 2) for v in cluster],
                "source": kind,
                "page_area_fraction": round(fraction, 4),
                "caption": caption,
                "caption_confidence": confidence,
                "flags": flags,
            })
    doc.close()

    if not figures:
        warnings.append("no raster image and no vector drawing above the size "
                        "floor was found in this range")

    return _json({
        "status": "SUCCESS",
        "source_pdf": expanded,
        "figure_count": len(figures),
        "output_dir": out_dir,
        "zoom": zoom,
        "pages_searched": last - first + 1,
        "figures": figures[:120],
        "figures_omitted": max(0, len(figures) - 120),
        "warnings": warnings,
    })


def _numeric_profile(cells):
    """Per-column numeric share, so a mangled results column is visible.

    A header row is excluded when it holds no numbers at all, because otherwise
    every well-formed table reports that its own column names are contaminating
    numeric columns, and the real warnings get drowned out.
    """
    if not cells:
        return []
    body = cells
    if len(cells) > 1 and not any(_as_float(cell) is not None
                                  for cell in cells[0]):
        body = cells[1:]
        offset = 1
    else:
        offset = 0

    width = max(len(row) for row in cells)
    profile = []
    for column in range(width):
        numeric, non_numeric = 0, []
        for row in body:
            raw = row[column] if column < len(row) else None
            if raw is None or not str(raw).strip():
                continue
            if _as_float(raw) is not None:
                numeric += 1
            elif len(non_numeric) < 5:
                non_numeric.append(str(raw)[:24])
        profile.append({"column": column + offset, "numeric_cells": numeric,
                        "non_numeric_examples": non_numeric})
    return profile


def _as_float(raw):
    """Parse a table cell as a number, tolerating the usual decorations."""
    if raw is None:
        return None
    token = str(raw).strip().replace(",", "").replace("%", "")
    token = token.strip("*+^{}$ ")
    if not token:
        return None
    try:
        return float(token)
    except ValueError:
        return None



@mcp.tool()
def extract_paper_tables(pdf_path: str, output_dir: str = "",
                         page_start: int = 1, page_end: int = 0,
                         min_rows: int = 2, min_columns: int = 2,
                         write_csv: bool = True) -> str:
    """
    Pull result tables out of a PDF as structured cells, with defect flags.

    Results tables hold the numbers you have to reproduce and are the easiest
    thing to mangle when a PDF is flattened into prose. Each table comes back
    with its page, bounding box, row and column counts, the cell grid, the
    nearest caption, and flags for ragged rows, empty or merged cells, and
    columns that look numeric but contain non-numerics.

    Writes one CSV per table when write_csv=True. Zero tables is reported as
    table_count 0 with the reason, never as a quiet empty success.

    output_dir empty (the default) uses tool_outputs.extracted_tables from
    mcp_config.json when set, else ./extracted_tables.
    """
    output_dir = _configured_output("extracted_tables", output_dir,
                                    DEFAULT_TABLES)
    expanded = os.path.abspath(os.path.expanduser(pdf_path))
    doc, problem = _open_pdf(expanded)
    if doc is None:
        return _error(problem, pdf_path=expanded)
    first, last, problem = _page_range(doc, page_start, page_end)
    if problem:
        doc.close()
        return _error(problem, pdf_path=expanded)

    base = os.path.splitext(os.path.basename(expanded))[0]
    out_dir = os.path.abspath(os.path.expanduser(output_dir))
    os.makedirs(out_dir, exist_ok=True)

    tables_out, warnings = [], []
    skipped_small = 0
    for index in range(first, last + 1):
        page = doc[index]
        try:
            found = list(page.find_tables().tables or [])
        except Exception as exc:
            warnings.append(f"page {index + 1}: table detection raised "
                            f"{type(exc).__name__}: {exc}")
            continue

        for position, table in enumerate(found, 1):
            try:
                cells = table.extract()
            except Exception as exc:
                warnings.append(f"page {index + 1} table {position}: cell "
                                f"extraction raised {type(exc).__name__}: {exc}")
                continue
            rows = len(cells)
            columns = max((len(row) for row in cells), default=0)
            if rows < int(min_rows) or columns < int(min_columns):
                skipped_small += 1
                continue

            rect = pymupdf.Rect(table.bbox)
            flags = []
            widths = sorted({len(row) for row in cells})
            if len(widths) > 1:
                flags.append(f"ragged rows, widths seen: {widths}")
            empties = sum(1 for row in cells for cell in row
                          if cell is None or not str(cell).strip())
            if empties:
                flags.append(f"{empties} empty or merged cells")
            for entry in _numeric_profile(cells):
                if entry["numeric_cells"] >= 2 and entry["non_numeric_examples"]:
                    flags.append(
                        f"column {entry['column']} is mostly numeric but holds "
                        f"{entry['non_numeric_examples']}")

            csv_path = None
            if write_csv:
                csv_path = os.path.join(
                    out_dir, f"{base}_p{index + 1}_t{position}.csv")
                with open(csv_path, "w", newline="", encoding="utf-8") as fh:
                    writer = csv.writer(fh)
                    for row in cells:
                        writer.writerow(["" if cell is None else cell
                                         for cell in row])

            tables_out.append({
                "page": index + 1,
                "table_on_page": position,
                "bbox": [round(v, 2) for v in table.bbox],
                "row_count": rows,
                "column_count": columns,
                "caption": _find_caption(page, rect, "table"),
                "flags": flags,
                "csv_path": csv_path,
                "cells": cells[:60],
                "rows_omitted": max(0, rows - 60),
            })
    doc.close()

    if not tables_out:
        warnings.append(
            "no table met the minimum size on this page range. Usual causes: "
            "the paper sets tables as images, uses a borderless layout the "
            "line-based detector cannot see, or this range misses the results "
            "section")
        if skipped_small:
            warnings.append(f"{skipped_small} candidate grids were skipped for "
                            f"being smaller than {min_rows}x{min_columns}")

    return _json({
        "status": "SUCCESS",
        "source_pdf": expanded,
        "table_count": len(tables_out),
        "pages_searched": last - first + 1,
        "output_dir": out_dir if write_csv else None,
        "tables": tables_out,
        "warnings": warnings,
    })



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "paper-ingest")
if __name__ == "__main__":
    mcp.run(transport="stdio")
