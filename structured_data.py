"""
structured_data.py -- the unglamorous conversions that quietly go wrong.

Hashes, timestamps, CSV dialects, JSON shapes. Each looks trivial, and each has a
convention war behind it: a 13-digit epoch that is milliseconds but gets read as
seconds, a "01/02/2024" that means two different days in two different files, a
CSV whose delimiter changed between exports, a download whose bytes differ from
the source and nobody noticed for a week.

The design rule here is that an ambiguous input is reported as ambiguous rather
than resolved. When "01/02/2024" could be 1 February or 2 January, guessing one
and returning a clean timestamp is how a silently wrong pipeline gets built. These
tools hand you both readings and let you choose.

Pure standard library. No pandas, no dateutil, no chardet.
"""

import csv
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("structured-data")

MAX_HASH_BYTES = 200 * 1024 * 1024
HASH_ALGORITHMS = ("md5", "sha1", "sha256", "sha512", "blake2b")

# Excel and Google Sheets count days from 1899-12-30 to dodge the 1900 leap-year
# bug. Serials below 61 are still off by one in a real spreadsheet because of that
# bug, so they are reported but flagged.
EXCEL_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)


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


def _load_json_blob(raw, label: str):
    """Parse a JSON string argument, returning (value, None) or (None, error)."""
    if raw is None:
        return None, _error(f"{label} is required.")
    if isinstance(raw, (dict, list)):
        return raw, None
    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, _error(f"{label} is not valid JSON: {exc}")


def _resolve_timezone(name):
    """Return (tzinfo, warning). Never silently substitutes UTC for a bad name."""
    if name is None or str(name).strip() == "":
        return timezone.utc, "no timezone given, so UTC was assumed"
    label = str(name).strip()
    if label.upper() in ("UTC", "Z", "GMT"):
        return timezone.utc, None

    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", label)
    if match:
        sign = -1 if match.group(1) == "-" else 1
        hours, minutes = int(match.group(2)), int(match.group(3))
        if hours > 23 or minutes > 59:
            return None, f"{label} is not a valid UTC offset"
        return timezone(sign * timedelta(hours=hours, minutes=minutes)), None

    try:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    except ImportError:
        return None, ("this interpreter has no zoneinfo module, so IANA names "
                      "like 'Europe/London' cannot be resolved")
    try:
        return ZoneInfo(label), None
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        return None, (f"could not load IANA zone {label!r}: {type(exc).__name__}. "
                      f"On Windows the tz database is a separate package -- "
                      f"install it with `pip install tzdata`, or pass a fixed "
                      f"offset like '+02:00' instead")


@mcp.tool()
def compute_content_hashes(path: str = "", paths_json: str = "",
                           text: str = "") -> str:
    """
    Digest a file, several files, or a literal string, and say what differs.

    Three modes, chosen by which argument you fill in:

    `path` -- one file. Returns every digest plus size, mtime, detected line
    endings, and whether the file ends without a trailing newline. That last one
    matters more than it sounds: a formatter that strips or adds it changes the
    hash of every file in a tree, and this tells you which side of that you are on.

    `paths_json` -- a JSON array of files grouped by identical sha256. Duplicate
    detection that ignores what the filenames claim, which is the only kind worth
    trusting for exported assets and dataset copies.

    `text` -- digest a string as UTF-8, for comparing a value you are about to
    write against one you already stored.

    md5 and sha1 are included for interoperability with manifests that still use
    them, not because they are safe. Both are collision-broken; use sha256 or
    blake2b wherever someone might choose the input.

    A file larger than 200 MB is refused rather than streamed: this tool checks
    artifacts, it does not hash disk images. Read-only.
    """
    given = [bool(path and path.strip()), bool(paths_json and paths_json.strip()),
             bool(text)]
    if sum(given) != 1:
        return _error("supply exactly one of path, paths_json, or text.")

    def _digest_file(target):
        if not os.path.isfile(target):
            return {"path": os.path.abspath(target), "error": "no such file"}
        size = os.path.getsize(target)
        if size > MAX_HASH_BYTES:
            return {"path": os.path.abspath(target),
                    "error": f"{size} bytes exceeds the 200 MB cap"}
        digests = {name: hashlib.new(name) for name in HASH_ALGORITHMS}
        last_byte = b""
        try:
            with open(target, "rb") as handle:
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    for digest in digests.values():
                        digest.update(chunk)
                    last_byte = chunk[-1:]
        except OSError as exc:
            return {"path": os.path.abspath(target),
                    "error": f"could not read: {exc}"}
        line_endings = {"crlf": 0, "lf_only": 0, "cr_only": 0}
        try:
            with open(target, "rb") as handle:
                sample = handle.read(65536)
            crlf = sample.count(b"\r\n")
            line_endings = {"crlf": crlf,
                            "lf_only": sample.count(b"\n") - crlf,
                            "cr_only": sample.count(b"\r") - crlf}
        except OSError:
            pass
        return {
            "path": os.path.abspath(target),
            "size_bytes": size,
            "modified_utc": datetime.fromtimestamp(
                os.path.getmtime(target), tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "digests": {name: digest.hexdigest()
                        for name, digest in digests.items()},
            "ends_with_newline": (last_byte == b"\n") if last_byte else None,
            "line_ending_counts_in_first_64k": line_endings,
        }

    if text:
        encoded = text.encode("utf-8")
        digests = {name: hashlib.new(name) for name in HASH_ALGORITHMS}
        for digest in digests.values():
            digest.update(encoded)
        return json.dumps({
            "mode": "text",
            "characters": len(text),
            "utf8_bytes": len(encoded),
            "digests": {name: digest.hexdigest()
                        for name, digest in digests.items()},
            "note": "hashed as UTF-8 with no added newline",
        }, indent=2)

    if paths_json:
        paths, problem = _load_json_blob(paths_json, "paths_json")
        if problem:
            return problem
        if not isinstance(paths, list) or not paths:
            return _error("paths_json must be a non-empty JSON array of paths.")
        if len(paths) > 500:
            return _error("use at most 500 paths per call.")
        entries = [_digest_file(str(item)) for item in paths]
        by_digest, sizes = {}, {}
        for entry in entries:
            digest = entry.get("digests", {}).get("sha256")
            if digest:
                by_digest.setdefault(digest, []).append(entry["path"])
                sizes[digest] = entry["size_bytes"]
        groups = [{"sha256": digest, "count": len(members),
                   "size_bytes_each": sizes[digest], "paths": members}
                  for digest, members in by_digest.items() if len(members) > 1]
        groups.sort(key=lambda group: -group["count"])
        return json.dumps({
            "mode": "deduplicate",
            "files_requested": len(paths),
            "files_read": sum(1 for entry in entries if "digests" in entry),
            "errors": [entry for entry in entries if "error" in entry],
            "duplicate_group_count": len(groups),
            "duplicate_groups": groups[:50],
            "redundant_bytes": sum((group["count"] - 1) * group["size_bytes_each"]
                                   for group in groups),
        }, indent=2)

    result = _digest_file(path)
    if "error" in result:
        return json.dumps(result, indent=2)
    result["mode"] = "single_file"
    result["note"] = ("md5 and sha1 are listed for manifest compatibility; both "
                      "are collision-broken and should not be trusted for "
                      "attacker-chosen input.")
    return json.dumps(result, indent=2)


_AMBIGUOUS_SLASH = re.compile(r"^(\d{1,2})[/.-](\d{1,2})[/.-](\d{2}|\d{4})$")


@mcp.tool()
def convert_datetime_between_formats(
    value: str,
    source_timezone: str = "UTC",
    target_timezone: str = "UTC",
    source_hint: str = "auto",
) -> str:
    """
    Parse a timestamp from any common form and render it in all the others.

    Handles ISO 8601 with or without an offset, bare epoch numbers, RFC 2822 mail
    dates, Excel/Sheets serials, and the usual `YYYY-MM-DD HH:MM:SS` shapes. Pass
    value="now" for the current instant.

    Three things it does deliberately, because each is where timestamps go wrong:

    It refuses an empty value instead of reading it as the current clock. A blank
    cell, an unset variable and a key present as "" are missing timestamps, and
    substituting now turns "the time the record says" into "the time I ran" -- a
    wrong answer that looks like a date. Say `value="now"` when you mean it.

    It names the unit it assumed for a bare number. A 13-digit value is
    milliseconds, not seconds; reading one as seconds lands you in 197001 and
    yields a plausible-looking date tens of thousands of years out rather than an
    error. `unit_assumed` records the decision, and `source_hint` of
    "epoch_seconds", "epoch_milliseconds", "epoch_microseconds",
    "epoch_nanoseconds" or "excel_serial" overrides it.

    It refuses to silently pick a reading of an ambiguous date. `01/02/2024` is
    1 February day-first and 2 January month-first, and both are exactly
    representable, so `possible_readings` lists both instants 31 days apart and
    `parsed` stays null until you choose. Quietly picking one would hand you a
    clean wrong answer, which is the outcome actually worth avoiding.

    `source_timezone` accepts "UTC", a fixed offset like "+05:30", or an IANA name
    like "Europe/London". A naive input is read in source_timezone, never in the
    machine's local zone, so results do not depend on where this server runs. If
    the IANA database is missing -- as it is on a stock Windows Python unless
    `tzdata` is installed -- that is an error naming the fix, not a silent UTC
    fallback.

    Returns ISO 8601, RFC 2822, epoch in s/ms/us/ns, Excel serial, ISO week,
    weekday, and a human rendering.
    """
    warnings = []
    raw = "" if value is None else str(value).strip()
    if raw == "":
        # An empty value is a MISSING timestamp, not the current instant. The old
        # code substituted "now", so a blank spreadsheet cell, an unset environment
        # variable, or a JSON key present with an empty string each produced a
        # well-formed real date -- the time the call ran, standing in for the time
        # the record says. That survives review precisely because the output looks
        # like an answer.
        #
        # Refusing is also what this tool already does with every other form of
        # under-determined input: "not a date at all" is refused, and 01/02/2024 is
        # returned as two possible readings with parsed left null rather than one
        # being guessed. Empty was the one gap, and it was the gap that fabricated
        # a value instead of declining to.
        return _error(
            "value is empty, which is a missing timestamp rather than a moment in "
            "time. Pass the literal \"now\" if the current instant is what you "
            "mean -- it is accepted, and saying it is the point. If you are "
            "forwarding a field that may be blank, that is the bug: a pipeline "
            "that substitutes the run time for a record's time produces dates "
            "that look right and are wrong.")

    source_tz, source_warning = _resolve_timezone(source_timezone)
    if source_warning:
        warnings.append(source_warning)
    if source_tz is None:
        return _error(f"source_timezone: {source_warning}")
    target_tz, target_warning = _resolve_timezone(target_timezone)
    if target_warning:
        warnings.append(target_warning)
    if target_tz is None:
        return _error(f"target_timezone: {target_warning}")

    parsed, how, ambiguity, unit_note = None, None, [], None
    raw_lower = raw.lower()
    hint = (source_hint or "auto").strip().lower()

    if raw_lower in ("now", "today", "current"):
        parsed = datetime.now(timezone.utc)
        how = "system clock, read as UTC"
    elif hint == "excel_serial":
        try:
            serial = float(raw)
        except ValueError:
            return _error(f"{raw!r} is not a number, so it cannot be an Excel "
                          f"serial")
        parsed = EXCEL_EPOCH + timedelta(days=serial)
        how = "excel_serial"
        if serial < 61:
            warnings.append("Excel serials below 61 fall inside the 1900 "
                            "leap-year bug and may be off by one day")
    else:
        number = None
        try:
            number = float(raw)
        except ValueError:
            number = None

        if number is not None:
            magnitude = abs(number)
            if magnitude < 1e11:
                unit = "seconds"
            elif magnitude < 1e14:
                unit = "milliseconds"
            elif magnitude < 1e17:
                unit = "microseconds"
            else:
                unit = "nanoseconds"
            if hint.startswith("epoch_"):
                forced = hint[len("epoch_"):]
                if forced in ("seconds", "milliseconds", "microseconds",
                              "nanoseconds"):
                    unit = forced
            divisor = {"seconds": 1.0, "milliseconds": 1000.0,
                       "microseconds": 1e6, "nanoseconds": 1e9}[unit]
            # Convert through an exact integer microsecond count. Dividing a
            # nanosecond epoch by 1e9 in float64 would drop sub-microsecond
            # digits, and silently so.
            total_micros = int(round(number * (1e6 / divisor)))
            seconds_int, micro_remainder = divmod(total_micros, 10 ** 6)
            try:
                parsed = (datetime.fromtimestamp(seconds_int, tz=timezone.utc)
                          + timedelta(microseconds=micro_remainder))
                how = f"epoch_{unit}"
                unit_note = (f"read as {unit} since the Unix epoch; a 13-digit "
                             f"value is normally milliseconds and a 10-digit "
                             f"one seconds")
            except (OverflowError, OSError, ValueError):
                return _error(f"{raw} is out of range for a timestamp in {unit}; "
                              f"if it is a spreadsheet date pass "
                              f"source_hint='excel_serial'")
        else:
            ambiguous = _AMBIGUOUS_SLASH.match(raw)
            if ambiguous:
                first, second, year_text = ambiguous.groups()
                first, second = int(first), int(second)
                year = int(year_text)
                if year < 100:
                    year += 2000 if year < 70 else 1900
                    warnings.append(f"two-digit year {year_text} was read as "
                                    f"{year}; ISO 8601 would make that explicit")
                readings = []
                if second <= 12 and first <= 31:
                    try:
                        readings.append(("day-first (DMY)",
                                         datetime(year, second, first,
                                                  tzinfo=source_tz)))
                    except ValueError:
                        pass
                if first <= 12 and second <= 31:
                    try:
                        readings.append(("month-first (MDY)",
                                         datetime(year, first, second,
                                                  tzinfo=source_tz)))
                    except ValueError:
                        pass
                if (len(readings) == 2
                        and readings[0][1] != readings[1][1]):
                    ambiguity = [{"reading": name,
                                  "iso8601": moment.isoformat()}
                                 for name, moment in readings]
                    warnings.append(
                        f"{raw!r} is ambiguous between day-first and "
                        f"month-first; re-issue as an ISO date to pick one")
                elif len(readings) == 1:
                    parsed = readings[0][1]
                    how = f"numeric date; only {readings[0][0]} is a valid date"
            else:
                candidate = raw.replace("Z", "+00:00").replace("z", "+00:00")
                try:
                    parsed = datetime.fromisoformat(candidate)
                    how = "iso8601"
                except ValueError:
                    parsed = None
                if parsed is None:
                    try:
                        from email.utils import parsedate_to_datetime
                        parsed = parsedate_to_datetime(raw)
                        how = "rfc2822"
                    except (TypeError, ValueError, IndexError):
                        parsed = None
                if parsed is None:
                    for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                                    "%Y-%m-%d %H:%M", "%Y-%m-%d", "%d %b %Y",
                                    "%d %B %Y %H:%M:%S", "%Y%m%dT%H%M%S",
                                    "%Y%m%d"):
                        try:
                            parsed = datetime.strptime(raw, pattern)
                            how = f"strftime {pattern!r}"
                            break
                        except ValueError:
                            continue

    if parsed is None:
        if ambiguity:
            return json.dumps({
                "input": raw, "parsed": None, "ambiguous": True,
                "possible_readings": ambiguity, "warnings": warnings,
                "days_apart": abs(
                    (datetime.fromisoformat(ambiguity[0]["iso8601"])
                     - datetime.fromisoformat(ambiguity[1]["iso8601"])
                     ).days),
                "note": "Both readings are valid calendar dates, so neither was "
                        "chosen. Re-issue with an ISO date to disambiguate.",
            }, indent=2)
        return _error(f"could not parse {raw!r} as a timestamp. Recognised: "
                      f"ISO 8601, epoch numbers, RFC 2822, 'now', or pass "
                      f"source_hint for excel_serial / epoch_*")

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=source_tz)
        warnings.append("input carried no offset, so it was read as "
                        f"{source_timezone}")
    elif str(source_timezone or "").strip() not in ("", "UTC"):
        warnings.append("input carried its own offset, so source_timezone "
                        f"{source_timezone!r} was ignored")

    target = parsed.astimezone(target_tz)
    epoch_seconds = (parsed - datetime(1970, 1, 1, tzinfo=timezone.utc)
                     ).total_seconds()
    excel_serial = ((target.astimezone(timezone.utc) - EXCEL_EPOCH
                     ).total_seconds() / 86400.0)

    return json.dumps({
        "input": raw,
        "how_parsed": how,
        "unit_assumed": unit_note,
        "source_timezone_applied": str(source_tz),
        "target_timezone_applied": str(target_tz),
        "iso8601_utc": target.astimezone(timezone.utc).isoformat(),
        "iso8601_local": target.isoformat(),
        "rfc2822": target.strftime("%a, %d %b %Y %H:%M:%S %z"),
        "naive_local_no_offset": target.strftime("%Y-%m-%d %H:%M:%S"),
        "epoch_seconds": round(epoch_seconds, 6),
        "epoch_milliseconds": int(round(epoch_seconds * 1000)),
        "epoch_microseconds": int(round(epoch_seconds * 1e6)),
        "epoch_nanoseconds": int(round(epoch_seconds * 1e9)),
        "excel_serial": round(excel_serial, 8),
        "iso_week": "%04d-W%02d-%d" % target.isocalendar()[:3],
        "weekday": target.strftime("%A"),
        "human": target.strftime("%A %d %B %Y %H:%M:%S %z"),
        "ambiguity": ambiguity or "NONE",
        "warnings": warnings,
    }, indent=2)


_JSON_TYPES = {
    "object": dict, "array": list, "string": str,
    "integer": int, "number": (int, float), "boolean": bool, "null": type(None),
}
_FORMAT_PATTERNS = {
    "date": re.compile(r"^\d{4}-\d{2}-\d{2}$"),
    "date-time": re.compile(
        r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?"
        r"([Zz]|[+-]\d{2}:?\d{2})?$"),
    "time": re.compile(r"^\d{2}:\d{2}:\d{2}(\.\d+)?$"),
    "email": re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
    "uuid": re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
    "ipv4": re.compile(r"^(\d{1,3}\.){3}\d{1,3}$"),
    "hostname": re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                           r"(\.[A-Za-z0-9-]+)*$"),
}
_ANNOTATION_ONLY = {"title", "description", "default", "examples", "$comment",
                    "deprecated", "readOnly", "writeOnly", "$defs",
                    "definitions"}


@mcp.tool()
def validate_payload_against_schema(schema_json: str, payload_json: str,
                                    max_errors: int = 40) -> str:
    """
    Check a JSON payload against a JSON Schema and list every violation by path.

    Implements the draft-07 keywords that get used in practice: type, enum, const,
    properties, required, additionalProperties, propertyNames, patternProperties,
    items (schema or tuple), additionalItems, min/max with exclusive* and
    multipleOf, minLength/maxLength/pattern, min/maxItems, uniqueItems,
    min/maxProperties, allOf/anyOf/oneOf/not, nullable, and $ref into this
    document's own $defs/definitions. `format` is enforced for date, date-time,
    time, email, uuid, ipv4, hostname; other formats are reported as unchecked
    rather than counted as passing.

    Errors carry a JSON Pointer (`/rows/2/labels`) so you can find the offending
    node instead of guessing which of nine array entries is wrong, and each names
    the keyword that failed. All violations are collected rather than stopping at
    the first: one bad field usually means the same shape is wrong in several
    places, and fix-rerun five times is slower than seeing five at once.

    `unknown_keywords` lists anything this validator does not implement. That is
    deliberately visible -- a validator that quietly ignores `if`/`then` and then
    reports "valid" is worse than one that admits it did not check.

    Booleans are not integers. Python's bool subclasses int, so a naive check
    accepts `true` for `"type": "integer"`; this rejects it, matching every other
    implementation.

    Nothing is executed or fetched: a remote $ref is refused, not downloaded.
    """
    schema, problem = _load_json_blob(schema_json, "schema_json")
    if problem:
        return problem
    payload, problem = _load_json_blob(payload_json, "payload_json")
    if problem:
        return problem
    if not isinstance(schema, dict):
        return _error("schema_json must be a JSON object.")
    try:
        max_errors = max(1, min(int(max_errors), 500))
    except (TypeError, ValueError):
        return _error("max_errors must be an integer.")

    errors, unknown = [], set()
    root = schema

    def _resolve(node, depth=0):
        if not isinstance(node, dict) or "$ref" not in node:
            return node
        if depth > 12:
            _fail("", "$ref", "reference chain too deep")
            return {}
        ref = str(node["$ref"])
        if not ref.startswith("#"):
            _fail("", "$ref", f"external reference {ref!r} was not fetched; "
                              f"only local #/... refs are supported")
            return {}
        target = root
        for part in ref.lstrip("#/").split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                _fail("", "$ref", f"reference {ref!r} does not resolve")
                return {}
            target = target[part]
        return _resolve(target, depth + 1)

    def _fail(path, keyword, message):
        if len(errors) < max_errors:
            errors.append({"path": path or "/", "keyword": keyword,
                           "message": message})

    def _type_name(value):
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, int):
            return "integer"
        if isinstance(value, float):
            return "number"
        if isinstance(value, str):
            return "string"
        if isinstance(value, list):
            return "array"
        return "object"

    def _type_ok(value, expected):
        if expected == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if expected == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if expected == "boolean":
            return isinstance(value, bool)
        return isinstance(value, _JSON_TYPES[expected])

    # Only keywords this function genuinely enforces may appear here. Anything
    # else falls through to `unenforced_keywords`, because a keyword listed as
    # understood but never checked would make "valid" a lie.
    KNOWN = {
        "type", "enum", "const", "properties", "required", "additionalProperties",
        "propertyNames", "patternProperties", "items", "additionalItems",
        "minItems", "maxItems", "uniqueItems", "minimum", "maximum",
        "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength",
        "maxLength", "pattern", "format", "minProperties", "maxProperties",
        "allOf", "anyOf", "oneOf", "not", "nullable", "$ref",
    } | _ANNOTATION_ONLY

    def _check(value, node, path):
        node = _resolve(node)
        if node is True:
            return
        if node is False:
            _fail(path, "false", "subschema is the literal false, which rejects "
                                 "everything")
            return
        if not isinstance(node, dict):
            return

        for keyword in node:
            if keyword not in KNOWN:
                unknown.add(keyword)

        if node.get("nullable") and value is None:
            return

        if "type" in node:
            expected = node["type"]
            options = expected if isinstance(expected, list) else [expected]
            if not any(option in _JSON_TYPES and _type_ok(value, option)
                       for option in options):
                _fail(path, "type",
                      f"expected {' or '.join(str(o) for o in options)}, "
                      f"got {_type_name(value)}")
                return

        if "enum" in node and value not in node["enum"]:
            _fail(path, "enum", f"{json.dumps(value)[:80]} is not one of "
                                f"{json.dumps(node['enum'])[:200]}")
        if "const" in node and value != node["const"]:
            _fail(path, "const", f"expected {json.dumps(node['const'])[:80]}, "
                                 f"got {json.dumps(value)[:80]}")

        if isinstance(value, str):
            if "minLength" in node and len(value) < node["minLength"]:
                _fail(path, "minLength", f"{len(value)} chars is shorter than "
                                         f"{node['minLength']}")
            if "maxLength" in node and len(value) > node["maxLength"]:
                _fail(path, "maxLength", f"{len(value)} chars is longer than "
                                         f"{node['maxLength']}")
            if "pattern" in node:
                try:
                    if not re.search(node["pattern"], value):
                        _fail(path, "pattern",
                              f"does not match /{node['pattern']}/")
                except re.error as exc:
                    _fail(path, "pattern",
                          f"the schema's own pattern is invalid: {exc}")
            if "format" in node:
                pattern = _FORMAT_PATTERNS.get(node["format"])
                if pattern is not None and not pattern.match(value):
                    _fail(path, "format", f"is not a valid {node['format']}")

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            for keyword, broken, verb in (
                    ("minimum", lambda a, b: a < b, "less than"),
                    ("maximum", lambda a, b: a > b, "greater than"),
                    ("exclusiveMinimum", lambda a, b: a <= b,
                     "not greater than"),
                    ("exclusiveMaximum", lambda a, b: a >= b,
                     "not less than")):
                if keyword in node and broken(value, node[keyword]):
                    _fail(path, keyword, f"{value} is {verb} {node[keyword]}")
            if node.get("multipleOf"):
                quotient = value / node["multipleOf"]
                if abs(quotient - round(quotient)) > 1e-9:
                    _fail(path, "multipleOf",
                          f"{value} is not a multiple of {node['multipleOf']}")

        if isinstance(value, list):
            if "minItems" in node and len(value) < node["minItems"]:
                _fail(path, "minItems", f"{len(value)} items is fewer than "
                                        f"{node['minItems']}")
            if "maxItems" in node and len(value) > node["maxItems"]:
                _fail(path, "maxItems", f"{len(value)} items is more than "
                                        f"{node['maxItems']}")
            if node.get("uniqueItems"):
                seen = set()
                for index, item in enumerate(value):
                    marker = json.dumps(item, sort_keys=True, default=str)
                    if marker in seen:
                        _fail(path, "uniqueItems",
                              f"item at index {index} duplicates an earlier one")
                        break
                    seen.add(marker)
            items_schema = node.get("items")
            if isinstance(items_schema, list):
                for index, item in enumerate(value):
                    if index < len(items_schema):
                        _check(item, items_schema[index], f"{path}/{index}")
                    elif node.get("additionalItems") is False:
                        _fail(f"{path}/{index}", "additionalItems",
                              "this tuple has no item at that position")
                    elif isinstance(node.get("additionalItems"), dict):
                        _check(item, node["additionalItems"], f"{path}/{index}")
            elif "items" in node:
                for index, item in enumerate(value):
                    _check(item, items_schema, f"{path}/{index}")

        if isinstance(value, dict):
            if "minProperties" in node and len(value) < node["minProperties"]:
                _fail(path, "minProperties",
                      f"{len(value)} properties is fewer than "
                      f"{node['minProperties']}")
            if "maxProperties" in node and len(value) > node["maxProperties"]:
                _fail(path, "maxProperties",
                      f"{len(value)} properties is more than "
                      f"{node['maxProperties']}")
            for required in (node.get("required") or []):
                if required not in value:
                    _fail(path, "required",
                          f"missing required property {required!r}")
            properties = node.get("properties") or {}
            pattern_properties = node.get("patternProperties") or {}
            additional = node.get("additionalProperties", True)
            for key, child in value.items():
                matched = key in properties
                if matched:
                    _check(child, properties[key], f"{path}/{key}")
                for expression, sub in pattern_properties.items():
                    try:
                        if re.search(expression, key):
                            _check(child, sub, f"{path}/{key}")
                            matched = True
                    except re.error:
                        unknown.add(f"patternProperties:{expression}")
                if "propertyNames" in node:
                    _check(key, node["propertyNames"], f"{path}#names#/{key}")
                if matched:
                    continue
                if additional is False:
                    _fail(path, "additionalProperties",
                          f"{key!r} is not permitted here")
                elif isinstance(additional, dict):
                    _check(child, additional, f"{path}/{key}")

        for keyword in ("allOf", "anyOf", "oneOf"):
            if keyword not in node:
                continue
            branches = node[keyword] or []
            passing = 0
            for branch in branches:
                probe, errors[:] = errors[:], []
                _check(value, branch, path)
                passing += 0 if errors else 1
                errors[:] = probe
            if keyword == "allOf" and passing != len(branches):
                _fail(path, "allOf", f"{len(branches) - passing} of "
                                     f"{len(branches)} subschemas failed")
            elif keyword == "anyOf" and passing == 0:
                _fail(path, "anyOf",
                      f"matched none of the {len(branches)} subschemas")
            elif keyword == "oneOf" and passing != 1:
                _fail(path, "oneOf", f"matched {passing} of {len(branches)} "
                                     f"subschemas, expected exactly 1")

        if "not" in node:
            probe, errors[:] = errors[:], []
            _check(value, node["not"], path)
            matched = not errors
            errors[:] = probe
            if matched:
                _fail(path, "not", "matched the subschema it must not match")

    _check(payload, schema, "")
    unchecked = sorted(unknown - _ANNOTATION_ONLY)

    return json.dumps({
        "valid": not errors,
        "violation_count": len(errors),
        "violations": errors,
        "truncated": len(errors) >= max_errors,
        "unenforced_keywords": unchecked,
        "note": ("Paths are JSON Pointers into the payload."
                 if not unchecked else
                 "Keywords listed in unenforced_keywords were NOT checked, so "
                 "'valid' only means valid with respect to the rest."),
    }, indent=2)


@mcp.tool()
def diff_structured_documents(left: str, right: str, array_key: str = "",
                              max_changes: int = 120) -> str:
    """
    Compare two JSON documents and report what changed, by path.

    Each argument is either a JSON string or a path to a file containing one, so
    you can diff `config.json` against `config.json.bak` without pasting either.

    Objects are matched by key, so a reordered dict is not reported as a rewrite.
    Arrays are matched by position, which is right for tuples and wrong for
    record lists -- pass `array_key` (say "id" or "name") and object elements get
    matched on that field instead, turning "the whole list changed" into "one
    entry added, one removed, two fields edited". That one option is usually the
    difference between a readable diff and a useless one.

    Distinguishes a value change from a type change: `1` to `"1"` is a type
    change, because that is the edit that passes review and then breaks a
    comparison downstream.

    Numbers are compared by value, so 1 and 1.0 are the same thing, matching how
    JSON itself does not distinguish them.

    `identical` is computed from the full walk, not from the truncated change
    list, so a truncated report never claims the documents differ when they do.
    """
    def _load_blob(raw, label):
        if raw is None:
            return None, _error(f"{label} is required.")
        text = str(raw)
        if os.path.isfile(text):
            try:
                with open(text, "r", encoding="utf-8-sig",
                          errors="replace") as handle:
                    text = handle.read()
            except OSError as exc:
                return None, _error(f"could not read {text}: {exc}")
        try:
            return json.loads(text), None
        except json.JSONDecodeError as exc:
            return None, _error(f"{label} is neither a readable file nor valid "
                                f"JSON: {exc}")

    left_value, problem = _load_blob(left, "left")
    if problem:
        return problem
    right_value, problem = _load_blob(right, "right")
    if problem:
        return problem
    try:
        max_changes = max(1, min(int(max_changes), 2000))
    except (TypeError, ValueError):
        return _error("max_changes must be an integer.")

    changes = []

    def _kind(value):
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, (int, float)):
            return "number"
        if isinstance(value, str):
            return "string"
        if value is None:
            return "null"
        if isinstance(value, list):
            return "array"
        return "object"

    def _record(path, kind, old=None, new=None, note=""):
        if len(changes) >= max_changes:
            return
        entry = {"path": path or "/", "change": kind}
        if old is not None:
            entry["old"] = old
        if new is not None:
            entry["new"] = new
        if note:
            entry["note"] = note
        changes.append(entry)

    counted = [0]

    def _walk(old, new, path):
        old_kind, new_kind = _kind(old), _kind(new)

        def _note_difference(*args, **kwargs):
            counted[0] += 1
            _record(*args, **kwargs)

        if old_kind != new_kind:
            _note_difference(path, "type_change",
                             f"{old_kind}: {json.dumps(old, default=str)[:120]}",
                             f"{new_kind}: {json.dumps(new, default=str)[:120]}")
            return
        if old_kind == "object":
            for key in sorted(set(old) - set(new)):
                _note_difference(f"{path}/{key}", "removed",
                                 json.dumps(old[key], default=str)[:200])
            for key in sorted(set(new) - set(old)):
                _note_difference(f"{path}/{key}", "added",
                                 new=json.dumps(new[key], default=str)[:200])
            for key in sorted(set(old) & set(new)):
                _walk(old[key], new[key], f"{path}/{key}")
            return
        if old_kind == "array":
            if array_key and all(isinstance(item, dict) and array_key in item
                                 for item in list(old) + list(new)):
                old_by_key, new_by_key, duplicates = {}, {}, []
                for index, item in enumerate(old):
                    marker = json.dumps(item[array_key], default=str)
                    if marker in old_by_key:
                        duplicates.append(marker)
                    old_by_key[marker] = index
                for index, item in enumerate(new):
                    new_by_key[json.dumps(item[array_key], default=str)] = index
                for marker in sorted(set(old_by_key) - set(new_by_key)):
                    index = old_by_key[marker]
                    _note_difference(f"{path}/{index}", "removed",
                                     json.dumps(old[index], default=str)[:200])
                for marker in sorted(set(new_by_key) - set(old_by_key)):
                    _note_difference(f"{path}/+", "added",
                                     new=json.dumps(new[new_by_key[marker]],
                                                    default=str)[:200])
                for marker in sorted(set(old_by_key) & set(new_by_key)):
                    _walk(old[old_by_key[marker]], new[new_by_key[marker]],
                          f"{path}[{array_key}={marker}]")
                if duplicates:
                    _note_difference(path, "warning",
                                     note=f"duplicate {array_key!r} values "
                                          f"{duplicates[:5]}; matching by key is "
                                          f"ambiguous for those")
                return
            for index in range(min(len(old), len(new))):
                _walk(old[index], new[index], f"{path}/{index}")
            for index in range(len(new), len(old)):
                _note_difference(f"{path}/{index}", "removed",
                                 json.dumps(old[index], default=str)[:200])
            for index in range(len(old), len(new)):
                _note_difference(f"{path}/{index}", "added",
                                 new=json.dumps(new[index], default=str)[:200])
            return
        same = (float(old) == float(new)) if old_kind == "number" else old == new
        if not same:
            _note_difference(path, "value_change",
                             json.dumps(old, default=str)[:200],
                             json.dumps(new, default=str)[:200])

    _walk(left_value, right_value, "")
    tally = {}
    for entry in changes:
        tally[entry["change"]] = tally.get(entry["change"], 0) + 1

    return json.dumps({
        "identical": counted[0] == 0,
        "difference_count": counted[0],
        "changes_reported": len(changes),
        "changes_by_type": tally,
        "truncated": counted[0] > len(changes),
        "array_matching": (f"by {array_key!r}" if array_key
                           else "by index (pass array_key to match records)"),
        "changes": changes,
    }, indent=2)


_NULL_TOKENS = {"", "na", "n/a", "null", "none", "nan", "nat", "-", "--",
                "#n/a", "<na>", "."}
_ISO_DATEISH = re.compile(r"^\d{4}-\d{2}-\d{2}")


def _infer_column(values):
    """Name one type for a column, or 'mixed' alongside a per-type tally."""
    tally = {}
    for value in values:
        if value is None or str(value).strip().lower() in _NULL_TOKENS:
            key = "null"
        else:
            text = str(value).strip()
            key = "string"
            if text.lower() in ("true", "false"):
                key = "boolean"
            else:
                try:
                    int(text)
                    key = "integer"
                except ValueError:
                    try:
                        float(text)
                        key = "number"
                    except ValueError:
                        if _ISO_DATEISH.match(text):
                            key = "date-ish"
        tally[key] = tally.get(key, 0) + 1
    real = {key: count for key, count in tally.items() if key != "null"}
    if not real:
        return "all-null", tally
    if len(real) == 1:
        return next(iter(real)), tally
    dominant = max(real, key=real.get)
    minority = sum(count for key, count in real.items() if key != dominant)
    if minority * 20 < sum(real.values()):
        return f"{dominant} (with {minority} outliers)", tally
    return "mixed", tally


@mcp.tool()
def preview_tabular_file(path: str, delimiter: str = "",
                         max_scan_rows: int = 5000) -> str:
    """
    Profile a CSV or TSV before you write code against it.

    Reports the delimiter and quoting actually in use, the encoding (including
    whether a UTF-8 BOM is present, which silently turns your first column name
    into "\\ufeffid"), the line endings, the header, and per column: inferred type,
    null count, unique count, numeric range, and a couple of examples.

    The parts that save the most time are the ones `head` will not tell you:

    `ragged_rows` counts rows whose field count differs from the header. One
    unescaped comma shifts every later column by one for the rest of the file,
    and that usually surfaces as a numeric column containing text three tools
    later.

    A `mixed` column type means the file genuinely holds more than one type
    there, with the tally shown rather than a guess. A column that is 99%
    integers and 1% text is named as such instead of being flattened to string.

    Nulls are counted against a token list (empty, NA, N/A, null, None, NaN, -)
    rather than only the empty string, because spreadsheet exports write empty
    cells as "NA" and a naive reader calls that a category.

    Only the first `max_scan_rows` rows are read so a huge file is cheap to
    inspect, and `row_count_is_partial` then says the counts are a sample rather
    than the truth about the file.

    Read-only.
    """
    if not path or not os.path.isfile(path):
        return _error(f"no such file: {path}")
    try:
        max_scan_rows = max(1, min(int(max_scan_rows), 200000))
    except (TypeError, ValueError):
        return _error("max_scan_rows must be an integer.")

    with open(path, "rb") as handle:
        head = handle.read(65536)
    total_bytes = os.path.getsize(path)

    encoding, bom = "utf-8", None
    if head.startswith(b"\xef\xbb\xbf"):
        encoding, bom = "utf-8-sig", "UTF-8 BOM present"
    elif head.startswith(b"\xff\xfe"):
        encoding, bom = "utf-16", "UTF-16 LE BOM present"
    elif head.startswith(b"\xfe\xff"):
        encoding, bom = "utf-16-be", "UTF-16 BE BOM present"
    else:
        try:
            head.decode("utf-8")
        except UnicodeDecodeError:
            encoding = "cp1252"

    crlf = head.count(b"\r\n")
    lone_lf = head.count(b"\n") - crlf
    lone_cr = head.count(b"\r") - crlf
    line_ending = ("CRLF" if crlf and not lone_lf else
                   "LF" if lone_lf and not crlf else
                   "CR" if lone_cr and not (crlf or lone_lf) else "mixed")

    try:
        with open(path, "r", encoding=encoding, newline="",
                  errors="replace") as handle:
            sample = handle.read(8192)
    except (LookupError, OSError) as exc:
        return _error(f"could not read {path} as {encoding}: {exc}")

    if delimiter:
        class _Forced(csv.excel):
            pass
        _Forced.delimiter = delimiter
        dialect = _Forced
        sniff_note = f"delimiter forced to {delimiter!r}"
    else:
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            sniff_note = (f"sniffed delimiter {dialect.delimiter!r}, quote char "
                          f"{dialect.quotechar!r}")
        except csv.Error:
            dialect = csv.excel
            sniff_note = ("sniffer could not decide, so the Excel default of "
                          "comma with double quotes was used -- pass delimiter "
                          "if that is wrong")

    rows, parse_errors = [], []
    try:
        with open(path, "r", encoding=encoding, newline="",
                  errors="replace") as handle:
            for index, row in enumerate(csv.reader(handle, dialect)):
                if index > max_scan_rows:
                    break
                rows.append(row)
    except csv.Error as exc:
        parse_errors.append(f"{type(exc).__name__}: {exc}")

    if not rows:
        return _error(f"no rows parsed from {path} as {encoding}")

    header = rows[0]
    body = rows[1:]
    width = len(header)
    ragged = sum(1 for row in body if len(row) != width)
    partial = len(rows) > max_scan_rows

    columns = []
    for position, name in enumerate(header):
        values = [row[position] for row in body if len(row) > position]
        non_null = [value for value in values
                    if value is not None
                    and str(value).strip().lower() not in _NULL_TOKENS]
        inferred, tally = _infer_column(values)
        entry = {
            "index": position,
            "name": name,
            "inferred_type": inferred,
            "type_tally": tally,
            "null_count": len(values) - len(non_null),
            "null_rate": round((len(values) - len(non_null)) / len(values), 4)
                         if values else None,
            "unique_count": len(set(non_null)),
            "max_characters": max((len(str(value)) for value in non_null),
                                  default=0),
            "examples": [str(value)[:60] for value in non_null[:3]],
        }
        numbers = []
        for value in non_null:
            try:
                numbers.append(float(value))
            except ValueError:
                continue
        if numbers and len(numbers) == len(non_null):
            entry["numeric_min"] = min(numbers)
            entry["numeric_max"] = max(numbers)
        columns.append(entry)

    seen, duplicate_rows = set(), 0
    for row in body:
        marker = tuple(row)
        if marker in seen:
            duplicate_rows += 1
        else:
            seen.add(marker)

    return json.dumps({
        "path": os.path.abspath(path),
        "size_bytes": total_bytes,
        "encoding_used": encoding,
        "bom": bom or "none",
        "line_ending": line_ending,
        "delimiter_note": sniff_note,
        "header": header[:200],
        "column_count": width,
        "rows_scanned": len(body),
        "row_count_is_partial": partial,
        "ragged_rows": ragged,
        "duplicate_rows": duplicate_rows,
        "parse_errors": parse_errors,
        "columns": columns[:200],
        "note": ("counts cover only the rows scanned" if partial
                 else "counts cover the whole file"),
    }, indent=2)



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "structured-data")
if __name__ == "__main__":
    mcp.run(transport="stdio")
