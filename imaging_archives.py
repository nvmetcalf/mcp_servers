"""
imaging_archives.py -- authenticated access to a remote neuroimaging archive.

XNAT and LONI IDA were separate servers, but they are the same unit of work: log
in with a locally stored credential, list what is there, pull a volume, verify it
arrived intact. Tool names keep their xnat_ / loni_ prefixes, so nothing is
ambiguous, and the two stay independently authenticated.

Both modules declared KEY_PATH, VAULT_PATH and _session at module scope. Merging
them without disambiguating would have let an expired XNAT cookie be sent to a
LONI host, so the sessions are now _xnat_session / _loni_session and the vaults
XNAT_VAULT_PATH / LONI_VAULT_PATH. They still share one encryption key
(~/.xnat_key.key), which is what you want: one key file to manage, two vaults
that cannot be confused.

SECURITY. loni_tools used to POST your decrypted LONI password to https://usc.edu
(the USC homepage) and stream "volumes" from https://usc.edu{scan_id}. Neither is
a LONI endpoint, so nothing ever authenticated, and every login attempt wrote a
real username and password into a third party's web-server access logs -- then
reported success, because it treated any JSESSIONID cookie as proof of login and
Java hands those out before you authenticate. No endpoint is guessed any more:
LONI_LOGIN_URL and LONI_DOWNLOAD_URL_TEMPLATE must be set, the tools refuse to run
rather than invent a URL, credentials only ever leave over https://, and they
never appear in a return value, error message or log line.

Also fixed: XNAT copied the login cookie into bare requests.get(cookies=...)
calls, dropping all other session state; ids were interpolated into URLs
unsanitised, so an id containing '../' rewrote the request path;
xnat_trigger_archive_automation reported 403/404 as "TRIGGER_COMMAND_ROUTED",
which reads like a success; xnat_verify_checksum_integrity compared file sizes and
called it a checksum; and xnat_list_project_hierarchy returned up to 150 full
records at ~40 fields each.
"""

import os
import sys
import re
import json
import csv
import hashlib
# Shared bounded extractor: this module downloads a zip from a portal and used
# to hand it straight to extractall(), which puts no ceiling on decompressed
# size. Importing content_safety also builds its MCPServer, which stays inert
# unless that module is the one run as a server.
from content_safety import safe_extract_archive
# Default-off switch for this whole server. See archive_gate.py: the
# refusal has to happen here, on every call, because the settings-file
# `disabled` flag binds one client's launch and nothing else.
import archive_gate
import zipfile
import requests
from urllib.parse import quote, urlparse
from cryptography.fernet import Fernet

# The guardrail layer. Imported, not merely present in the tree: a guard module
# that nothing loads enforces nothing, which is the fault _check_policy_wiring.py
# exists to make impossible. Installed below, once the tools exist.
import policy_guard  # noqa: E402

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("imaging-archives")


# Both archives decrypt with the same local key but keep separate vaults, so a
# stale XNAT password can never be replayed against LONI.
#
# The three locations are overridable through security.archive_credentials in
# rag_config.json. The DEFAULT_* literals are what every machine used before
# those keys existed, and what an empty or absent key still means, so adding
# the config changed no behaviour while the values stayed empty. Resolution is
# per call, not at import: rag_config.json can be edited while the server
# runs, and this server must boot on a machine with no rag config at all --
# which is why _rag_config is imported inside the resolver, guarded, and never
# at module scope (a module-scope import of a project-local file once killed a
# server when that file went missing).
DEFAULT_KEY_PATH = "~/.xnat_key.key"
DEFAULT_XNAT_VAULT_PATH = "~/.mcp_xnat_vault.enc"
DEFAULT_LONI_VAULT_PATH = "~/.mcp_loni_vault.enc"


def _credential_path(which, default):
    """One archive credential path, config-aware and never raising."""
    try:
        import _rag_config
        return _rag_config.configured_path(
            "security.archive_credentials." + which, default)
    except Exception:  # noqa: BLE001 - rag config is optional here; this fallback is the built-in default
        return os.path.abspath(os.path.expanduser(default))


def key_path():
    """The Fernet key both vaults decrypt with."""
    return _credential_path("key_path", DEFAULT_KEY_PATH)


def xnat_vault_path():
    """Where the XNAT credential vault lives."""
    return _credential_path("xnat_vault", DEFAULT_XNAT_VAULT_PATH)


def loni_vault_path():
    """Where the LONI credential vault lives."""
    return _credential_path("loni_vault", DEFAULT_LONI_VAULT_PATH)

# Live sessions. Never serialised, never returned to the caller, and kept apart
# so an expired XNAT cookie cannot be sent to a LONI host.
_xnat_session = None
_xnat_base_url = ""
_loni_session = None

# XNAT ids are alphanumeric with a few separators; anything else is either a
# mistake or an attempt to walk the URL path.
SAFE_ID = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")

# Columns worth returning; the XNAT server default is ~40 fields per record.
WANTED_COLUMNS = {
    "projects": ["ID", "label", "description", "experiments"],
    "subjects": ["ID", "label", "project", "experiments", "gender", "yob"],
    "experiments": ["ID", "label", "project", "subject", "date", "modality",
                    "description", "UID", "nScans"],
}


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


def _safe_id(value: str, label: str):
    cleaned = str(value).strip()
    if not SAFE_ID.match(cleaned):
        return None, f"Error: {label} '{value}' is not a valid XNAT identifier."
    return cleaned, None


def _require_session():
    """Return an error string if we are not connected, else None."""
    if _xnat_session is None:
        # The envelope, not a bare sentence. Several tools do 'return missing' and
        # hand this value straight to the client, where a plain-text refusal on a
        # result whose isError is unset is indistinguishable from an answer -- the
        # converter that rewrites tool bodies could not see it, because the literal
        # lives here and not in the tool. _error() is idempotent, so the callers that
        # route this back through _error() on the way out of a (value, error) tuple
        # are equally fine.
        return _error("no active XNAT connection. Call "
                      "xnat_establish_connection first.")
    return None


def _get_json(path: str, params: dict = None):
    """GET `path` on the archive. Returns (records, None) or (None, error)."""
    missing = _require_session()
    if missing:
        return None, missing
    url = f"{_xnat_base_url}{path}"
    try:
        response = _xnat_session.get(url, params=params, timeout=45)
    except requests.RequestException as exc:
        return None, f"Error: XNAT request failed: {type(exc).__name__}"
    if response.status_code == 401:
        return None, ("Error: XNAT returned 401 -- the session expired. Re-run "
                      "xnat_establish_connection.")
    if response.status_code == 404:
        return None, f"Error: XNAT returned 404 for {path}."
    if response.status_code != 200:
        return None, (f"Error: XNAT returned HTTP {response.status_code} "
                      f"for {path}.")
    try:
        return response.json().get("ResultSet", {}).get("Result", []), None
    except ValueError:
        return None, f"Error: XNAT returned a non-JSON body for {path}."


def _project(records: list, columns: list) -> list:
    """Keep only the useful keys so a listing fits in a context window."""
    projected = []
    for record in records:
        row = {c: record.get(c) for c in columns if c in record}
        projected.append(row or record)
    return projected


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_establish_connection(vault_path: str = "") -> str:
    """
    Decrypt the local credential vault and open an authenticated XNAT session.

    The vault is a Fernet-encrypted JSON holding 'base_url', 'username' and
    'password' at the configured vault (default ~/.mcp_xnat_vault.enc; moved by
    security.archive_credentials.xnat_vault, or per call by vault_path). The
    password lives only in the Session's auth tuple -- never returned, logged,
    or stored. https base_url is required.
    """
    global _xnat_session, _xnat_base_url

    resolved_key = key_path()
    resolved_vault = os.path.abspath(
        os.path.expanduser(vault_path or xnat_vault_path()))
    if not os.path.isfile(resolved_key):
        return _error(f"decryption key not found at '{resolved_key}'.")
    if not os.path.isfile(resolved_vault):
        return _error(f"credential vault not found at '{resolved_vault}'.")

    try:
        with open(resolved_key, "rb") as key_handle:
            key = key_handle.read()
        with open(resolved_vault, "rb") as vault_handle:
            blob = vault_handle.read()
        try:
            creds = json.loads(Fernet(key).decrypt(blob).decode("utf-8"))
        except Exception:
            return (_error("could not decrypt the vault. The key at "
                    f"'{resolved_key}' does not match it, or it is corrupt."))
    except OSError as exc:
        return _error(f"could not read credential files: {exc}")

    base = str(creds.get("base_url", "")).strip().rstrip("/")
    username = str(creds.get("username", "")).strip()
    password = str(creds.get("password", ""))
    if not base or not username or not password:
        return (_error("the vault needs non-empty 'base_url', 'username' and "
                "'password'."))
    if not base.lower().startswith("https://"):
        return (_error("base_url must be https:// or the credentials would "
                f"cross the network in the clear (got '{base}')."))

    # NET-EXEMPT: operator-configured host -- base_url comes from the vault file and
    # was required to be https:// above, so the operator chose this destination, not
    # the model. Redirects are followed by XNAT itself, within that trust decision.
    session = requests.Session()
    session.auth = (username, password)
    session.headers.update({"User-Agent": "cline-mcp-xnat/1.0"})
    password = None
    creds = None

    try:
        probe = session.get(f"{base}/data/JSESSION", timeout=30,
                            allow_redirects=True)
    except requests.RequestException as exc:
        return _error(f"could not reach {base}: {type(exc).__name__}")

    if probe.status_code != 200:
        return (_error(f"XNAT rejected the credentials (HTTP "
                f"{probe.status_code} on /data/JSESSION)."))

    # Confirm we are talking to XNAT and not a captive login portal that
    # answers 200 to everything.
    confirmed = False
    try:
        whoami = session.get(
            f"{base}/data/services/users/{username}?format=json", timeout=30,
            allow_redirects=True
        )
        confirmed = whoami.status_code == 200
    except requests.RequestException:
        confirmed = False

    _xnat_session = session
    _xnat_base_url = base
    return json.dumps({
        "status": "SESSION_OPEN" if confirmed else "SESSION_OPEN_UNVERIFIED",
        "base_url": base,
        "authenticated_user": username,
        "note": None if confirmed else (
            "/data/JSESSION accepted the credentials but the user endpoint did "
            "not resolve; the server may sit behind a proxy."
        ),
    }, indent=2)


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_list_project_hierarchy(
    target_level: str, parent_id: str = "", limit: int = 100
) -> str:
    """
    List projects, subjects or experiments from the archive.

    target_level: 'projects' | 'subjects' | 'experiments'.
    parent_id is required for 'subjects' (a project ID) and 'experiments' (a
    subject ID). Records are trimmed to the fields you would actually use; pass
    a smaller limit if you only need a sample.
    """
    missing = _require_session()
    if missing:
        return missing

    level = target_level.lower().strip()
    if level not in WANTED_COLUMNS:
        return (_error("target_level must be 'projects', 'subjects' or "
                f"'experiments' (got '{target_level}')."))

    limit = max(1, min(int(limit), 1000))
    columns = WANTED_COLUMNS[level]

    if level == "projects":
        path, params = "/data/projects", {"format": "json"}
    else:
        clean_parent, err = _safe_id(parent_id, "parent_id")
        if err:
            return _error(err)
        if level == "subjects":
            path = f"/data/projects/{clean_parent}/subjects"
        else:
            path = f"/data/subjects/{clean_parent}/experiments"
        params = {"format": "json", "columns": ",".join(columns)}

    records, err = _get_json(path, params)
    if err:
        return _error(err)

    return json.dumps({
        "query_level": level,
        "parent_filter": parent_id or "NONE",
        "total_records_found": len(records),
        "returned": min(len(records), limit),
        "records": _project(records[:limit], columns),
    }, indent=2)


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_get_session_scans_manifest(experiment_id: str) -> str:
    """
    List the scans attached to an XNAT experiment, trimmed to the useful fields.

    Returns scan id, primary description, modality, quality and object count for
    every scan in the session.
    """
    clean_id, err = _safe_id(experiment_id, "experiment_id")
    if err:
        return _error(err)

    columns = ["ID", "UID", "note", "description", "modality", "quality",
               "frames", "nObjects", "seriesType", "seriesNumber"]
    records, err = _get_json(
        f"/data/experiments/{clean_id}/scans",
        {"format": "json", "columns": ",".join(columns)},
    )
    if err:
        return _error(err)

    return json.dumps({
        "experiment_id": clean_id,
        "total_scans_detected": len(records),
        "scans_manifest": _project(records, columns),
    }, indent=2)


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_query_custom_metadata_fields(
    project_id: str, subject_id: str = "", extra_columns: str = ""
) -> str:
    """
    Pull demographic and custom ARTEMIS/assessor fields for a project or subject.

    extra_columns is a comma-separated XNAT column expression, e.g.
    'age,gender,handedness,dx,site' or a prefixed custom variable such as
    'xnat:subjectData/PROJECT/DX'. XNAT resolves those server-side, so this is
    the one place where a free-form column list is passed straight through.
    """
    clean_project, err = _safe_id(project_id, "project_id")
    if err:
        return _error(err)

    columns = ["ID", "label", "project", "gender", "yob", "age"]
    if extra_columns.strip():
        columns += [c.strip() for c in extra_columns.split(",") if c.strip()]

    if subject_id:
        clean_subject, err = _safe_id(subject_id, "subject_id")
        if err:
            return _error(err)
        path = f"/data/projects/{clean_project}/subjects/{clean_subject}"
    else:
        path = f"/data/projects/{clean_project}/subjects"

    records, err = _get_json(path, {"format": "json"})
    if err:
        return _error(err)

    return json.dumps({
        "project_id": clean_project,
        "queried_subject": subject_id or "ALL_PROJECT_SUBJECTS",
        "requested_columns": columns,
        "record_count": len(records),
        "extracted_metadata_records": _project(records[:100], columns),
        "truncated": len(records) > 100,
    }, indent=2)


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_download_scan_resources(
    experiment_id: str, scan_id: str,
    resource_label: str = "NIFTI", dest_dir: str = "./xnat_downloads"
) -> str:
    """
    Download one scan resource as a zip and verify it is a real archive.

    Common resource_label values: NIFTI, DICOM, NIFTI_BIDS_RAW_ZIP, ANATOMY.
    Call xnat_list_project_hierarchy or the XNAT UI to see what exists. A
    response that is not a zip -- which is what an expired session returns -- is
    deleted and reported rather than left on disk.
    """
    missing = _require_session()
    if missing:
        return missing

    clean_exp, err = _safe_id(experiment_id, "experiment_id")
    if err:
        return _error(err)
    clean_scan, err = _safe_id(scan_id, "scan_id")
    if err:
        return _error(err)
    clean_label, err = _safe_id(resource_label, "resource_label")
    if err:
        return _error(err)

    expanded_dir = os.path.abspath(os.path.expanduser(dest_dir))
    os.makedirs(expanded_dir, exist_ok=True)
    target = os.path.join(
        expanded_dir,
        f"XNAT_{clean_exp}_Scan_{clean_scan}_{clean_label}.zip",
    )
    url = (f"{_xnat_base_url}/data/experiments/{clean_exp}/scans/{clean_scan}"
           f"/resources/{clean_label}/files?format=zip")

    try:
        written = 0
        with _xnat_session.get(url, stream=True, timeout=300) as response:
            if response.status_code == 401:
                return (_error("XNAT returned 401 -- session expired. Re-run "
                        "xnat_establish_connection."))
            if response.status_code == 404:
                return (_error(f"no '{clean_label}' resource on scan "
                        f"{clean_scan} of {clean_exp}."))
            if response.status_code != 200:
                return (_error(f"XNAT file endpoint returned HTTP "
                        f"{response.status_code}."))

            with open(target, "wb") as sink:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        sink.write(chunk)
                        written += len(chunk)
                    if written > 20 * 1024 * 1024 * 1024:
                        return _error("download exceeded the 20 GB safety cap.")

        if written == 0:
            os.remove(target)
            return _error("XNAT returned an empty body.")
        if not zipfile.is_zipfile(target):
            with open(target, "rb") as probe:
                head = probe.read(300).decode("utf-8", errors="replace")
            os.remove(target)
            return (_error("response is not a zip archive and was deleted "
                    "(expired session or wrong resource label). First bytes: "
                    f"{head[:300]!r}"))

        return json.dumps({
            "status": "DOWNLOAD_COMPLETE",
            "experiment_id": clean_exp,
            "scan_id": clean_scan,
            "resource_type": clean_label,
            "saved_absolute_path": target,
            "file_size_bytes": written,
            "sha256": _sha256_of(target),
        }, indent=2)
    except requests.RequestException as exc:
        if os.path.exists(target):
            os.remove(target)
        return _error(f"transfer failed: {type(exc).__name__}")
    except Exception as exc:
        return _error(f"download handling failed: {exc}")


def _sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _error_body(response, limit: int = 400) -> str:
    """XNAT answers failures with an XML fault document -- surface it."""
    try:
        return (response.text or "").strip().replace("\n", " ")[:limit]
    except Exception:
        # Intentional: this only decorates an error we have already decided to
        # report. Failing to read the detail must not replace the real failure
        # with a second one, so an empty detail is the honest fallback.
        return ""


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_upload_imaging_resource(
    experiment_id: str, scan_id: str, local_file_path: str,
    resource_label: str = "PROCESSED",
) -> str:
    """
    PUT a local file into a scan's file list on the archive.

    Streams the file instead of reading it into memory, and returns the server's
    own error body on failure, because XNAT explains rejections in XML that is
    otherwise lost. Some XNAT builds require the full
    /data/projects/.../subjects/... path for writes; if that is your error the
    response text says so.
    """
    missing = _require_session()
    if missing:
        return missing

    clean_exp, err = _safe_id(experiment_id, "experiment_id")
    if err:
        return _error(err)
    clean_scan, err = _safe_id(scan_id, "scan_id")
    if err:
        return _error(err)
    clean_label, err = _safe_id(resource_label, "resource_label")
    if err:
        return _error(err)

    expanded_path = os.path.abspath(os.path.expanduser(local_file_path))
    if not os.path.isfile(expanded_path):
        return _error(f"local file not found: '{expanded_path}'")

    filename = os.path.basename(expanded_path)
    size = os.path.getsize(expanded_path)
    url = (f"{_xnat_base_url}/data/experiments/{clean_exp}/scans/{clean_scan}"
           f"/files/{quote(filename)}?content=PREARCHIVED_FILE")

    try:
        with open(expanded_path, "rb") as source:
            response = _xnat_session.put(
                url, data=source,
                headers={"Content-Type": "application/octet-stream",
                         "Content-Length": str(size)},
                timeout=600,
            )
    except requests.RequestException as exc:
        return _error(f"upload failed: {type(exc).__name__}")

    if response.status_code in (200, 201, 202):
        return json.dumps({
            "status": "UPLOAD_ACCEPTED",
            "experiment_id": clean_exp,
            "scan_id": clean_scan,
            "resource_label": clean_label,
            "filename": filename,
            "bytes_sent": size,
            "sha256": _sha256_of(expanded_path),
            "server_response": _error_body(response, 300),
        }, indent=2)

    return json.dumps({
        "status": "UPLOAD_REJECTED",
        "http_status": response.status_code,
        "target_url": url,
        "server_message": _error_body(response) or "(empty response body)",
    }, indent=2)


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_verify_resource_integrity(
    experiment_id: str, scan_id: str,
    resource_label: str, local_file_path: str
) -> str:
    """
    Compare a local file against the archive's catalogue entry for that scan.

    Renamed from xnat_verify_checksum_integrity: XNAT's default file listing
    exposes name, size and URL but no digest, so this compares name and byte
    size and reports the local SHA-256 for your own records.
    """
    expanded_path = os.path.abspath(os.path.expanduser(local_file_path))
    if not os.path.isfile(expanded_path):
        return _error(f"local file not found: '{expanded_path}'")

    clean_exp, err = _safe_id(experiment_id, "experiment_id")
    if err:
        return _error(err)
    clean_scan, err = _safe_id(scan_id, "scan_id")
    if err:
        return _error(err)
    clean_label, err = _safe_id(resource_label, "resource_label")
    if err:
        return _error(err)

    records, err = _get_json(
        f"/data/experiments/{clean_exp}/scans/{clean_scan}"
        f"/resources/{clean_label}/files", {"format": "json"},
    )
    if err:
        return _error(err)

    local_name = os.path.basename(expanded_path)
    local_size = os.path.getsize(expanded_path)
    match = next(
        (r for r in records
         if str(r.get("Name", "")).endswith(local_name)), None
    )
    server_size = int(match.get("Size", 0) or 0) if match else None
    # Bound the list before the payload is built, so the count below describes the
    # same list the slice produced rather than a second, subtly different one.
    others = [r.get("Name") for r in records if r is not match]

    return json.dumps({
        "local_file": expanded_path,
        "local_size_bytes": local_size,
        "local_sha256": _sha256_of(expanded_path),
        "file_located_on_server": bool(match),
        "server_entry": {
            k: match.get(k) for k in ("Name", "Size", "URI", "contentType")
        } if match else None,
        "size_matches": (server_size == local_size) if match else False,
        "other_files_in_resource": others[:50],
        # Without these two the list reads as the complete contents of the
        # resource, and a 51st file -- which is exactly where a second, different
        # NIFTI would hide -- is invisible rather than reported as unseen.
        "other_files_total": len(others),
        "other_files_truncated": len(others) > 50,
    }, indent=2)


@mcp.tool()
@archive_gate.guard('xnat')
def xnat_trigger_archive_automation(
    pipeline_name: str, experiment_id: str, dry_run: bool = False
) -> str:
    """
    Trigger a server-side XNAT Container Service pipeline on one experiment.

    Non-2xx is reported as a failure with the server's message -- it used to be
    dressed up as "TRIGGER_COMMAND_ROUTED", which read like a success. Set
    dry_run=True to see the URL without posting to it.
    """
    missing = _require_session()
    if missing:
        return missing

    clean_exp, err = _safe_id(experiment_id, "experiment_id")
    if err:
        return _error(err)
    clean_pipeline, err = _safe_id(pipeline_name, "pipeline_name")
    if err:
        return _error(err)

    url = (f"{_xnat_base_url}/data/experiments/{clean_exp}"
           f"/pipelines/{clean_pipeline}/trigger")
    if dry_run:
        return json.dumps({"status": "DRY_RUN", "would_post_to": url}, indent=2)

    try:
        response = _xnat_session.post(url, timeout=60)
    except requests.RequestException as exc:
        return _error(f"trigger request failed: {type(exc).__name__}")

    if response.status_code in (200, 201, 202):
        return json.dumps({
            "status": "PIPELINE_TRIGGERED",
            "pipeline": clean_pipeline,
            "target_session": clean_exp,
            "http_status": response.status_code,
            "server_response": _error_body(response, 300),
        }, indent=2)

    return json.dumps({
        "status": "TRIGGER_FAILED",
        "pipeline": clean_pipeline,
        "target_session": clean_exp,
        "http_status": response.status_code,
        "server_message": _error_body(response) or "(empty response body)",
        "hint": "404 usually means the pipeline is not registered for this "
                "experiment's project; 403 means your user lacks the "
                "pipeline-run privilege.",
    }, indent=2)


def _require_https(url: str, label: str):
    """Return None if `url` is an https endpoint, else an error string."""
    if not url or not url.strip():
        return _error(f"{label} is not configured. Set it in your environment "
                      f"-- this tool will not guess a LONI endpoint, because a wrong "
                      f"one leaks your credentials.")
    if urlparse(url.strip()).scheme != "https":
        return _error(f"{label} must use https:// (got '{url}').")
    return None


def _load_loni_credentials():
    """Decrypt the local vault. Returns (username, password) or (None, error)."""
    resolved_key = key_path()
    resolved_vault = loni_vault_path()
    if not os.path.isfile(resolved_key):
        return None, f"Error: decryption key not found at '{resolved_key}'."
    if not os.path.isfile(resolved_vault):
        return None, f"Error: credential vault not found at '{resolved_vault}'."
    try:
        with open(resolved_key, "rb") as key_handle:
            key = key_handle.read()
        with open(resolved_vault, "rb") as vault_handle:
            blob = vault_handle.read()
        try:
            payload = json.loads(Fernet(key).decrypt(blob).decode("utf-8"))
        except Exception:
            return None, ("Error: could not decrypt the LONI vault. The key at "
                          f"'{resolved_key}' does not match this vault, or the "
                          "vault is corrupt.")
        username = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))
        if not username or not password:
            return None, "Error: decrypted vault lacks 'username' or 'password'."
        return (username, password), None
    except OSError as exc:
        return None, f"Error: could not read credential files: {exc}"


def _probe_session(session) -> dict:
    """
    Ask a page that only resolves when authenticated who we are.

    Falls back to inspecting the login response itself when LONI_VERIFY_URL is
    unset, and says so -- an unverified session must not be reported as active.
    """
    verify_url = os.environ.get("LONI_VERIFY_URL", "").strip()
    if not verify_url:
        return {"verified": False,
                "note": "Set LONI_VERIFY_URL to a page that only resolves when "
                        "logged in for a real confirmation."}
    problem = _require_https(verify_url, "LONI_VERIFY_URL")
    if problem:
        return {"verified": False, "error": problem}
    try:
        # NET-EXEMPT: operator-configured host -- LONI_VERIFY_URL is an env value the
        # operator set and _require_https accepted above. Following redirects is how
        # a login-gated page behaves; the model never supplies this URL.
        probe = session.get(verify_url, timeout=30, allow_redirects=True)
        return {
            "verified": True,
            "status_code": probe.status_code,
            "final_url": probe.url,
            "looks_like_login_page": (
                "login" in probe.url.lower()
                or "sign in" in probe.text[:2000].lower()
            ),
        }
    except requests.RequestException as exc:
        return {"verified": False,
                "error": f"verification request failed: {type(exc).__name__}"}


@mcp.tool()
@archive_gate.guard('loni')
def loni_establish_portal_session(login_url: str = "") -> str:
    """
    Authenticate against LONI IDA and cache the session for later downloads.

    The login endpoint is NOT hardcoded -- set LONI_LOGIN_URL (or pass
    login_url) to your institution's real LONI form endpoint, https only.
    Credentials come from the Fernet-encrypted vault (default
    ~/.mcp_loni_vault.enc; moved by security.archive_credentials.loni_vault)
    and are never echoed back.

    If your institution's SSO blocks password posts, set LONI_SESSION_COOKIE
    instead ('name=value;name=value' copied from a browser session).
    """
    global _loni_session

    # NET-EXEMPT: operator-configured host -- every URL this session is later given
    # comes from an LONI_* env var that _require_https has already accepted.
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/125.0 Safari/537.36"
    })

    cookie_header = os.environ.get("LONI_SESSION_COOKIE", "").strip()
    if cookie_header:
        for pair in cookie_header.split(";"):
            if "=" in pair:
                name, _, value = pair.partition("=")
                session.cookies.set(name.strip(), value.strip())
        _loni_session = session
        return json.dumps({
            "status": "SESSION_LOADED_FROM_COOKIE",
            "cookies_recorded": len(session.cookies),
            "verification": _probe_session(session),
        }, indent=2)

    endpoint = (login_url or os.environ.get("LONI_LOGIN_URL", "")).strip()
    problem = _require_https(endpoint, "LONI_LOGIN_URL")
    if problem:
        return problem

    creds, err = _load_loni_credentials()
    if err:
        return _error(err)
    username, password = creds

    try:
        print("Posting LONI credentials to the configured endpoint...",
              file=sys.stderr)
        # NET-EXEMPT: operator-configured host -- LONI_LOGIN_URL, https-enforced
        # above. A login POST that does not follow the portal's own redirect leaves
        # the session unusable, and the model does not choose this endpoint.
        response = session.post(
            endpoint,
            data={"userName": username, "password": password, "action": "login"},
            timeout=30,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        return _error(f"could not reach the login endpoint: {type(exc).__name__}")
    finally:
        password = None
        creds = None

    # A login form that bounces you back still returns HTTP 200, so look at
    # where we ended up and what came back rather than trusting the status.
    body = response.text[:4000].lower()
    bounced = (
        "login" in (response.url or "").lower()
        or "signin" in (response.url or "").lower()
        or "invalid" in body or "denied" in body or "incorrect" in body
    )

    verification = _probe_session(session)
    if bounced:
        verification["login_response_looks_like_form"] = True

    if verification.get("looks_like_login_page"):
        return json.dumps({
            "status": "AUTHENTICATION_NOT_CONFIRMED",
            "cookies_recorded": len(session.cookies),
            "verification": verification,
            "hint": "Use LONI_SESSION_COOKIE if your institution requires SSO.",
        }, indent=2)

    if not verification.get("verified"):
        return json.dumps({
            "status": "SESSION_UNVERIFIED",
            "cookies_recorded": len(session.cookies),
            "login_final_url": response.url,
            "verification": verification,
        }, indent=2)

    _loni_session = session
    return json.dumps({
        "status": "SESSION_ACTIVE",
        "authenticated_user": username,
        "cookies_recorded": len(session.cookies),
        "verification": verification,
    }, indent=2)


@mcp.tool()
@archive_gate.guard('loni')
def loni_parse_download_manifest(manifest_csv_path: str) -> str:
    """
    Turn a LONI dashboard 'export search results' CSV into a download queue.

    Normalises the column-name variants LONI emits (Subject / Subject ID / PTID,
    Image ID / Scan ID / ImageUID) and caps the returned preview at 100 rows so a
    50,000-row manifest does not blow up the context window.
    """
    expanded_path = os.path.abspath(os.path.expanduser(manifest_csv_path))
    if not os.path.isfile(expanded_path):
        return _error(f"manifest not found: '{expanded_path}'")

    try:
        queue_items = []
        skipped = 0
        with open(expanded_path, mode="r", encoding="utf-8-sig",
                  errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                return _error("the CSV has no header row.")
            for index, row in enumerate(reader, start=1):
                clean = {
                    (k or "").strip().lower(): (v or "").strip()
                    for k, v in row.items()
                }
                subject_id = (clean.get("subject")
                              or clean.get("subject id")
                              or clean.get("ptid") or "")
                scan_id = (clean.get("image id") or clean.get("scan id")
                           or clean.get("imageuid") or "")
                modality = (clean.get("modality")
                            or clean.get("description") or "MR")

                if subject_id and scan_id:
                    queue_items.append({
                        "queue_index": index,
                        "subject_id": subject_id,
                        "scan_id": scan_id,
                        "modality": modality,
                    })
                else:
                    skipped += 1

        return json.dumps({
            "manifest_source": expanded_path,
            "total_records_parsed": len(queue_items),
            "rows_skipped_missing_ids": skipped,
            "download_queue_preview": queue_items[:100],
            "truncated": len(queue_items) > 100,
        }, indent=2)
    except Exception as exc:
        return _error(f"manifest parsing failed: {exc}")


@mcp.tool()
@archive_gate.guard('loni')
def loni_download_volume_package(
    subject_id: str, scan_id: str, dest_dir: str = "./loni_downloads"
) -> str:
    """
    Stream one image package from LONI IDA to disk using the cached session.

    The download URL is NOT hardcoded. Set LONI_DOWNLOAD_URL_TEMPLATE to a
    template containing {scan_id} and {subject_id}, e.g.
    'https://ida.loni.usc.edu/download/package.do?imageUid={scan_id}&ptid={subject_id}'.
    Call loni_establish_portal_session first.

    Rejects responses that are not zip archives -- what an expired session or a
    missing DUA looks like -- deletes the bad file, and shows you the first 400
    bytes so you can tell which one it was.
    """
    if _loni_session is None:
        return (_error("no active LONI session. Call loni_establish_portal_"
                "session first."))

    template = os.environ.get("LONI_DOWNLOAD_URL_TEMPLATE", "").strip()
    if not template:
        return (_error("LONI_DOWNLOAD_URL_TEMPLATE is not set. Set it to your "
                "LONI package URL containing {scan_id} and {subject_id}."))
    problem = _require_https(template, "LONI_DOWNLOAD_URL_TEMPLATE")
    if problem:
        return problem
    if "{scan_id}" not in template or "{subject_id}" not in template:
        return (_error("LONI_DOWNLOAD_URL_TEMPLATE must contain both "
                "{scan_id} and {subject_id}."))

    safe_subject = "".join(c for c in str(subject_id) if c.isalnum() or c in "-_.")
    safe_scan = "".join(c for c in str(scan_id) if c.isalnum() or c in "-_.")
    if not safe_subject or not safe_scan:
        return _error("subject_id and scan_id must be alphanumeric.")

    expanded_dir = os.path.abspath(os.path.expanduser(dest_dir))
    os.makedirs(expanded_dir, exist_ok=True)
    target = os.path.join(
        expanded_dir, f"LONI_Sub_{safe_subject}_Scan_{safe_scan}.zip"
    )
    url = template.format(scan_id=safe_scan, subject_id=safe_subject)

    try:
        written = 0
        # NET-EXEMPT: operator-configured host -- LONI_DOWNLOAD_URL_TEMPLATE,
        # https-enforced above, with only the scan and subject ids substituted.
        # LONI redirects package requests to its file host, and the code below
        # inspects the final URL for a login redirect rather than trusting it.
        with _loni_session.get(url, stream=True, timeout=180,
                          allow_redirects=True) as response:
            if response.status_code != 200:
                return (_error(f"LONI returned HTTP {response.status_code}. "
                        f"Check DUA access for subject {safe_subject}."))
            if "login" in (response.url or "").lower():
                return (_error("redirected to a login page -- the session has "
                        "expired. Re-run loni_establish_portal_session."))

            with open(target, "wb") as sink:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        sink.write(chunk)
                        written += len(chunk)
                    if written > 20 * 1024 * 1024 * 1024:
                        return _error("download exceeded the 20 GB safety cap.")

        if written == 0:
            os.remove(target)
            return _error("LONI returned an empty body.")

        if not zipfile.is_zipfile(target):
            with open(target, "rb") as probe:
                head = probe.read(400).decode("utf-8", errors="replace")
            os.remove(target)
            return (_error("the response is not a zip archive and was deleted. "
                    "Usually an expired session or a missing DUA. First bytes "
                    f"were: {head[:400]!r}"))

        return json.dumps({
            "status": "DOWNLOAD_COMPLETE",
            "subject_id": safe_subject,
            "scan_id": safe_scan,
            "saved_absolute_path": target,
            "file_size_bytes": written,
            "verified_as_zip": True,
        }, indent=2)
    except requests.RequestException as exc:
        if os.path.exists(target):
            os.remove(target)
        return _error(f"transfer failed: {type(exc).__name__}: {exc}")
    except Exception as exc:
        return _error(f"download handling failed: {exc}")


def _inside(directory: str, candidate: str) -> bool:
    """True if `candidate` resolves inside `directory` (Windows-drive safe)."""
    try:
        return os.path.commonpath(
            [os.path.abspath(candidate), os.path.abspath(directory)]
        ) == os.path.abspath(directory)
    except ValueError:
        # Different drives on Windows -- definitely not inside.
        return False


@mcp.tool()
@archive_gate.guard('loni')
def loni_extract_and_verify_package(
    archive_zip_path: str, extract_dest_dir: str = "./loni_extracted"
) -> str:
    """
    Unpack a LONI archive and catalogue its contents by file type.

    Reports total bytes and a per-extension breakdown so you can see whether you
    got a DICOM series, a NIfTI, or just a README. Extraction is confined to
    extract_dest_dir and entries that resolve outside it are dropped.
    """
    expanded_zip = os.path.abspath(os.path.expanduser(archive_zip_path))
    if not os.path.isfile(expanded_zip):
        return _error(f"archive not found: '{expanded_zip}'")
    if not zipfile.is_zipfile(expanded_zip):
        return _error(f"'{expanded_zip}' is not a valid zip archive.")

    expanded_dest = os.path.abspath(os.path.expanduser(extract_dest_dir))
    os.makedirs(expanded_dest, exist_ok=True)

    try:
        with zipfile.ZipFile(expanded_zip, "r") as archive:
            members = [m for m in archive.namelist() if not m.endswith("/")]

        # Bounded, containment-checked extraction instead of extractall().
        # extractall() is genuinely correct about '..' and drive letters, but it
        # bounds nothing: a 65 KB zip whose members declare 67 MB is written to
        # disk without complaint. That is a quota problem, not a traversal one,
        # and this archive came from a portal download.
        _count, _written, extract_problem = safe_extract_archive(
            expanded_zip, expanded_dest, max_total_bytes=512 * 1024 * 1024)
        if extract_problem:
            return (_error("archive refused and nothing was extracted: "
                    f"{extract_problem}"))

        by_extension = {}
        manifest = []
        total_bytes = 0
        escaped = 0
        for member in members:
            absolute = os.path.abspath(os.path.join(expanded_dest, member))
            # extractall already strips '..' and drive letters; this is a
            # second check that nothing landed outside the destination.
            if not _inside(expanded_dest, absolute):
                escaped += 1
                continue
            size = os.path.getsize(absolute) if os.path.isfile(absolute) else 0
            total_bytes += size
            ext = os.path.splitext(member)[1].lower() or "(none)"
            by_extension[ext] = by_extension.get(ext, 0) + 1
            manifest.append({
                "filename": os.path.basename(member),
                "absolute_path": absolute,
                "size_bytes": size,
            })

        payload = {
            "status": "EXTRACTION_COMPLETE",
            "archive_source": expanded_zip,
            "destination_directory": expanded_dest,
            "total_files_unpacked": len(manifest),
            "total_bytes": total_bytes,
            "files_by_extension": by_extension,
            "unpacked_files_catalog": manifest[:100],
        }
        if len(manifest) > 100:
            payload["truncated"] = True
        if escaped:
            payload["entries_skipped_outside_destination"] = escaped
        return json.dumps(payload, indent=2)
    except Exception as exc:
        return _error(f"extraction failed: {exc}")



# Guard every tool this server registered. Called here rather than at the
# top because the input schema is computed at registration: installing against
# an empty table wraps nothing and leaves each later tool bare until the
# first call re-wrapped it. meta_tools is left at its default, so the six
# guardrail levers appear once, on rag-tools, instead of 108 times across
# every client's tool list -- they all act on one shared ledger anyway.
policy_guard.install(mcp, "imaging-archives")
if __name__ == "__main__":
    mcp.run(transport="stdio")
