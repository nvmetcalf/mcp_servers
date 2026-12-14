"""policy_guard.py -- the layer that makes a RAG guardrail cost something.

WHY THIS MODULE EXISTS
----------------------
Before it, a guardrail was a string. `content_type="guardrail"` labelled a
corpus entry, `rag_search_hybrid` could surface it, and `clinerules.txt` asked
nicely. Every one of those is advisory, and the advisory had two independent
bypasses, both silent:

  1. RETRIEVAL BYPASS. Nothing forced a search. An agent that never called
     `rag_search_*` never saw the rule, and nothing downstream could tell that
     the step had been skipped.
  2. COMPLIANCE BYPASS. An agent that DID see the rule could still make the
     call. `loni_extract_and_verify_package` extracts whatever you hand it,
     guardrail or not. Text in context cannot refuse a tool call; only the tool
     can.

So enforcement moved out of the prompt and into the server. This module is
loaded by all eighteen servers and refuses calls, not sentences.

THE TWO PLACES IT HOOKS, AND WHY BOTH
-------------------------------------
`install(mcp, server_name)` does two separate jobs at two separate layers:

  * the registered FUNCTION is wrapped -- in the SDK's tool table, which is what
    the protocol path dispatches through. Wrapping was measured, not assumed
    (_scratch/wrap_probe.py): the generated JSON schema, the description, the
    async flag and the signature are byte-identical wrapped vs unwrapped, so the
    client cannot tell a guarded tool from an unguarded one.
    What the wrapper does NOT cover: a script that imports one of these modules
    and calls the function by name. The wrap replaces the table entry, not the
    module global, so the module attribute is still the original unwrapped
    function and a direct in-process call skips the rule check. Measured, and
    re-measured on every suite run, by _check_policy_wiring.py. Anything that has
    to be guarded must be reached through the server; the shell has always been
    outside, and so has an import.
  * `MCPServer.call_tool` is wrapped as a COVERAGE ASSERTION. It does not
    re-evaluate rules; it checks that the tool about to run carries the guard.
    A tool registered before `install()`, or via a path this module does not
    patch, is refused as UNGUARDED_TOOL rather than running unchecked. That
    closes "someone added a tool and forgot", which is the way an enforcement
    layer rots.

The split is deliberate: one evaluator means one ledger entry per call, and a
second net that cannot disagree with the first.

WHAT IS ACTUALLY GUARANTEED, AND WHAT IS NOT
--------------------------------------------
Guaranteed: no tool call reaching any of these eighteen MCP servers can execute
a body that an active guardrail refuses. Not "is discouraged from" -- the body
is not entered, and the refusal is returned as a tool error the client sees.

NOT guaranteed, and it would be a lie to claim it:

  * THE SHELL IS OUTSIDE. `run_commands` is a native client tool, not one of
    these servers. An agent with a shell can `python -c` the same arithmetic the
    guard refused. Nothing running inside a process can prevent what the same
    user can start in another process. What this module does about that is make
    it *visible*: every refusal is recorded with the rule it enforced, so a
    session that refused-and-then-worked-around is an auditable pattern rather
    than an invisible one.
  * THE SIGNING KEY IS LOCAL. Records are HMAC-signed with a per-machine key so
    a remote contributor's shard cannot become an active rule here, and so local
    tampering leaves evidence. It is not a defence against whoever owns this
    disk: they can read the key and the log and rewrite both. The chain makes
    tampering *detectable*, not *impossible*, and `rag_guardrail_audit` reports
    the break rather than serving a quietly-edited policy.
  * A RULE CAN ONLY SEE CALLS AND ARGUMENTS. It cannot read a tool's RESULT. So
    "audit the PDF before extracting it" is enforceable as *the call happened
    with a matching path*; "…and confirmed it is not a scan" is not, and is left
    to the model. Guardrails state which of the two they claim.

Fail-closed, in the one direction that is safe: a policy log that fails chain
verification denies every guarded call on that server until an operator
resolves it. An ABSENT policy is not a fault -- a fresh checkout has no rules
and self-seeds the shipped defaults -- but a DAMAGED one is what tampering looks
like, and "could not read the rules, proceeding anyway" is the sentence this
module was written to make unsayable.
"""

import fnmatch
import functools
import hashlib
import hmac
import inspect
import io
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _workspace  # noqa: E402

try:  # the SDK's anticipated-tool-failure error; see _denial_error
    from mcp.server.mcpserver.exceptions import ToolError as _ToolError
except ImportError as _sdk_exc:  # a checkout with no SDK still evaluates policy
    _ToolError = None
    sys.stderr.write("policy_guard: mcp ToolError unavailable (%s); denials will "
                     "raise RuntimeError instead\n" % _sdk_exc)

POLICY_VERSION = 1
GUARD_ATTR = "_policy_guarded"
GUARD_SERVER_ATTR = "_policy_guard_server"
GUARD_TOOL_ATTR = "_policy_guard_tool"

EFFECTS = ("deny", "require_prior_call")
SEVERITIES = ("block", "warn")

# Where an in-force rule came from, recorded on the ledger rather than inferred.
# `proposal` and `rag_note` mean the text arrived from the shared space; the
# accept that made it live still happened here, and `author` says who did it.
ORIGINS = ("shipped_default", "local", "proposal", "rag_note")


# The closed predicate set. Every one is a comparison this file implements; none
# of them is an expression, a regex, or anything handed to a parser. A guardrail
# language that could evaluate caller-supplied code would be a remote code
# execution endpoint wearing a safety hat, which is the exact thing exec_guard.py
# exists to stop elsewhere in this project.
PREDICATES = ("always", "arg_present", "arg_absent", "arg_equals",
              "arg_not_equals", "arg_glob", "arg_in", "arg_path_outside_scratch")

# States, and the difference that decides whether calls are refused.
# UNINITIALIZED is only reachable before the first bootstrap attempt.
STATES = ("UNINITIALIZED", "BOOTSTRAPPED", "OK", "BROKEN", "UNWRITABLE")

# A policy that cannot be read denies everything guarded. A policy that cannot be
# WRITTEN does not: rules still evaluate from what was read, and refusing all
# work because a log could not be appended would be a denial of service wearing
# the mask of a security control.
FAIL_CLOSED_STATES = ("BROKEN",)

# How long a loaded policy is trusted before the ledger is re-read and re-verified.
# Bounded staleness, not a watcher: a rule added in another process lands here
# within this window without a poll thread, and the chain is re-verified on every
# reload, so a hand-edit surfaces within it too.
_CACHE_TTL_SECONDS = 2.0

_LEDGER_TAIL_DEFAULT = 400
_LOCK_ATTEMPTS = 40
_LOCK_SLEEP = 0.05
# A lock older than this belongs to a process that died holding it. Every write
# under the lock is one small append plus one fsync, so no live holder is ever
# anywhere near this slow; the number is a ceiling on outage, not a tuning knob.
_LOCK_STALE_SECONDS = 30.0

# Reentrant because write_record holds it while calling invalidate_cache. A plain
# Lock here deadlocks the first time any rule is authored, on the same thread.
_thread_lock = threading.RLock()

# The loaded policy, or None. Module-level because eighteen servers in one process
# (the verification gates import several) must not each re-read and re-verify the
# ledger on every call.
_cache = None

# server_name -> the MCPServer it was installed on, and tool identity -> the
# wrapper. Both exist so `install` is idempotent and so coverage_report can name
# what is NOT covered rather than staying silent about it.
_installed = {}
_wrapped = {}



# --------------------------------------------------------------------------
# where the policy lives, and the key that signs it
# --------------------------------------------------------------------------

def _resolved_dirs():
    """(policy_dir, proposals_dir, problem).

    The policy lives beside the RAG index so one config edit moves the whole
    footprint together, and so `collaboration.local_index_dir`'s existing refusal
    of network shares applies here too -- a hash-chained append-only log over SMB
    is a chain that forks under contention.

    Resolved through _mcp_config rather than a hand-spelled path, because a bare
    relative name resolves against the process CWD and scatters files wherever a
    server happened to be launched. If mcp_config.json is absent the fallback is
    inside the repo, so a checkout with no RAG setup still enforces.

    MCP_POLICY_DIR (and optionally MCP_POLICY_PROPOSALS, then MCP_POLICY_KEY)
    redirect the whole footprint elsewhere. That is a test seam, and it is also
    the supported way to run a second, isolated enforcement domain on the same
    machine; it is honoured before the config is read so a test cannot be
    silently overridden by whatever mcp_config.json says.
    """
    override = (os.environ.get("MCP_POLICY_DIR") or "").strip()
    if override:
        proposals = (os.environ.get("MCP_POLICY_PROPOSALS") or "").strip() \
            or os.path.join(override, "proposals")
        return override, proposals, ""
    local_fallback, shared_fallback = _fallback_dirs()

    try:
        import _mcp_config
    except ImportError as exc:  # no config here; the fallback still enforces
        return local_fallback, shared_fallback, (
            "policy_guard could not import _mcp_config (%s: %s); using the "
            "in-repo policy directory" % (type(exc).__name__, exc))
    # _mcp_config rather than _rag_config on purpose. _rag_config imports
    # gpu_plan, which probes nvidia-smi, so a guardrail whose whole job is to
    # still enforce when everything else has failed was depending on a GPU probe
    # to find its own directory. _mcp_config is stdlib-only.
    try:
        cfg, _source, err = _mcp_config.load()
    except Exception as exc:  # noqa: BLE001 - a broken config must not kill a server
        return local_fallback, shared_fallback, (
            "mcp_config.json could not be read (%s: %s); using the in-repo "
            "policy directory" % (type(exc).__name__, exc))
    if err:
        return local_fallback, shared_fallback, err
    co = (cfg or {}).get("collaboration", {}) or {}
    local = (co.get("local_index_dir") or "").strip()
    shared = (co.get("shared_dir") or "").strip()
    base = _mcp_config.resolve(cfg, local) if local else local_fallback
    proposals = (os.path.join(_mcp_config.resolve(cfg, shared),
                              "policy_proposals")
                 if shared else shared_fallback)
    return base, proposals, ""


def _fallback_dirs():
    return (_workspace.join("rag_store", "local", "policy"),
            _workspace.join("rag_store", "shared", "policy_proposals"))


def policy_dir(create=False):
    directory, _proposals, _problem = _resolved_dirs()
    if create and not os.path.isdir(directory):
        try:
            os.makedirs(directory)
        except OSError:
            return directory, False
    return directory, True


def proposals_dir(create=False):
    _directory, proposals, problem = _resolved_dirs()
    if problem or not proposals:
        return proposals or "", problem or "no proposal directory resolved"
    if create and not os.path.isdir(proposals):
        try:
            os.makedirs(proposals)
        except OSError as exc:
            return proposals, "cannot create %s: %s" % (proposals, exc)
    return proposals, ""


def log_path():
    directory, _ok = policy_dir(create=True)
    return os.path.join(directory, "guardrail_log.jsonl")


def ledger_path():
    directory, _ok = policy_dir(create=True)
    return os.path.join(directory, "decision_log.jsonl")


def key_path():
    """Where the signing key lives.

    Precedence: MCP_POLICY_KEY first (test seam, honoured before the config is
    read so a test cannot be silently overridden by whatever rag_config.json
    says), then security.policy_guard.key_path in rag_config.json, then
    ~/.mcp_policy_key.key -- the location every machine used before the config
    key existed, and what an empty or absent key still means. The config read
    is guarded the way policy_dir() guards its own: a checkout with no rag
    config must still enforce, and must still boot.
    """
    override = (os.environ.get("MCP_POLICY_KEY") or "").strip()
    if override:
        return override
    default = os.path.join(os.path.expanduser("~"), ".mcp_policy_key.key")
    try:
        import _rag_config
        return _rag_config.configured_path("security.policy_guard.key_path",
                                           default)
    except Exception:  # noqa: BLE001 - rag config is optional here; the default key location still enforces
        return default



def signing_key(create=True):
    """(key_bytes, None) or (None, error).

    The key proves a record was written on this machine. It is not a secret from
    this machine's owner, who can read it; it is a secret from every other
    contributor's shard, which is the boundary that matters, because what is being
    defended is "someone else's contribution silently blocks my tools".
    """
    path = key_path()
    if os.path.isfile(path):
        try:
            with io.open(path, "rb") as handle:
                raw = handle.read().strip()
        except OSError as exc:
            return None, "cannot read %s: %s" % (path, exc)
        if len(raw) < 32:
            return None, ("%s is too short to be a signing key (%d bytes); "
                          "refusing to treat a truncated key as valid"
                          % (path, len(raw)))
        return raw, None
    if not create:
        return None, "no signing key at %s" % path
    try:
        token = os.urandom(32).hex().encode("ascii")
    except NotImplementedError:  # a platform without os.urandom has no safe key
        return None, "os.urandom unavailable, so no signing key can be made"
    try:
        # O_EXCL so two servers bootstrapping at once cannot each invent a
        # different key and then disagree about what is signed.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, token + b"\n")
        finally:
            os.close(fd)
    except FileExistsError:
        return signing_key(create=False)
    except OSError as exc:
        return None, "cannot create %s: %s" % (path, exc)
    return token, None


def key_id():
    """Which key signed a record, so a rotated key reads as a rotation rather
    than as an unexplained verification failure."""
    key, _problem = signing_key(create=False)
    if not key:
        return ""
    return hashlib.sha256(key).hexdigest()[:12]


# --------------------------------------------------------------------------
# canonical bytes, record hashes, signatures, and the chain
# --------------------------------------------------------------------------

def canonical(obj) -> bytes:
    """Deterministic JSON bytes.

    sort_keys and tight separators are what make a recorded hash survive a round
    trip through a different Python. Without sort_keys the same dict can hash two
    ways depending on insertion order, and every chain check becomes a coin flip
    on dict construction order.
    """
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8", "replace")


# The fields a record carries that are DERIVED from it rather than part of what
# it asserts. `sig` is the only one that has to be excluded: it is a signature
# OVER the digest, so including it would make the digest a function of itself.
# `record_sha` is the digest. Everything else -- including `key_id` -- is inside
# the hash, so a record cannot be relabelled as having been signed by a
# different key without breaking its digest.
#
# This set is the whole contract between write_record and _verify_chain. When
# write_record learns a new derived field, it must either be set BEFORE the
# digest is taken (so it is covered) or listed here (so it is excluded). A field
# added after the digest and not listed here makes every record on every machine
# fail verification, which is a total lockout, not a subtle bug.
DIGEST_EXCLUDED = frozenset(("record_sha", "sig"))


def record_sha(record) -> str:
    body = {field: value for field, value in record.items()
            if field not in DIGEST_EXCLUDED}
    return hashlib.sha256(canonical(body)).hexdigest()


def sign(key: bytes, digest: str) -> str:
    return hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()


def verify_sig(key: bytes, digest: str, signature: str) -> bool:
    if not signature:
        return False
    return hmac.compare_digest(sign(key, digest), signature)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_records(path):
    """(records, torn_tail, problem).

    A trailing line with no newline is dropped rather than trusted: it is what a
    writer killed mid-append leaves behind, and the shared-log convention here is
    that a reader drops an incomplete trailing record. A parse failure anywhere
    EARLIER is not a torn tail, it is damage, and comes back as a problem.
    """
    if not os.path.isfile(path):
        return [], False, ""
    try:
        with io.open(path, "r", encoding="utf-8", newline="") as handle:
            raw = handle.read()
    except OSError as exc:
        return [], False, "cannot read %s: %s" % (path, exc)
    if not raw.strip():
        return [], False, ""
    torn = not raw.endswith("\n")
    lines = raw.split("\n")
    if torn:
        lines = lines[:-1]
    out = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError as exc:
            return out, torn, ("record %d of %s is not valid JSON: %s"
                               % (number, os.path.basename(path), exc))
    return out, torn, ""


def _acquire_lock(path):
    """Take `<path>.lock`. '' means held; the caller MUST call _release_lock.

    Eighteen server processes share these logs, and each record depends on the
    previous one through the chain, so two writers that both read the old head and
    both append produce a fork -- and a fork reads as tampering, which denies
    every guarded call. The lock is what prevents that; the bounded retry is what
    stops a lock left behind by a killed process from hanging a tool call forever.
    """
    directory = os.path.dirname(path) or "."
    if not os.path.isdir(directory):
        try:
            os.makedirs(directory)
        except OSError as exc:
            return "cannot create %s: %s" % (directory, exc)
    lock = path + ".lock"
    for _attempt in range(_LOCK_ATTEMPTS):
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(lock) > _LOCK_STALE_SECONDS:
                    os.remove(lock)  # a lock older than any write is a corpse
                    continue
            except OSError:
                pass  # someone else stole it, or it just vanished; retry
            time.sleep(_LOCK_SLEEP)
            continue
        except OSError as exc:
            return "cannot take %s: %s" % (lock, exc)
        try:
            os.write(fd, ("%d %s" % (os.getpid(), now_iso())).encode("ascii"))
        finally:
            os.close(fd)
        return ""
    return ("could not acquire %s within %.1fs; nothing was written"
            % (lock, _LOCK_ATTEMPTS * _LOCK_SLEEP))


def _release_lock(path):
    try:
        os.remove(path + ".lock")
    except OSError as exc:
        # Loud but not fatal: the stale-lock age out is the backstop, and
        # pretending the release succeeded would hide a permissions problem that
        # will bite on the next write too.
        sys.stderr.write("policy_guard: could not release %s.lock: %s (it ages "
                         "out after %gs)\n" % (path, exc, _LOCK_STALE_SECONDS))


def _append_line(path, line):
    """One buffered append, fsynced. '' means on disk."""
    try:
        with open(path, "ab") as handle:
            handle.write(line.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        return "cannot append to %s: %s" % (path, exc)
    return ""


def _head_file(path):
    return path + ".head"


def _read_head(path):
    """Cached (seq, prev_sha) for the last record, or None if unusable.

    Without this, every logged decision re-read and re-hashed the whole ledger --
    O(n) per call, so the audit trail would make the guard the slowest part of
    every tool call and get it turned off.

    It is keyed on the file's byte size, so any append invalidates it. A forged
    head that keeps the size would make the NEXT record link to the wrong parent,
    and the next load_policy re-verifies the whole chain and fails closed. A wrong
    head therefore produces a loud outage rather than a silent one, which is the
    only property a cache on the enforcement path can honestly claim.
    """
    try:
        with io.open(_head_file(path), "r", encoding="utf-8") as handle:
            cached = json.load(handle)
        if int(cached["size"]) != os.path.getsize(path):
            return None
        return int(cached["seq"]), str(cached["prev_sha"])
    except (OSError, ValueError, TypeError, KeyError):
        return None


def _write_head(path, seq, prev_sha, size):
    """Replace the head cache atomically. Best-effort: a missing head is a slow
    path, not a wrong one, because _read_head falls back to a full re-read."""
    tmp = _head_file(path) + ".tmp"
    try:
        with io.open(tmp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps({"size": int(size), "seq": int(seq),
                                     "prev_sha": prev_sha}, sort_keys=True))
        os.replace(tmp, _head_file(path))
    except OSError as exc:
        sys.stderr.write("policy_guard: head cache for %s not updated: %s\n"
                         % (os.path.basename(path), exc))



def write_record(path, body, key=None):
    """Sign, chain and append one record. (record, None) or (None, error).

    The caller supplies the semantic fields; seq, prev_sha, record_sha, sig and
    key_id are this function's job, so no authoring path can forget the chain.

    The head is read INSIDE the lock. Reading it outside is the tempting version
    and it is wrong: two processes read the same head, both append, and the second
    one's prev_sha points at the wrong parent. That is a fork, and a fork denies
    every guarded call on this machine -- a self-inflicted outage caused by the
    guard's own bookkeeping.
    """
    with _thread_lock:
        if key is None:
            key, problem = signing_key()
            if problem:
                return None, problem
        problem = _acquire_lock(path)
        if problem:
            return None, problem
        try:
            head = _read_head(path)
            if head is not None:
                seq, prev_sha = head
                seq += 1
            else:
                existing, torn, problem = read_records(path)
                if problem:
                    return None, problem
                if torn:
                    return None, ("%s ends without a newline; refusing to append "
                                  "to a log with a torn tail, because the record "
                                  "before this one may be the one that was "
                                  "damaged" % path)
                seq = len(existing) + 1
                prev_sha = (existing[-1].get("record_sha", "")
                            if existing else "")
            record = dict(body)
            record["policy_version"] = POLICY_VERSION
            record["seq"] = seq
            record["prev_sha"] = prev_sha
            record["created"] = record.get("created") or now_iso()
            # key_id is set BEFORE the digest so the hash covers which key
            # claimed to sign; sig comes last because it signs the digest and so
            # is the one field DIGEST_EXCLUDED has to leave out.
            record["key_id"] = hashlib.sha256(key).hexdigest()[:12]
            record["record_sha"] = record_sha(record)
            record["sig"] = sign(key, record["record_sha"])
            line = (json.dumps(record, sort_keys=True, ensure_ascii=False,
                               separators=(",", ":")) + "\n")
            problem = _append_line(path, line)
            if problem:
                return None, problem
            _write_head(path, seq, record["record_sha"], os.path.getsize(path))
        finally:
            _release_lock(path)
        invalidate_cache()
        return record, None



# --------------------------------------------------------------------------
# the rule language
# --------------------------------------------------------------------------
#
# A rule is data. It is never compiled, never eval'd, and never handed to a
# parser. The whole language is implemented below in about a hundred lines,
# which is the point: a guardrail store that could express arbitrary predicates
# would be a remote code execution channel, and rules in this corpus are written
# by people and read by a machine that must not trust them.

RULE_KEYS = frozenset((
    "id", "version", "title", "statement", "effect", "severity", "match",
    "unless", "prior", "rationale_source", "how_to_proceed"))
MATCH_KEYS = frozenset(("servers", "tools", "args"))
PRIOR_KEYS = frozenset(("servers", "tools", "args", "match_args",
                        "within_calls"))
ARG_SPEC_KEYS = frozenset(("arg", "predicate", "value"))

SLUG_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def _is_slug(value) -> bool:
    return bool(value) and isinstance(value, str) \
        and all(c in SLUG_CHARS for c in value) and len(value) <= 80


def validate_rule(rule):
    """Problems with one rule body. [] means it is loadable.

    Validation refuses rather than coercing, because a rule that silently
    mis-parses is a guardrail that quietly does nothing -- the same visible
    outcome as having no rule at all, and far worse than an author being told
    their rule was rejected.
    """
    problems = []
    if not isinstance(rule, dict):
        return ["rule is %s, not an object" % type(rule).__name__]
    unknown = sorted(set(rule) - RULE_KEYS)
    if unknown:
        problems.append("unknown rule field(s): %s" % ", ".join(unknown))
    if not _is_slug(rule.get("id")):
        problems.append("id must be a lowercase slug (letters, digits, -)")
    version = rule.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        problems.append("version must be a positive integer")
    for field in ("title", "statement"):
        value = rule.get(field)
        if not isinstance(value, str) or not value.strip():
            problems.append("%s is required and must be non-empty text" % field)
        elif len(value) > 4000:
            problems.append("%s exceeds 4000 characters" % field)
    if rule.get("effect") not in EFFECTS:
        problems.append("effect must be one of %s" % (EFFECTS,))
    if rule.get("severity") not in SEVERITIES:
        problems.append("severity must be one of %s" % (SEVERITIES,))
    problems.extend(_validate_match(rule.get("match"), "match"))
    if "unless" in rule:
        problems.extend(_validate_match(rule["unless"], "unless"))
    if rule.get("effect") == "require_prior_call":
        problems.extend(_validate_prior(rule.get("prior")))
    elif rule.get("prior") is not None:
        problems.append("prior is only meaningful with effect "
                        "require_prior_call")
    return problems


def _validate_match(spec, label):
    if not isinstance(spec, dict):
        return ["%s must be an object" % label]
    problems = []
    unknown = sorted(set(spec) - MATCH_KEYS)
    if unknown:
        problems.append("%s has unknown field(s): %s"
                        % (label, ", ".join(unknown)))
    for field in ("servers", "tools"):
        value = spec.get(field, ["*"])
        if not isinstance(value, list) or not value \
                or not all(isinstance(v, str) and v for v in value):
            problems.append("%s.%s must be a non-empty list of strings"
                            % (label, field))
    if "args" in spec:
        problems.extend(_validate_args(spec["args"], "%s.args" % label))
    return problems


def _validate_prior(spec):
    if not isinstance(spec, dict):
        return ["prior must be an object for effect require_prior_call"]
    problems = []
    unknown = sorted(set(spec) - PRIOR_KEYS)
    if unknown:
        problems.append("prior has unknown field(s): %s" % ", ".join(unknown))
    if not spec.get("tools"):
        problems.append("prior.tools must name the prerequisite tool(s)")
    problems.extend(_validate_match({k: v for k, v in spec.items()
                                     if k in MATCH_KEYS}, "prior"))
    match_args = spec.get("match_args", [])
    if not isinstance(match_args, list) \
            or not all(isinstance(v, str) and v for v in match_args):
        problems.append("prior.match_args must be a list of argument names")
    within = spec.get("within_calls", _LEDGER_TAIL_DEFAULT)
    if not isinstance(within, int) or isinstance(within, bool) \
            or not (1 <= within <= 100000):
        problems.append("prior.within_calls must be an integer in 1..100000")
    return problems


def _validate_args(specs, label):
    if not isinstance(specs, list):
        return ["%s must be a list" % label]
    problems = []
    for index, spec in enumerate(specs):
        where = "%s[%d]" % (label, index)
        if not isinstance(spec, dict):
            problems.append("%s must be an object" % where)
            continue
        unknown = sorted(set(spec) - ARG_SPEC_KEYS)
        if unknown:
            problems.append("%s has unknown field(s): %s"
                            % (where, ", ".join(unknown)))
        predicate = spec.get("predicate")
        if predicate not in PREDICATES:
            problems.append("%s.predicate %r is not one of the %d named "
                            "predicates %s -- there is no expression form here "
                            "on purpose" % (where, predicate, len(PREDICATES),
                                            sorted(PREDICATES)))
            continue
        if predicate == "always":
            continue
        if not isinstance(spec.get("arg"), str) or not spec.get("arg"):
            problems.append("%s.arg must name a tool argument" % where)
        if predicate in ("arg_equals", "arg_not_equals", "arg_glob", "arg_in") \
                and "value" not in spec:
            problems.append("%s.value is required for %s" % (where, predicate))
        if predicate == "arg_in" and not isinstance(spec.get("value"), list):
            problems.append("%s.value must be a list for arg_in" % where)
    return problems


def _any_glob(patterns, value):
    """True when `value` matches one of `patterns`. '*' matches everything.

    fnmatch rather than re, so a pattern cannot backtrack. A guardrail author
    typing `*(a+)+*` into a tool glob would otherwise hand every subsequent call
    on that server to catastrophic backtracking, and the server would hang
    rather than refuse.
    """
    text = (value or "").lower()
    for pattern in (patterns or ("*",)):
        if pattern == "*":
            return True
        if fnmatch.fnmatchcase(text, pattern.lower()):
            return True
    return False


def _arg_value(args, name):
    if not isinstance(args, dict):
        return None, False
    if name in args:
        return args[name], True
    return None, False


def _present(value, present):
    return bool(present and value not in (None, "", [], {}))


def _predicate_holds(spec, args):
    """Whether one argument predicate is satisfied.

    A predicate that cannot be evaluated because the rule is malformed returns
    False rather than raising, so a bad rule cannot be used to crash a server by
    calling a tool it matches. validate_rule is what is supposed to catch those
    before they load, and load_policy does drop invalid records -- this is the
    second net, not the first.
    """
    predicate = spec.get("predicate", "always")
    name = spec.get("arg")
    expected = spec.get("value")
    value, present = _arg_value(args, name)
    if predicate == "always":
        return True
    if predicate == "arg_present":
        return _present(value, present)
    if predicate == "arg_absent":
        return not _present(value, present)
    if not present:
        return predicate == "arg_not_equals"
    if predicate == "arg_equals":
        return str(value) == str(expected)
    if predicate == "arg_not_equals":
        return str(value) != str(expected)
    if predicate == "arg_glob":
        return fnmatch.fnmatchcase(str(value).lower(), str(expected).lower())
    if predicate == "arg_in":
        return str(value) in set(str(v) for v in (expected or []))
    if predicate == "arg_path_outside_scratch":
        if not isinstance(value, str) or not value.strip():
            return False
        return not _within_scratch(value)
    # Reaching here means a predicate was added to PREDICATES without an
    # implementation. Fail closed: returning False would read as "the rule did
    # not match" and silently disable the guardrail, which is the exact failure
    # this module exists to prevent.
    return False


def _within_scratch(candidate) -> bool:
    """Whether a path lands inside this project's _scratch directory."""
    try:
        lead = os.path.realpath(_workspace.scratch_dir())
        trail = os.path.realpath(os.path.abspath(os.path.expanduser(
            os.path.expandvars(candidate))))
    except OSError:
        return False
    try:
        return os.path.commonpath([lead, trail]) == lead
    except ValueError:  # different drives on Windows: not contained, no argument
        return False


def _spec_matches(spec, server, tool, args):
    if not isinstance(spec, dict):
        return False
    if not _any_glob(spec.get("servers", ["*"]), server):
        return False
    if not _any_glob(spec.get("tools", ["*"]), tool):
        return False
    for predicate in spec.get("args") or ():
        try:
            if not _predicate_holds(predicate, args):
                return False
        except Exception as exc:  # noqa: BLE001 - a rule must never crash a call
            sys.stderr.write("policy_guard: predicate %r errored: %s; treated as "
                             "not matching\n" % (predicate, exc))
            return False
    return True


# --------------------------------------------------------------------------
# the shipped default guardrails
# --------------------------------------------------------------------------
#
# Seeded into the ledger on first boot so the layer enforces out of the box
# rather than after someone remembers to author a policy -- a guard that starts
# empty guards nothing on the day it matters. They encode rules the workspace
# rules file already states, so the first enforcement pass enforces what is
# already agreed rather than inventing policy. Each is revocable by appending a
# `rule_revoke` record, which is the point of putting them in a ledger instead of
# hardcoding them.

SHIPPED_DEFAULTS = (
    {
        "id": "guard-archive-credential-index",
        "version": 1,
        "title": "Refuse to index credential files into the RAG corpus",
        "statement": "A RAG store is a plaintext copy of whatever it indexed, "
                     "and that copy is searched back into model context. "
                     "Indexing a path whose filename names a credential, "
                     "keyring, vault or secret copies it there.",
        "effect": "deny",
        "severity": "block",
        "match": {
            "servers": ["rag-tools"],
            "tools": ["rag_index_paths"],
            "args": [{"arg": "paths", "predicate": "arg_glob",
                      "value": "*credential*"}],
        },
        "rationale_source": "rules file section 12: indexing refuses credential "
                            "files by name; never disable that to clear an "
                            "error.",
        "how_to_proceed": "Index an explicit list of source files that excludes "
                          "credentials. The refusal is the feature.",
    },
    {
        "id": "guard-archive-erase-needs-confirm",
        "version": 1,
        "title": "Emptying the index requires the literal word ERASE",
        "statement": "rag_clear_store with local_only=false deletes this "
                     "machine's own shards, destroying anything published that "
                     "nobody has tailed yet. An empty confirm argument means "
                     "the caller did not read that.",
        "effect": "deny",
        "severity": "block",
        "match": {
            "servers": ["rag-tools"],
            "tools": ["rag_clear_store"],
            "args": [{"arg": "confirm", "predicate": "arg_not_equals",
                      "value": "ERASE"}],
        },
        "how_to_proceed": "Pass confirm=\"ERASE\" explicitly. Nothing else "
                          "changes; the guard exists to stop an accidental "
                          "call, not a deliberate one.",
    },
    {
        "id": "guard-archive-fetch-insecure-scheme",
        "version": 1,
        "title": "Refuse plain-http fetches of archive endpoints",
        "statement": "XNAT and LONI are reached over https by design and both "
                     "servers refuse non-HTTPS endpoints on purpose. A fetch at "
                     "an http:// archive URL is either a mis-typed host or an "
                     "attempt to route around that refusal, and it would carry a "
                     "session token in the clear.",
        "effect": "deny",
        "severity": "block",
        "match": {
            "servers": ["research-tools"],
            "tools": ["fetch_web_content", "extract_full_webpage_content"],
            "args": [{"arg": "url", "predicate": "arg_glob",
                      "value": "http://*"}],
        },
        "unless": {
            "servers": ["research-tools"],
            "tools": ["*"],
            "args": [{"arg": "url", "predicate": "arg_glob",
                      "value": "http://localhost*"}],
        },
        "rationale_source": "rules file section 8: both archive servers reject "
                            "non-HTTPS endpoints, and that is deliberate; do not "
                            "work around it with a shell and curl.",
        "how_to_proceed": "Use the https:// form. A local development server on "
                          "localhost is exempt.",
    },
    {
        "id": "guard-archive-shadow-library",
        "version": 1,
        "title": "Refuse fetches of shadow-library hosts",
        "statement": "These servers are a research aid, not a scraping tool. A "
                     "request to a shadow-library host seeks paywalled full text "
                     "by route, which the fetch guard's stated purpose excludes.",
        "effect": "deny",
        "severity": "block",
        "match": {
            "servers": ["*"],
            "tools": ["fetch_web_content", "extract_full_webpage_content",
                      "download_paper_pdf"],
            "args": [{"arg": "url", "predicate": "arg_glob",
                      "value": "*libgen*"}],
        },
        "rationale_source": "rules file section 7: do not defeat a bot challenge "
                            "or obtain blocked full text by route.",
        "how_to_proceed": "Call resolve_open_access_pdf and take a "
                          "usable_pdf_urls entry, or report its `closed` verdict "
                          "as the answer and use the routes it lists in `notes`.",
    },
    {
        "id": "guard-archive-stats-need-descriptives",
        "version": 1,
        "title": "A two-sample test requires the descriptives run first",
        "statement": "execute_paper_statistical_tests reports assumptions but "
                     "cannot see the distribution. Calling it before "
                     "summarize_dataset_statistics means the test was chosen by "
                     "default rather than by the data, which is the commonest way "
                     "a reported p-value is the wrong test's.",
        "effect": "require_prior_call",
        "severity": "block",
        "match": {
            "servers": ["data-analysis"],
            "tools": ["execute_paper_statistical_tests"],
            "args": [{"arg": "group2_json", "predicate": "arg_present"}],
        },
        "prior": {
            "servers": ["data-analysis"],
            "tools": ["summarize_dataset_statistics"],
            "within_calls": 40,
        },
        "rationale_source": "rules file section 9: run summarize_dataset_"
                            "statistics first; it returns the recommended_test "
                            "this tool consumes.",
        "how_to_proceed": "Call summarize_dataset_statistics with the same "
                          "groups, read recommended_test and caveats, then "
                          "re-call with that test_type.",
    },
)


# --------------------------------------------------------------------------
# loading the policy
# --------------------------------------------------------------------------

def _seed_defaults(key):
    """Write the shipped defaults as ordinary ledger records. '' means written.

    They are seeded as records rather than merged in at read time so that the
    ledger is the single answer to "what is in force": revoking a shipped default
    is an ordinary append, and the audit trail shows it happened and when.
    Seeding runs only when the log file does not exist, so revoking every default
    is permanent and does not come back on the next boot.
    """
    for rule in SHIPPED_DEFAULTS:
        issues = validate_rule(rule)
        if issues:
            return ("shipped default %r is invalid: %s -- this is a bug in "
                    "policy_guard.py, not a policy problem"
                    % (rule.get("id"), "; ".join(issues)))
        _record, problem = write_record(
            log_path(),
            {"kind": "rule_add", "rule": rule, "author": "policy_guard",
             "origin": "shipped_default",
             "rationale_source": rule.get("rationale_source", "")},
            key=key)
        if problem:
            return "cannot seed the policy ledger: %s" % problem
    return ""


def _verify_chain(records, key):
    """(ok, problem). Re-hashes every record and checks every link and signature.

    Chain break and signature failure are reported apart because they mean
    different things: a broken link says a record was edited, removed or
    reordered; a bad signature on an internally consistent record says it was
    written by a key this machine does not hold.
    """
    expected_prev = ""
    for index, record in enumerate(records, 1):
        if not isinstance(record, dict):
            return False, "record %d is not an object" % index
        stored = record.get("record_sha", "")
        actual = record_sha(record)
        if stored != actual:
            return False, ("record %d hashes to %s but carries %s -- its "
                           "contents changed after it was written"
                           % (index, actual[:12], stored[:12] or "(none)"))
        if record.get("seq") != index:
            return False, ("record %d claims seq %r -- a record was removed or "
                           "reordered" % (index, record.get("seq")))
        if record.get("prev_sha", "") != expected_prev:
            return False, ("record %d links to prev_sha %r but the record "
                           "before it is %r -- the chain was cut or forked"
                           % (index, str(record.get("prev_sha", ""))[:12],
                              (expected_prev or "(genesis)")[:12]))
        if not verify_sig(key, actual, record.get("sig", "")):
            return False, ("record %d is not signed by this machine's key "
                           "(key_id %r) -- another key wrote it or the signature "
                           "was stripped" % (index, record.get("key_id")))
        expected_prev = actual
    return True, ""


def _fold(records):
    """Apply add and revoke records in order. ({id: rule}, [problem]).

    An invalid rule is dropped and reported rather than loaded. A rule whose
    predicate the validator does not recognise would otherwise evaluate to
    "never matches" and read as a guardrail that is silently absent.
    """
    live = {}
    problems = []
    for record in records:
        kind = record.get("kind")
        if kind == "rule_add":
            rule = record.get("rule")
            issues = validate_rule(rule)
            if issues:
                problems.append("record %s (%s) carries an invalid rule and was "
                                "dropped: %s"
                                % (record.get("seq"),
                                   str(record.get("record_sha") or "")[:12],
                                   "; ".join(issues)))
                continue
            live[rule["id"]] = rule
        elif kind == "rule_revoke":
            live.pop(record.get("revokes"), None)
        elif kind == "policy_note":
            continue
        else:
            problems.append("record %s has unknown kind %r and was skipped"
                            % (record.get("seq"), kind))
    return live, problems


def load_policy(force=False):
    """The active policy. (state, None) or (None, error).

    Fail-closed on chain damage: the state carries chain_ok False and decide()
    turns that into a denial for every guarded tool. Running the last-known-good
    rules instead would be the bypass this module exists to close -- someone who
    cannot forge a signature only has to corrupt one record to reach it.

    A missing key or an unreadable ledger returns (None, error) rather than an
    empty policy, for the same reason: "no rules" and "rules unavailable" must
    not look alike to the caller.
    """
    global _cache
    with _thread_lock:
        if _cache is not None and not force \
                and time.monotonic() - _cache["loaded_at"] < _CACHE_TTL_SECONDS:
            return _cache, None
        path = log_path()
        key, key_problem = signing_key()
        if key_problem:
            return None, key_problem
        seeded = False
        if not os.path.isfile(path):
            seed_problem = _seed_defaults(key)
            if seed_problem:
                return None, seed_problem
            seeded = True
        records, torn, problem = read_records(path)
        if problem:
            return None, problem
        if torn:
            chain_ok = False
            chain_problem = ("%s ends without a newline, so the last record may "
                             "be truncated and nothing in this log can be "
                             "trusted until it is repaired" % path)
        elif records:
            chain_ok, chain_problem = _verify_chain(records, key)
        else:
            chain_ok, chain_problem = True, ""
        rules, problems = ({}, []) if not chain_ok else _fold(records)
        state = {
            "policy_version": POLICY_VERSION,
            "log_path": path,
            "loaded_at": time.monotonic(),
            "record_count": len(records),
            "rules": sorted(rules.values(), key=lambda r: r["id"]),
            "by_id": rules,
            "chain_ok": chain_ok,
            "chain_problem": chain_problem,
            "torn_tail": torn,
            "problems": problems,
            "key_id": hashlib.sha256(key).hexdigest()[:12],
            "seeded": seeded,
        }
        _cache = state
        return state, None


def invalidate_cache():
    """Drop the cached policy so the next read re-verifies.

    Called after every local write. It is also what makes a hand-edit of the
    ledger show up on the next call rather than at the next restart -- which is
    not a safety property on its own, because the chain check is what catches the
    edit; this only decides how fast you find out.
    """
    global _cache
    with _thread_lock:
        _cache = None


# --------------------------------------------------------------------------
# the decision ledger
# --------------------------------------------------------------------------
#
# Every guarded call is recorded, allowed ones included. Two reasons. The
# require_prior_call effect needs to know what ran recently, and an enforcement
# layer that only logs refusals cannot answer the question actually asked
# afterwards -- "did this ever run, and under what policy?"
#
# Writing the ledger is best-effort and a failure there never changes the
# verdict. That is a deliberate asymmetry against the fail-closed rule above:
# losing an audit line is a real loss, while denying every tool because a disk is
# full is an outage that makes the guard the thing that broke, and the next person
# to hit it disables the guard rather than fixing the disk.

_LEDGER_READ_BYTES = 2_000_000


def _read_tail_lines(path, max_bytes=_LEDGER_READ_BYTES):
    """The last lines of a file, read from the end. (lines, problem).

    Reading the tail rather than the whole file is what keeps a decision's cost
    flat as the ledger grows. The first line returned can be a fragment cut at the
    read boundary, so it is dropped when the read did not start at byte zero.
    """
    if not os.path.isfile(path):
        return [], ""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            start = max(0, size - max_bytes)
            handle.seek(start)
            raw = handle.read()
    except OSError as exc:
        return [], "cannot read %s: %s" % (path, exc)
    lines = raw.decode("utf-8", "replace").split("\n")
    if start > 0 and lines:
        lines = lines[1:]
    return [line for line in lines if line.strip()], ""


def recent_calls(limit=_LEDGER_TAIL_DEFAULT):
    """The most recent ledger entries, oldest first. (entries, problem)."""
    lines, problem = _read_tail_lines(ledger_path())
    if problem:
        return [], problem
    entries = []
    for line in lines[-max(1, int(limit)):]:
        try:
            parsed = json.loads(line)
        except ValueError:
            continue  # a torn ledger line costs a lookup, not the call
        if isinstance(parsed, dict):
            entries.append(parsed)
    return entries, ""


def record_call(server, tool, args, outcome, reason_code="", rule_ids=(),
                error="", duration_ms=None):
    """Append one decision. Best-effort; returns '' or the write problem.

    Argument VALUES are not recorded. A tool argument is routinely a credential,
    a patient identifier, or the body of a fetched page, and a decision log is the
    kind of file that gets pasted into an issue. The names of the arguments that
    were present are recorded instead, which is enough to reconstruct why a
    require_prior_call rule matched without copying any value anywhere.
    """
    body = {
        "kind": "decision",
        "server": server,
        "tool": tool,
        "arg_names": sorted(args) if isinstance(args, dict) else [],
        "outcome": outcome,
        "reason_code": reason_code,
        "rule_ids": list(rule_ids),
        "error": (error or "")[:400],
        "pid": os.getpid(),
    }
    if duration_ms is not None:
        body["duration_ms"] = round(float(duration_ms), 3)
    _record, problem = write_record(ledger_path(), body)
    return problem


def _prior_satisfied(prior, entries):
    """Whether a require_prior_call rule is met. (bool, detail).

    Only an `allow` outcome counts. A prerequisite that raised did not produce the
    descriptives the rule exists to force someone to read, and counting attempts
    would let a failing call satisfy its own prerequisite by repetition.
    """
    if not isinstance(prior, dict):
        return False, "the rule names no prerequisite tool"
    within = prior.get("within_calls", _LEDGER_TAIL_DEFAULT)
    window = entries[-max(1, int(within)):]
    match_args = prior.get("match_args") or []
    for entry in reversed(window):
        if entry.get("kind") != "decision" or entry.get("outcome") != "allow":
            continue
        if not _any_glob(prior.get("servers", ["*"]), entry.get("server", "")):
            continue
        if not _any_glob(prior.get("tools", ["*"]), entry.get("tool", "")):
            continue
        if match_args and not set(entry.get("arg_names") or []).issuperset(
                match_args):
            continue
        return True, ("satisfied by %s.%s recorded at %s"
                      % (entry.get("server"), entry.get("tool"),
                         entry.get("created")))
    return False, ("no allowed %s.%s among the last %d decision(s); "
                   "match_args=%s" % (prior.get("servers", ["*"]),
                                       prior.get("tools"), len(window),
                                       match_args or "none"))


def _matched_effect(rule, server, tool, args):
    """Whether a rule applies to this call, honouring its `unless` clause."""
    if not _spec_matches(rule.get("match"), server, tool, args):
        return False
    unless = rule.get("unless")
    if unless and _spec_matches(unless, server, tool, args):
        return False
    return True


def _rule_view(rule):
    """The part of a rule a denial should carry.

    The statement and how_to_proceed travel with every refusal because a denial
    that does not say what to do instead gets worked around rather than complied
    with, and because the point of moving guardrails server-side is that the
    reason survives the trip to a client that never read the corpus.
    """
    return {
        "id": rule.get("id"),
        "version": rule.get("version"),
        "title": rule.get("title"),
        "statement": rule.get("statement"),
        "effect": rule.get("effect"),
        "severity": rule.get("severity"),
        "rationale_source": rule.get("rationale_source", ""),
        "how_to_proceed": rule.get("how_to_proceed", ""),
    }


def decide(server, tool, args):
    """The verdict for one call. Never raises.

    Denials come back as data rather than as exceptions so this stays testable
    without a running server, and so the caller decides how an MCP error is
    shaped. `matched` carries every rule that fired, not only the first, because
    a refusal that hides a second independent objection teaches the caller less
    than one that lists both.
    """
    state, problem = load_policy()
    if problem:
        return {
            "allowed": False, "reason_code": "POLICY_UNAVAILABLE",
            "message": ("Guardrail policy could not be loaded (%s). Refusing the "
                        "call rather than running it unguarded. Repair the policy "
                        "ledger -- do not delete it, which would erase the audit "
                        "trail along with the damage." % problem),
            "matched": [], "rule_ids": [], "policy_problem": problem,
        }
    if not state["chain_ok"]:
        return {
            "allowed": False, "reason_code": "POLICY_CHAIN_BROKEN",
            "message": ("The guardrail ledger failed its integrity check: %s. "
                        "Every guarded call is denied until it is repaired, "
                        "because accepting an edited policy is the exact bypass "
                        "this layer exists to close."
                        % state["chain_problem"]),
            "matched": [], "rule_ids": [],
            "policy_problem": state["chain_problem"],
        }
    entries, ledger_problem = recent_calls()
    denials = []
    for rule in state["rules"]:
        if not _matched_effect(rule, server, tool, args):
            continue
        if rule["effect"] == "deny":
            denials.append(rule)
        elif rule["effect"] == "require_prior_call":
            ok, detail = _prior_satisfied(rule.get("prior"), entries)
            if not ok:
                denials.append(dict(rule, _prior_detail=detail))
    if not denials:
        return {"allowed": True, "reason_code": "", "message": "", "matched": [],
                "rule_ids": [], "ledger_problem": ledger_problem}
    denials.sort(key=lambda r: (SEVERITIES.index(r.get("severity", "block")),
                                r.get("id", "")))
    first = denials[0]
    message = first.get("statement") or first.get("title") or "Guarded by policy."
    if first.get("_prior_detail"):
        message = "%s Prerequisite check: %s." % (message, first["_prior_detail"])
    if first.get("how_to_proceed"):
        message = "%s To proceed: %s" % (message, first["how_to_proceed"])
    message = "%s [guardrail %s v%s; %d rule(s) matched this call]" % (
        message, first.get("id"), first.get("version"), len(denials))
    return {
        "allowed": False,
        "reason_code": "DENIED_BY_GUARDRAIL",
        "message": message,
        "matched": [_rule_view(r) for r in denials],
        "rule_ids": [r.get("id") for r in denials],
        "ledger_problem": ledger_problem,
    }


# --------------------------------------------------------------------------
# authoring: proposing, accepting and revoking guardrails
# --------------------------------------------------------------------------
#
# The authoring path is deliberately two-step, for the same reason a shared corpus
# is treated carefully. A guardrail is a denial of service by design -- `deny` on
# a popular tool stops every collaborator's agent from using it. If writing into a
# shared folder were enough to install one, a single compromised or mistaken
# contribution would be an outage on everyone's machine, and its provenance would
# be a string in a file anyone can rewrite.
#
# So a proposal is a file appearing in the shared space, which is cheap and open to
# any contributor, and acceptance is a local write to this machine's own ledger,
# signed with this machine's key. A remote proposal can therefore never block
# anything on its own, and every rule in force here was accepted by something
# running here.

PROPOSAL_KEYS = frozenset(("proposal", "author", "origin", "rationale_source",
                           "note", "proposed_at", "proposal_id"))


def _proposal_path(name):
    directory, problem = proposals_dir(create=True)
    if problem:
        return "", problem
    return os.path.join(directory, name), ""


def propose_guardrail(rule, author="", origin="proposal", rationale_source="",
                      note=""):
    """Drop a proposal file into the shared space. (path, None) or (None, error).

    Validated before it is written. Publishing an invalid proposal puts a record
    in front of every other contributor's importer that their importer has to
    reject, which trains people to skim past rejections.
    """
    issues = validate_rule(rule)
    if issues:
        return None, "proposal rejected before it was written: %s" % "; ".join(
            issues)
    body = {
        "proposal": rule,
        "author": author or "unknown",
        "origin": origin,
        "rationale_source": rationale_source,
        "note": (note or "")[:2000],
        "proposed_at": now_iso(),
    }
    body["proposal_id"] = hashlib.sha256(canonical(body)).hexdigest()[:16]
    path, problem = _proposal_path("%s-v%d-%s.json"
                                   % (rule["id"], rule["version"],
                                      body["proposal_id"]))
    if problem:
        return None, problem
    if os.path.exists(path):
        return path, None  # the same text proposed twice is idempotent
    try:
        with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(body, sort_keys=True, ensure_ascii=False,
                                    indent=2) + "\n")
    except OSError as exc:
        return None, "cannot write %s: %s" % (path, exc)
    return path, None


def propose_from_rag_note(question, answer, rule_stub, author="",
                          sources="", tags=""):
    """Turn a RAG `guardrail` note into a proposal, keeping its provenance.

    This is the bridge from the advisory layer to the enforcing one, and it is
    one-directional on purpose: a note in the corpus becomes a PROPOSAL, never a
    rule. The note's text is copied into the rule's statement so the reason a call
    gets refused is readable at the refusal, and the note's identity goes into
    rationale_source so the refusal can be traced back to the entry that produced
    it.

    The rule's `match` and `effect` must be supplied in rule_stub. They are never
    inferred from the note's prose, because inferring what a guardrail blocks from
    free text is exactly the kind of interpretation that must not sit on the
    enforcement path.
    """
    rule = dict(rule_stub or {})
    if not rule.get("statement"):
        rule["statement"] = (answer or question or "").strip()[:4000]
    if not rule.get("title"):
        rule["title"] = (question or "guardrail from a RAG note").strip()[:200]
    provenance = "rag note: %s" % (question or "")[:200]
    if sources:
        provenance += "; sources: %s" % sources[:400]
    if tags:
        provenance += "; tags: %s" % tags[:200]
    existing = rule.get("rationale_source")
    rule["rationale_source"] = ("%s | %s" % (existing, provenance)
                                if existing else provenance)
    return propose_guardrail(rule, author=author or "rag-note",
                             origin="rag_note",
                             rationale_source=rule["rationale_source"],
                             note=answer[:2000] if answer else "")


def add_guardrail(rule, author="", origin="local", rationale_source=""):
    """Accept a rule into this machine's ledger. (record, None) or (None, error).

    This is the only path that makes a rule live. It writes locally and signs
    locally, and nothing that reads a shared folder calls it implicitly.
    """
    issues = validate_rule(rule)
    if issues:
        return None, "rule rejected: %s" % "; ".join(issues)
    state, problem = load_policy()
    if problem:
        return None, problem
    existing = state["by_id"].get(rule["id"])
    if existing is not None and existing.get("version", 0) >= rule["version"]:
        return None, ("rule %s is already in force at version %d; a rule is "
                      "replaced by a HIGHER version, never an equal or lower one, "
                      "so a replayed record cannot silently downgrade policy"
                      % (rule["id"], existing.get("version", 0)))
    record, problem = write_record(
        log_path(),
        {"kind": "rule_add", "rule": rule, "author": author or "unknown",
         "origin": origin, "rationale_source": rationale_source})
    if problem:
        return None, problem
    return record, None


def revoke_guardrail(rule_id, reason="", author=""):
    """Retire a rule by appending a revoke record. (record, None) or (None, err).

    A revoke, not an edit: the ledger keeps showing that the rule existed and that
    someone retired it. Deleting a line would break the chain and read as
    tampering, which is the signal the chain is there to give.
    """
    state, problem = load_policy()
    if problem:
        return None, problem
    if rule_id not in state["by_id"]:
        return None, ("no rule %r is in force; refusing to append a revoke for it, "
                      "because a no-op record in an audit log teaches the next "
                      "reader that revokes are not meaningful" % rule_id)
    return write_record(log_path(), {"kind": "rule_revoke", "revokes": rule_id,
                                     "reason": (reason or "")[:2000],
                                     "author": author or "unknown"})


def import_proposals(limit=50):
    """Accept pending proposals into the local ledger. (report, None).

    Opt-in, and it stays that way. An importer on a timer would turn the shared
    proposals folder into a remote policy channel, which is the design this
    function exists to make unnecessary.

    An accepted proposal is MOVED into an `applied` subfolder rather than deleted,
    so the text that produced a rule stays retrievable next to the rule citing it.
    A rejected one is left in place with the reason reported, so a fixable
    proposal is not silently swallowed.
    """
    directory, problem = proposals_dir(create=True)
    if problem:
        return None, problem
    try:
        names = sorted(os.listdir(directory))
    except OSError as exc:
        return None, "cannot list %s: %s" % (directory, exc)
    applied = os.path.join(directory, "applied")
    accepted, rejected, skipped = [], [], []
    for name in names:
        if not name.endswith(".json"):
            continue
        if len(accepted) + len(rejected) >= limit:
            skipped.append(name)
            continue
        path = os.path.join(directory, name)
        try:
            with io.open(path, "r", encoding="utf-8") as handle:
                body = json.load(handle)
        except (OSError, ValueError) as exc:
            rejected.append({"file": name, "reason": "unreadable: %s" % exc})
            continue
        if not isinstance(body, dict) \
                or not isinstance(body.get("proposal"), dict):
            rejected.append({"file": name, "reason": "no `proposal` object"})
            continue
        rule = body["proposal"]
        record, problem = add_guardrail(
            rule, author=body.get("author", "unknown"),
            origin="proposal:%s" % body.get("proposal_id", name),
            rationale_source=body.get("rationale_source", ""))
        if problem:
            rejected.append({"file": name, "reason": problem})
            continue
        accepted.append({"rule_id": rule["id"], "seq": record["seq"]})
        try:
            if not os.path.isdir(applied):
                os.makedirs(applied)
            os.replace(path, os.path.join(applied, name))
        except OSError as exc:
            # The rule is already live and signed; filing the file away is
            # bookkeeping, and reporting it as a rejection would invite someone
            # to import the same rule a second time.
            rejected.append({"file": name,
                             "reason": "accepted but not filed away: %s" % exc})
    return {"accepted": accepted, "rejected": rejected, "skipped": skipped,
            "proposals_dir": directory}, None


# --------------------------------------------------------------------------
# status and audit
# --------------------------------------------------------------------------
#
# Exposed as plain dicts so a server can hand them straight to a client. The
# question these answer is "why was that refused, and who decided that?" -- a
# refusal with no way to look up its rule is indistinguishable from a bug, and
# gets reported as one.

def guardrail_status(include_rules=True):
    """What is in force, and whether it can be trusted. Never raises."""
    state, problem = load_policy()
    coverage = coverage_report()
    out = {"policy_version": POLICY_VERSION,
           "installed_servers": sorted(_installed),
           "guarded_functions": len(_wrapped),
           "coverage_complete": coverage["coverage_complete"],
           "unguarded_tools": coverage["unguarded"],
           "proposals_dir": proposals_dir()[0],
           "ledger_path": ledger_path()}

    if problem:
        out["policy_load_error"] = problem
        out["chain_ok"] = False
        out["fail_closed"] = True
        out["rule_count"] = 0
        out["rules"] = []
        return out
    out["chain_ok"] = state["chain_ok"]
    out["fail_closed"] = not state["chain_ok"]
    out["chain_problem"] = state["chain_problem"]
    out["torn_tail"] = state["torn_tail"]
    out["record_count"] = state["record_count"]
    out["key_id"] = state["key_id"]
    out["log_path"] = state["log_path"]
    out["rule_count"] = len(state["rules"])
    out["rule_problems"] = state["problems"]
    pending = []
    directory, dir_problem = proposals_dir()
    if not dir_problem and directory and os.path.isdir(directory):
        try:
            pending = [name for name in os.listdir(directory)
                       if name.endswith(".json")]
        except OSError as exc:
            out["proposals_list_error"] = str(exc)
    out["proposals_pending"] = len(pending)
    if include_rules:
        out["rules"] = [dict(_rule_view(rule), match=rule.get("match"),
                             unless=rule.get("unless"),
                             prior=rule.get("prior"))
                        for rule in state["rules"]]
    return out


def guardrail_audit(limit=25, outcome=""):
    """Recent decisions and recent policy changes. Never raises.

    `outcome` filters to "allow", "deny" or "error". The default returns all
    three, because the interesting question is usually "what ran, and what was
    refused" rather than only the refusals.
    """
    count = max(1, min(int(limit or 25), 1000))
    entries, problem = recent_calls(count * 4 if outcome else count)
    if outcome:
        entries = [e for e in entries if e.get("outcome") == outcome][:count]
    trimmed = []
    for entry in entries[-count:]:
        trimmed.append({k: entry.get(k) for k in
                        ("seq", "created", "kind", "server", "tool", "outcome",
                         "reason_code", "rule_ids", "arg_names", "error",
                         "duration_ms", "author", "origin", "revokes",
                         "reason") if k in entry})
    # read_records returns (records, torn_tail, problem). Unpacking two here both
    # crashed -- this tool's own docstring promises it never raises -- and, in the
    # shape it was written in, discarded the ledger's damage report entirely: a
    # torn or corrupt policy ledger would have been reported as a clean audit.
    policy_tail, torn_tail, tail_problem = read_records(log_path())
    key, _key_problem = signing_key(create=False)
    tail_ok, tail_issue = (True, "")
    if policy_tail and key:
        tail_ok, tail_issue = _verify_chain(policy_tail, key)
    return {"decisions": trimmed, "decision_count": len(trimmed),
            "ledger_problem": problem,
            "policy_tail_torn": bool(torn_tail),
            "policy_tail_problem": tail_problem,
            "policy_tail": [{k: r.get(k) for k in
                             ("seq", "created", "kind", "author", "origin",
                              "revokes", "reason", "record_sha")
                             if k in r}
                            for r in policy_tail[-count:]],
            "policy_record_count": len(policy_tail),
            "policy_chain_ok": tail_ok,
            "policy_chain_problem": tail_issue}















# --------------------------------------------------------------------------
# enforcement: interposing on the tool call
# --------------------------------------------------------------------------
#
# Two layers, because one of them can be missed by accident.
#
# The wrapper around each registered function is the enforcement point. It runs
# on every path that reaches the function body, including one tool calling
# another in the same process. The patch on MCPServer.call_tool is a coverage
# assertion: it refuses a tool that reaches dispatch with no wrapper, so "we
# forgot to wrap that one" turns into a refusal instead of a silent
# pass-through.
#
# The wrapper is installed by replacing the stored BaseTool.fn AFTER
# registration, which is what makes it safe. The SDK computes the tool's JSON
# schema from the signature once, at add_tool time, and keeps it on the Tool
# object; swapping fn afterwards leaves the advertised name, description,
# schema and structured-output settings exactly as they were. Wrapping the
# function BEFORE registration would instead hand the schema generator a
# `(*args, **kwargs)` signature and every client would lose the tool's
# parameters -- a guard that breaks the schema of every tool is not a guard.
#
# What this does NOT cover, and cannot: a client's own shell or file tools run
# outside this process, so nothing here can stop a model from doing the same
# thing through `run_commands`. The boundary is "an MCP tool call reaching one
# of these servers", and the docs say so rather than implying otherwise.


def _denial_error(decision):
    """Turn a denial into the exception the SDK reports as a tool error.

    ToolError is what MCPServer._handle_call_tool converts into a
    CallToolResult with is_error set, so the client sees a refusal it can read.
    Returning None instead, or an empty dict, would be the worst possible
    behaviour: a model cannot tell "blocked" from "succeeded with no output",
    and moves on as if the action had happened.
    """
    message = decision.get("message") or "Blocked by the policy guard."
    error = _ToolError(message)
    error.reason_code = decision.get("reason_code", "")
    error.rule_ids = list(decision.get("rule_ids") or ())
    return error


def _elapsed_ms(started):
    return int((time.monotonic() - started) * 1000)


def _bind_args(fn, args, kwargs):
    """(argument dict, problem). Rules match on argument NAMES.

    A rule says `arg == "url"`, and an MCP client is not obliged to send its
    arguments by name -- positional dispatch is legal. Binding through the
    signature is what makes a rule mean the same thing for `f(url="x")` and
    `f("x")`; without it, how the client happened to serialize the call would
    decide whether a guardrail applied.

    Never raises. A signature that cannot be read returns the keyword arguments
    it was given plus a problem string, so the call still runs and only
    name-based matching is lost -- and that loss is reported, not hidden.
    """
    merged = dict(kwargs)
    try:
        parameters = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError) as exc:
        return merged, ("signature unreadable (%s); positional arguments "
                        "cannot be matched by name for this tool" % exc)
    positional = [p for p in parameters
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    star = any(p.kind is p.VAR_POSITIONAL for p in parameters)
    for index, value in enumerate(args):
        if index < len(positional):
            merged.setdefault(positional[index].name, value)
        elif not star:
            return merged, ("more positional arguments than %s declares; the "
                            "extras were not seen by any rule"
                            % getattr(fn, "__name__", "this tool"))
    return merged, ""


def _guard_pre(server, tool, fn, args, kwargs):
    """Decide one call. Returns (merged_args, started). Raises on denial.

    The ledger record is written here for a denial and in _guard_post for the
    other two outcomes, so exactly one exists per call. Recording an ALLOWED
    call is not bookkeeping for its own sake: require_prior_call can only be
    satisfied by an earlier `allow`, so a guard that logged only refusals would
    deny its own prerequisite forever and the rule would read as broken.
    """
    merged, _problem = _bind_args(fn, args, kwargs)
    decision = decide(server, tool, merged)
    if not decision.get("allowed"):
        record_call(server, tool, merged, "deny",
                    reason_code=decision.get("reason_code", ""),
                    rule_ids=decision.get("rule_ids", ()))
        raise _denial_error(decision)
    return merged, time.monotonic()


def _guard_post(server, tool, merged, started, error=None):
    """Record the outcome of a call that was allowed to run."""
    if error is None:
        record_call(server, tool, merged, "allow",
                    duration_ms=_elapsed_ms(started))
        return
    record_call(server, tool, merged, "error",
                error="%s: %s" % (type(error).__name__, error),
                duration_ms=_elapsed_ms(started))


def _wrap_tool_fn(fn, server, tool):
    """`fn` with the guard in front of it, or `fn` itself if already wrapped.

    The exception a tool raises is re-raised unchanged. Catching it to return an
    error string would change what the SDK logs and what the client receives,
    and a guard that alters the behaviour of the calls it permits has stopped
    being a guard and become a second, worse implementation of every tool.
    """
    if getattr(fn, GUARD_ATTR, False):
        return fn

    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def guarded(*args, **kwargs):
            merged, started = _guard_pre(server, tool, fn, args, kwargs)
            try:
                result = await fn(*args, **kwargs)
            except Exception as exc:
                _guard_post(server, tool, merged, started, error=exc)
                raise
            _guard_post(server, tool, merged, started)
            return result
    else:
        @functools.wraps(fn)
        def guarded(*args, **kwargs):
            merged, started = _guard_pre(server, tool, fn, args, kwargs)
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                _guard_post(server, tool, merged, started, error=exc)
                raise
            _guard_post(server, tool, merged, started)
            return result

    setattr(guarded, GUARD_ATTR, True)
    setattr(guarded, GUARD_SERVER_ATTR, server)
    setattr(guarded, GUARD_TOOL_ATTR, tool)
    _wrapped[(server, tool)] = guarded
    return guarded


def is_guarded(fn):
    """Whether this callable is a guard wrapper."""
    return bool(getattr(fn, GUARD_ATTR, False))


# --------------------------------------------------------------------------
# the coverage assertion on dispatch
# --------------------------------------------------------------------------


def _registered_tools(mcp):
    """(dict name -> registered tool object, problem).

    Reads the SDK's private table because there is no public way to enumerate
    the registered objects: `list_tools()` is a coroutine returning wire-format
    descriptors, not the objects whose `fn` has to be replaced. If a future SDK
    renames it, this returns a problem rather than an empty dict, so install()
    says "nothing on this server is guarded" out loud instead of quietly
    guarding nothing and reporting success.
    """
    manager = getattr(mcp, "_tool_manager", None)
    tools = getattr(manager, "_tools", None)
    if not isinstance(tools, dict):
        return None, ("could not reach the registered tool table on %r; this "
                      "MCP SDK build is not the one policy_guard was written "
                      "against, so no tool on this server is guarded"
                      % type(mcp).__name__)
    return tools, ""


def _wrap_registered(mcp, server, report):
    """Replace every registered fn with its wrapper. Idempotent."""
    tools, problem = _registered_tools(mcp)
    if problem:
        report["problems"].append(problem)
        return
    for name in sorted(tools):
        holder = tools[name]
        if name in INTROSPECTION_TOOLS:
            # Documented exemption, not a coverage hole. See that constant.
            report["introspection"].append(name)
            continue
        fn = getattr(holder, "fn", None)
        if fn is None:
            report["problems"].append(
                "registered tool %s/%s carries no fn; it cannot be guarded and "
                "dispatch will refuse it" % (server, name))
            continue
        if getattr(fn, GUARD_ATTR, False):
            report["already"].append(name)
            continue
        holder.fn = _wrap_tool_fn(fn, server, name)
        report["wrapped"].append(name)


def _install_coverage_assertion(mcp, server, report):
    """Refuse any tool that reaches dispatch without a wrapper.

    Patched on the INSTANCE, not the class: MCPServer._handle_call_tool does an
    attribute lookup on `self.call_tool` per request, so an instance attribute
    is honoured, and patching the class would silently impose this policy on
    every other MCPServer in the process -- including the throwaway ones the
    verification gates build.
    """
    original = getattr(mcp, "call_tool", None)
    if original is None:
        report["problems"].append("%s exposes no call_tool to wrap"
                                 % type(mcp).__name__)
        return
    if getattr(original, GUARD_ATTR, False):
        report["coverage_assertion"] = "already installed"
        return
    tools, problem = _registered_tools(mcp)
    if problem:
        # Install the assertion anyway. With no table it refuses everything,
        # which is the honest reading of "I cannot tell what is registered" --
        # the alternative is running arbitrary registered code unchecked.
        report["problems"].append(problem)

    async def call_tool(name, arguments, context=None):
        tool = str(name)
        args = arguments if isinstance(arguments, dict) else {}
        holder = tools.get(tool) if tools is not None else None
        fn = getattr(holder, "fn", None)
        if fn is None:
            decision = {
                "allowed": False,
                "reason_code": "TOOL_NOT_RESOLVED",
                "rule_ids": [],
                "message": (
                    "The policy guard refused %s/%s because it could not "
                    "resolve that name to a registered, guard-wrapped function. "
                    "An unknown or unresolvable tool is not run: a guard that "
                    "passes what it cannot check is a guard that passes "
                    "whatever an attacker names." % (server, tool)),
            }
            record_call(server, tool, args, "deny",
                        reason_code="TOOL_NOT_RESOLVED")
            raise _denial_error(decision)
        if tool in INTROSPECTION_TOOLS:
            # The documented exemption: read-only levers run unwrapped, so a
            # broken ledger still has a way to report its own diagnosis.
            return await original(name, arguments, context)
        if not getattr(fn, GUARD_ATTR, False):
            # Registered after install() ran. Wrap it now instead of running it
            # once unguarded: the first call to a late-registered tool is a
            # real call, and "except the first one" is not a guarantee.
            holder.fn = _wrap_tool_fn(fn, server, tool)
        return await original(name, arguments, context)

    call_tool.__doc__ = getattr(original, "__doc__", None) or ""
    setattr(call_tool, GUARD_ATTR, True)
    setattr(call_tool, GUARD_SERVER_ATTR, server)
    mcp.call_tool = call_tool
    report["coverage_assertion"] = "installed"


# --------------------------------------------------------------------------
# the human-facing levers, exposed as tools
# --------------------------------------------------------------------------
#
# Reading is free; writing policy is not. `status` and `audit` answer "why was
# that refused, and who decided it?" from any client. `propose` writes an inert
# file that enforces nothing anywhere. Only `add`, `revoke` and `import` touch
# this machine's ledger, and each is an explicit action by someone sitting at
# this machine -- there is no timer and no remote trigger, because a shared
# folder that could install a rule is a shared folder that could deny anyone
# else's tools, which is the threat this whole layer exists to exclude.


def _load_json_object(text, label, default=None):
    """(value, problem). Malformed JSON from a client is a message, not a crash."""
    if text is None or text == "":
        return default, ""
    if isinstance(text, dict):
        return text, ""
    try:
        value = json.loads(text)
    except ValueError as exc:
        return None, "%s is not valid JSON: %s" % (label, exc)
    if not isinstance(value, dict):
        return None, ("%s must be a JSON object, got %s"
                      % (label, type(value).__name__))
    return value, ""


def _rule_from_fields(rule_id, title, statement, effect, severity, match_json,
                      unless_json, prior_json, rationale_source,
                      how_to_proceed, version=1):
    """(rule, problem). Assembles and pre-validates the rule object.

    Validated here rather than left to add_guardrail so a caller gets the whole
    list of field problems at once, before anything is written, instead of
    discovering them one at a time through a proposal that failed to import.
    """
    rule = {"id": rule_id, "version": version, "title": title,
            "statement": statement, "effect": effect, "severity": severity}
    match, problem = _load_json_object(match_json, "match_json",
                                       {"tools": ["*"]})
    if problem:
        return None, problem
    rule["match"] = match
    for field, text in (("unless", unless_json), ("prior", prior_json)):
        if text:
            value, problem = _load_json_object(text, "%s_json" % field)
            if problem:
                return None, problem
            rule[field] = value
    if rationale_source:
        rule["rationale_source"] = rationale_source
    if how_to_proceed:
        rule["how_to_proceed"] = how_to_proceed
    issues = validate_rule(rule)
    if issues:
        return None, "rule rejected by the validator: %s" % "; ".join(issues)
    return rule, ""


def rag_guardrail_status(include_rules=True):
    """Show which guardrails are in force, whether the signed ledger chain verifies, how many proposals are pending, and which servers are guarded. Read-only: it changes nothing."""
    return guardrail_status(include_rules=bool(include_rules))


def rag_guardrail_audit(limit=25, outcome=""):
    """Show recent guard decisions -- allow, deny and error alike -- plus recent policy changes. Read-only. `outcome` optionally filters to one of those three words."""
    return guardrail_audit(limit=limit, outcome=outcome)


def rag_guardrail_propose(rule_id, title, statement, effect="deny",
                          severity="block", match_json="", unless_json="",
                          prior_json="", rationale_source="",
                          how_to_proceed="", version=1, author="", note=""):
    """Propose a guardrail into the shared proposals folder. It enforces NOTHING when this returns: a proposal is an inert file, and a human on each machine that wants it must import it. `match_json` is a JSON object such as {"servers":["rag-tools"],"tools":["rag_clear_store"],"args":[{"arg":"confirm","predicate":"arg_not_equals","value":"ERASE"}]}. The only predicates are always, arg_present, arg_absent, arg_equals, arg_not_equals, arg_glob, arg_in and arg_path_outside_scratch -- there is no expression form here, on purpose."""
    rule, problem = _rule_from_fields(
        rule_id, title, statement, effect, severity, match_json, unless_json,
        prior_json, rationale_source, how_to_proceed, version)
    if problem:
        return {"ok": False, "error": problem, "in_force": False}
    path, problem = propose_guardrail(rule, author=author, note=note)
    if problem:
        return {"ok": False, "error": problem, "in_force": False}
    return {"ok": True, "proposal_path": path, "rule_id": rule_id,
            "in_force": False,
            "next_step": "Someone runs rag_guardrail_import or rag_guardrail_add "
                         "on each machine that should enforce this."}


def rag_guardrail_add(rule_id, title, statement, effect="deny",
                      severity="block", match_json="", unless_json="",
                      prior_json="", rationale_source="", how_to_proceed="",
                      version=1, author=""):
    """Make a guardrail live on THIS machine now, by appending it to the locally signed ledger. This is the only call that starts enforcing a rule, and it affects only this machine. A rule is replaced only by a HIGHER version, so a replayed add cannot silently downgrade policy."""
    rule, problem = _rule_from_fields(
        rule_id, title, statement, effect, severity, match_json, unless_json,
        prior_json, rationale_source, how_to_proceed, version)
    if problem:
        return {"ok": False, "error": problem, "in_force": False}
    record, problem = add_guardrail(rule, author=author, origin="local")
    if problem:
        return {"ok": False, "error": problem, "in_force": False}
    return {"ok": True, "rule_id": rule_id, "seq": record["seq"],
            "in_force": True, "ledger": log_path()}


def rag_guardrail_revoke(rule_id, reason=""):
    """Retire a guardrail on THIS machine by appending a revoke record. The ledger still shows the rule existed and that it was retired: records are never edited or deleted, because a missing line reads as tampering and would deny every guarded call."""
    record, problem = revoke_guardrail(rule_id, reason=reason)
    if problem:
        return {"ok": False, "error": problem}
    return {"ok": True, "rule_id": rule_id, "seq": record["seq"],
            "revoked": True}


def rag_guardrail_import(limit=50):
    """Import pending proposals from the shared folder into THIS machine's ledger. Opt-in by design and never automatic: accepting someone else's rule is a decision made here, with this machine's key, by whoever runs this. Rejected proposals stay in place with the reason reported."""
    report, problem = import_proposals(limit=limit)
    if problem:
        return {"ok": False, "error": problem}
    report["ok"] = True
    return report


# Read-only introspection levers are deliberately never wrapped.
#
# When the ledger is unreadable or its chain is broken, decide() denies
# everything -- including the one tool that would tell you which. A guard that
# blocks the instrument you use to discover that it is blocking turns a
# repairable ledger problem into an outage that has to be debugged by reading
# source. These two mutate nothing, disclose no argument values (the ledger
# stores argument NAMES, never values), and cannot invoke another tool, so what
# the exemption costs is only that a rule cannot hide policy text from someone
# who can already call the tool. Everything that writes -- propose, add, revoke,
# import -- is wrapped and therefore itself subject to policy.
INTROSPECTION_TOOLS = frozenset({"rag_guardrail_status", "rag_guardrail_audit"})


META_TOOLS = (
    (rag_guardrail_status, "rag_guardrail_status"),
    (rag_guardrail_audit, "rag_guardrail_audit"),
    (rag_guardrail_propose, "rag_guardrail_propose"),
    (rag_guardrail_add, "rag_guardrail_add"),
    (rag_guardrail_revoke, "rag_guardrail_revoke"),
    (rag_guardrail_import, "rag_guardrail_import"),
)


def _register_meta_tools(mcp, server, report):
    """Add the guardrail levers to one server, before the wrap pass runs.

    Registering them here means the wrap pass sees them, so the four that write
    -- propose, add, revoke, import -- are enforced like everything else and a
    rule can guard `rag_guardrail_add` itself. The two read-only levers are
    skipped by that pass; see INTROSPECTION_TOOLS for why that exemption is
    narrow and deliberate.
    """
    for fn, name in META_TOOLS:
        try:
            mcp.add_tool(fn, name=name)
        except Exception as exc:  # noqa: BLE001 - boot must not die on one tool
            report["problems"].append(
                "could not register the %s guardrail tool on %s: %s: %s"
                % (name, server, type(exc).__name__, exc))
            continue
        report["meta_tools"].append(name)


# --------------------------------------------------------------------------
# installation
# --------------------------------------------------------------------------


def install(mcp, server_name, meta_tools=None):
    """Guard every tool on one MCPServer. Returns a report; never raises.

    Call it AFTER the server's tools are registered. The schema is computed at
    registration, so wrapping afterwards keeps it; wrapping a server before its
    tools exist would guard an empty list and leave every later tool unguarded
    until the first call re-wrapped it.

    It does not raise on failure, because the failure modes are "the ledger is
    unreadable" and "the SDK moved its internals", and killing eighteen servers
    at boot for the first one turns a policy problem into an outage. What it
    does instead is say so on stderr and put it in the report, and the
    verification gate fails when the report is not clean -- so the loud failure
    happens in the gate rather than at 3am on a Monday.

    `meta_tools` defaults to True only for rag-tools. Registering the six
    guardrail levers on all eighteen servers would add 108 tools to every
    client's context for no gain, since they all act on one shared ledger.
    """
    server = str(server_name or "unknown")
    report = {"server": server, "installed_at": now_iso(), "wrapped": [],
              "already": [], "meta_tools": [], "introspection": [],
              "problems": [], "coverage_assertion": "not installed",
              "rule_count": 0}
    try:
        with _thread_lock:
            first = server not in _installed
            _installed[server] = mcp
        report["already_installed"] = not first
        state, problem = load_policy()
        if problem:
            report["problems"].append(
                "the policy ledger could not be loaded (%s); every guarded call "
                "on this server will be denied until it is repaired" % problem)
        elif not state["chain_ok"]:
            report["problems"].append(
                "the policy ledger failed its integrity check (%s); every "
                "guarded call on this server will be denied"
                % state["chain_problem"])
        else:
            report["rule_count"] = len(state["rules"])
        if meta_tools is None:
            meta_tools = server == "rag-tools"
        if meta_tools:
            _register_meta_tools(mcp, server, report)
        _wrap_registered(mcp, server, report)
        _install_coverage_assertion(mcp, server, report)
    except Exception as exc:  # noqa: BLE001 - a half-installed server is reported
        report["problems"].append(
            "install() raised %s: %s -- this server is NOT fully guarded"
            % (type(exc).__name__, exc))
    for problem in report["problems"]:
        sys.stderr.write("policy_guard[%s]: %s\n" % (server, problem))
    return report


def coverage_report():
    """What is enforced where, and by name what is NOT. Never raises.

    The unguarded list is the reason this exists. A coverage report that only
    enumerates what got wrapped says "18 servers installed" and stays silent
    about the one tool on one of them that a registration-order bug left
    bare -- which is the exact way this layer fails in practice, and the one
    detail that decides whether "guarded" is a claim or a measurement.
    """
    out = {"installed_servers": [], "servers": {}, "unguarded": [],
           "coverage_complete": False}
    try:
        with _thread_lock:
            installed = dict(_installed)
        out["installed_servers"] = sorted(installed)
        for server in sorted(installed):
            tools, problem = _registered_tools(installed[server])
            entry = {"tool_count": 0, "guarded": [], "introspection": [],
                     "problem": problem}
            if tools:
                entry["tool_count"] = len(tools)
                for name in sorted(tools):
                    fn = getattr(tools[name], "fn", None)
                    if getattr(fn, GUARD_ATTR, False):
                        entry["guarded"].append(name)
                    elif name in INTROSPECTION_TOOLS:
                        entry["introspection"].append(name)
                    else:
                        out["unguarded"].append("%s/%s" % (server, name))
            entry["dispatch_guarded"] = bool(getattr(
                installed[server], "call_tool", None)
                and is_guarded(installed[server].call_tool))
            out["servers"][server] = entry
        out["coverage_complete"] = (
            bool(out["installed_servers"])
            and not out["unguarded"]
            and all(entry["problem"] == "" and entry["dispatch_guarded"]
                    for entry in out["servers"].values()))
    except Exception as exc:  # noqa: BLE001 - a report must not crash a server
        out["report_problem"] = "%s: %s" % (type(exc).__name__, exc)
    return out






