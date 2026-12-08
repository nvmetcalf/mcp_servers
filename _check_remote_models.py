"""_check_remote_models.py -- a RAG role can be served from another machine.

Why a live fake endpoint
------------------------
Every other claim here is a pure function and could be asserted against a dict.
The claim that matters is not "the config parses" but "when the embedder is
remote, the bytes go to the remote host and NO local process starts". A config
reader cannot show that, and the bug it has to rule out is the expensive one: a
remote block whose probe fails falling through to the local launcher, which quietly
starts a second copy of the model on this machine and embeds with it while the
operator believes the GPU box across the room is doing the work.

So this gate runs a throwaway HTTP server on loopback that answers /props and
/v1/embeddings, points the config at it, and checks what actually arrives:

  * the Authorization header carries the configured bearer token;
  * rag_tools.subprocess.Popen is replaced with one that RAISES, so any local
    launch is a test failure rather than a side effect nobody noticed;
  * the returned vectors are the fake server's, which proves the request went
    there and not to the real daemon on 8911.

The server is bound to 127.0.0.1 on an ephemeral port and shut down in a finally.
Nothing here reaches the network beyond loopback.
"""
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib as gl  # noqa: E402
import _workspace  # noqa: E402

FAKE_KEY = "gate-probe-secret-do-not-echo"
FAKE_DIM = 768


class _FakeEndpoint(BaseHTTPRequestHandler):
    """The smallest thing that behaves like a remote llama-server."""

    calls = []

    def log_message(self, *args):  # silence the default stderr chatter
        return

    def _send(self, payload, code=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).calls.append({"path": self.path,
                                 "auth": self.headers.get("Authorization") or ""})
        if self.path == "/props":
            return self._send({"model_path": "remote-fake.gguf", "modalities": True})
        if self.path == "/v1/models":
            return self._send({"object": "list",
                               "data": [{"id": "declared-fake-model"}]})
        if self.path == "/health":
            return self._send({"status": "ok"})
        return self._send({"error": "no such path"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            sent = json.loads(raw.decode("utf-8"))
        except ValueError:
            sent = {}
        type(self).calls.append({"path": self.path,
                                 "auth": self.headers.get("Authorization") or "",
                                 "body": sent})
        if self.path.endswith("/embedding"):
            inputs = sent.get("input") or []
            count = len(inputs) if isinstance(inputs, list) else 1
            # A vector the fake could not have produced locally: distinct, fixed,
            # and long enough to pass the dimension check.
            vectors = [{"index": i, "embedding": [0.001 * (i + 1)] + [0.0] * (FAKE_DIM - 1),
                        "index_object": None} for i in range(count)]
            return self._send({"data": vectors, "usage": {"prompt_tokens": 3}})
        return self._send({"error": "no such path"}, 404)


def start_fake():
    _FakeEndpoint.calls = []
    server = HTTPServer(("127.0.0.1", 0), _FakeEndpoint)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


def remote_cfg(base, key=FAKE_KEY, model="declared-fake-model", dim=FAKE_DIM):
    """A config dict with the embed role pointed at `base`."""
    import _rag_config
    cfg, _source, error = _rag_config.load_config()
    if error:
        raise AssertionError("the shipped rag_config.json will not load: %s" % error)
    cfg = json.loads(json.dumps(cfg))  # deep copy; never mutate the loaded object
    cfg["remote_endpoints"] = {
        "embed": {"enabled": True, "base_url": base, "api_key": key,
                  "model": model, "dimension": dim, "verify_tls": True},
        "rerank": {"enabled": False},
        "generator": {"enabled": False},
    }
    return cfg


def selftest() -> str:
    """Every refusal this feature relies on must be demonstrated firing.

    A guard that is never shown failing is indistinguishable from a guard that is
    never needed, and this file's whole value is the refusals.
    """
    import _rag_config

    base = {"paths": {"workspace_root": ""}}

    def one(role_block):
        cfg = json.loads(json.dumps(base))
        cfg["remote_endpoints"] = {"embed": role_block}
        return cfg

    refused = 0
    for label, block in (
            ("plain http to a non-loopback host",
             {"enabled": True, "base_url": "http://gpu.example:8911",
              "api_key": "x", "model": "m", "dimension": 768}),
            ("credentials inside the URL",
             {"enabled": True, "base_url": "https://user:pass@host:8911",
              "api_key": "x", "model": "m", "dimension": 768}),
            ("a non-http scheme",
             {"enabled": True, "base_url": "file:///etc/passwd",
              "api_key": "x", "model": "m", "dimension": 768}),
            ("no scheme at all",
             {"enabled": True, "base_url": "gpu.example:8911",
              "api_key": "x", "model": "m", "dimension": 768}),
            ("a query string on the origin",
             {"enabled": True, "base_url": "https://host:8911/?key=leak",
              "api_key": "x", "model": "m", "dimension": 768})):
        _b, error = _rag_config.remote_base(one(block), "embed")
        if not error:
            raise AssertionError("remote_base accepted %s" % label)
        refused += 1

    # A trailing slash must not become a double slash, and a proxy prefix must
    # survive -- both are silent 404s otherwise.
    ok, _e = _rag_config.remote_base(
        one({"enabled": True, "base_url": "https://host:8911/rag/",
             "api_key": "x", "model": "m", "dimension": 768}), "embed")
    if ok != "https://host:8911/rag":
        raise AssertionError("base_url normalisation wrong: %r" % ok)

    # Cleartext off-loopback is a recorded operator decision, not a silent hole.
    # The opt-in must accept it AND every check it relaxes must move to warnings --
    # otherwise a deployment is refused for a reason the operator already signed
    # off on, which is how an escape hatch ends up half-open.
    _opt = one({"enabled": True, "base_url": "http://gpu.example:8911",
                "model": "m", "dimension": 768, "verify_tls": False,
                "allow_insecure_remote": True})
    _bo, _eo = _rag_config.remote_base(_opt, "embed")
    if _bo != "http://gpu.example:8911":
        raise AssertionError("allow_insecure_remote did not accept cleartext: %r %r"
                             % (_bo, _eo))
    _e5, _w5 = _rag_config.remote_problems(_opt)
    if any("bearer token" in e or "verify_tls" in e for e in _e5):
        raise AssertionError("the cleartext opt-in left an error it exists to "
                             "relax: %r" % _e5)
    if not any("CLEARTEXT" in w for w in _w5):
        raise AssertionError("cleartext was accepted without warning about it")
    # A typo must not open it. "false" as a string is what hand-edited JSON writes,
    # and honouring truthy junk here would enable cleartext by accident.
    _bt, _et = _rag_config.remote_base(one({
        "enabled": True, "base_url": "http://gpu.example:8911", "api_key": "x",
        "model": "m", "dimension": 768, "allow_insecure_remote": "false"}), "embed")
    if not _et:
        raise AssertionError('allow_insecure_remote:"false" opened cleartext')

    # A pasted curl URL must not become a doubled path, and a proxy prefix must
    # survive: the difference between a working call and a 404 that reads like a
    # broken model rather than a broken URL. These use https so they test stripping
    # alone -- on plain http off-loopback the transport refusal fires FIRST, which is
    # the right precedence: the exposure is the primary complaint, and a stripped
    # URL that is still refused would just bury it.
    for _pasted, _want in (("https://host:8911/v1/embeddings", "https://host:8911"),
                           ("https://host:8911/rerank/", "https://host:8911"),
                           ("https://host:8911/rag/v1/chat/completions",
                            "https://host:8911/rag"),
                           ("http://127.0.0.1:8911/v1/embeddings",
                            "http://127.0.0.1:8911")):
        _bp, _ep = _rag_config.remote_base(
            one({"enabled": True, "base_url": _pasted, "api_key": "x",
                 "model": "m", "dimension": 768}), "embed")
        if _bp != _want:
            raise AssertionError("endpoint path not stripped from %r: got %r, "
                                 "want %r (%r)" % (_pasted, _bp, _want, _ep))
    # Cleartext plus a pasted path: both rules apply, and stripping must still run
    # once the transport is opted in, or the opt-in leaves the doubled URL behind.
    _bs, _es = _rag_config.remote_base(one({
        "enabled": True, "base_url": "http://gpu.example:8911/v1/embeddings",
        "api_key": "x", "model": "m", "dimension": 768,
        "allow_insecure_remote": True}), "embed")
    if _bs != "http://gpu.example:8911":
        raise AssertionError("cleartext opt-in did not strip the endpoint path: "
                             "%r (%r)" % (_bs, _es))
    _bn, _en = _rag_config.remote_base(one({
        "enabled": True, "base_url": "http://gpu.example:8911/v1/embeddings",
        "api_key": "x", "model": "m", "dimension": 768}), "embed")
    if _bn:
        raise AssertionError("cleartext without the opt-in was accepted once a path "
                             "was present: %r" % _bn)
    if not any("allow_insecure_remote" in e for e in (_en,)):
        raise AssertionError("the cleartext refusal does not name its opt-in, so "
                             "the operator is told the rule and not the fix: %r"
                             % _en)

    # Off-loopback with no token is an error; loopback without one is only a
    # warning, because a local llama-server started without --api-key is normal.
    _e1, _w1 = _rag_config.remote_problems(one({
        "enabled": True, "base_url": "https://gpu.example:8911",
        "model": "m", "dimension": 768}))
    if not any("bearer token" in e for e in _e1):
        raise AssertionError("an unauthenticated remote endpoint was not an error")
    _e2, _w2 = _rag_config.remote_problems(one({
        "enabled": True, "base_url": "http://127.0.0.1:8911",
        "model": "m", "dimension": 768}))
    if any("bearer token" in e for e in _e2):
        raise AssertionError("loopback without a key was called an error")

    # Turning TLS verification off across the internet must be an error, not a
    # preference, because document text is what travels that connection.
    _e3, _w3 = _rag_config.remote_problems(one({
        "enabled": True, "base_url": "https://gpu.example:8911",
        "api_key": "x", "model": "m", "dimension": 768, "verify_tls": False}))
    if not any("verify_tls" in e for e in _e3):
        raise AssertionError("verify_tls false on a public endpoint was not an error")

    # An embed role with no declared dimension cannot support the fingerprint.
    _e4, _w4 = _rag_config.remote_problems(one({
        "enabled": True, "base_url": "https://gpu.example:8911",
        "api_key": "x", "model": "m", "dimension": 0}))
    if not any("dimension" in e for e in _e4):
        raise AssertionError("a remote embedder with no dimension was accepted")

    # The report must not carry the secret, in any fragment.
    report = json.dumps(_rag_config.remote_report(one({
        "enabled": True, "base_url": "https://gpu.example:8911",
        "api_key": "supersecrettoken1234", "model": "m",
        "dimension": 768}), "embed"))
    if "supersecrettoken1234" in report:
        raise AssertionError("remote_report echoed the bearer token")
    if '"api_key_configured": true' not in report:
        raise AssertionError("remote_report lost the presence flag")

    # `enabled` must be exactly true. "false" as a string is what a hand-edited
    # JSON produces, and treating it as enabled would open a remote path by typo.
    if _rag_config.is_remote(one({"enabled": "false"}), "embed"):
        raise AssertionError('enabled:"false" was treated as enabled')
    # The projector is a LAUNCH flag, so which machine needs the file depends on which
    # machine launches the server. Both ways this used to be wrong are pinned here: a
    # missing LOCAL file was reported on a remote role that never reads it, and a bare
    # model name in mmproj_override -- which resolves against workspace_root to a
    # nonexistent path, and is consulted BEFORE the profile's own mmproj -- passed with
    # no warning at all while silently disabling the projector.
    with tempfile.TemporaryDirectory() as tmp:
        good = os.path.join(tmp, "mmproj-good.gguf")
        with open(good, "wb") as handle:
            handle.write(b"GGUF")
        absent = os.path.join(tmp, "absent.gguf")
        prof_ok = {"mmproj": good}

        def mm(override=None, enabled=True):
            cfg = {"models": {"active": "p"}, "multimodal": {"enabled": enabled}}
            if override is not None:
                cfg["multimodal"]["mmproj_override"] = override
            return cfg

        if _rag_config.mmproj_advice(mm(), prof_ok, False):
            raise AssertionError("a valid local projector produced a warning")
        shadowed = _rag_config.mmproj_advice(mm("mmproj-bare-name"), prof_ok, False)
        if "mmproj_override" not in shadowed or good not in shadowed:
            raise AssertionError("an override that shadows a working profile path did "
                                 "not name both the key and the file it buried: %r"
                                 % shadowed)
        missing = _rag_config.mmproj_advice(mm(), {"mmproj": absent}, False)
        if "missing" not in missing or "models.profiles" not in missing:
            raise AssertionError("a missing local projector did not name the key to "
                                 "fix: %r" % missing)
        remote_note = _rag_config.mmproj_advice(mm(), {"mmproj": absent}, True)
        if "missing" in remote_note:
            raise AssertionError("a remote embed role was told a local file is "
                                 "missing, which it never reads: %r" % remote_note)
        if "run_multimodal_probe" not in remote_note:
            raise AssertionError("the remote case gave no way to actually verify "
                                 "media support: %r" % remote_note)
        if _rag_config.mmproj_advice(mm(enabled=False), prof_ok, False):
            raise AssertionError("multimodal disabled still warned about a projector")

    return ("%d malformed remote endpoints refused; base_url normalised; cleartext "
            "refused by default and accepted only under allow_insecure_remote, which "
            "must be exactly true and moves its sibling checks to warnings; a pasted "
            "endpoint path stripped while a proxy prefix survives; unauthenticated "
            "off-loopback an error while loopback is only a warning; verify_tls false "
            "on https an error; a missing dimension an error; the token kept out of "
            "the report; an mmproj override that shadows a working path caught, and a "
            "local projector file no longer demanded of a machine that runs no "
            "embedder" % refused)


def main() -> int:
    gate = gl.Gate("_check_remote_models.py")
    gate.run_selftest(selftest)

    import _rag_config
    import rag_tools

    server, base = start_fake()
    real_popen = rag_tools.subprocess.Popen
    launched = []

    def poisoned_popen(*args, **kwargs):
        """Any local launch while a role is remote is the finding itself."""
        launched.append(args[0] if args else kwargs.get("args"))
        raise AssertionError("a local llama-server was launched for a remote role")

    try:
        # 1. The remote path is taken, and nothing local is started.
        rag_tools.subprocess.Popen = poisoned_popen
        cfg = remote_cfg(base)
        got, problem = rag_tools.ensure_server(cfg)
        if problem:
            gate.fail("ensure_server refused the reachable remote endpoint: %s"
                      % problem)
        elif got != base:
            gate.fail("ensure_server returned %r, not the configured %r"
                      % (got, base))
        if launched:
            gate.fail("a local process was launched for a remote embed role: %r"
                      % launched[0])

        # 2. The token actually travelled, to the configured host.
        gets = [c for c in _FakeEndpoint.calls
                if not c["path"].endswith("/embedding")]
        if not gets:
            gate.fail("the remote endpoint received no liveness probe")
        elif not any(c["auth"] == "Bearer %s" % FAKE_KEY for c in gets):
            gate.fail("no liveness probe carried the bearer token; saw %r"
                      % [c["auth"] for c in gets][:3])

        # 3. A real embed call crosses the wire and the vectors come back from
        #    THERE. The fake writes 0.001 in slot 0, which the local model on 8911
        #    could not produce, so matching it proves provenance, not luck.
        matrix, _meta, embed_error = rag_tools.embed(cfg, ["probe text"])
        if embed_error:
            gate.fail("embedding through the remote endpoint failed: %s"
                      % embed_error)
        elif matrix.shape[1] != FAKE_DIM:
            gate.fail("remote embed returned %d dims, expected %d"
                      % (matrix.shape[1], FAKE_DIM))
        elif abs(float(matrix[0][0]) - 0.001) > 1e-9:
            gate.fail("the vectors did not come from the fake endpoint (slot 0 was "
                      "%r), so the request went somewhere else"
                      % float(matrix[0][0]))
        posts = [c for c in _FakeEndpoint.calls
                 if c["path"].endswith("/embedding")]
        if not posts:
            gate.fail("no /embedding request reached the remote endpoint")
        elif posts[0]["auth"] != "Bearer %s" % FAKE_KEY:
            gate.fail("the embedding request was sent without the bearer token")

        # 4. The fingerprint records the endpoint and the model name, so swapping
        #    the remote model cannot be searched as though it were the old one.
        local_cfg, _s, _e = _rag_config.load_config()
        fp_local, err_local = rag_tools.fingerprint(local_cfg)
        fp_remote, err_remote = rag_tools.fingerprint(cfg)
        if err_local:
            gate.fail("the local fingerprint stopped working: %s" % err_local)
        if err_remote:
            gate.fail("the remote fingerprint could not be built: %s" % err_remote)
        if fp_local and fp_remote:
            if fp_local["fingerprint"] == fp_remote["fingerprint"]:
                gate.fail("local and remote configs share a fingerprint, so a store "
                          "built one way would be searched by the other silently")
            if fp_remote.get("embed_source", "") != "remote:%s" % base:
                gate.fail("the fingerprint does not record the endpoint: %r"
                          % fp_remote.get("embed_source"))
        swapped = remote_cfg(base, model="a-different-model")
        fp_swapped, _ = rag_tools.fingerprint(swapped)
        if fp_remote and fp_swapped and (
                fp_remote["fingerprint"] == fp_swapped["fingerprint"]):
            gate.fail("changing the declared remote model left the fingerprint "
                      "alone, so the model name is not part of the store's identity")

        # 5. A remote block that cannot be resolved must NOT fall back to local.
        broken = remote_cfg(base)
        broken["remote_endpoints"]["embed"]["base_url"] = "gpu.example:8911"
        got_broken, problem_broken = rag_tools.ensure_server(broken)
        if got_broken:
            gate.fail("an unresolvable remote endpoint returned a base URL (%r), "
                      "which means it fell back to something local" % got_broken)
        if not problem_broken:
            gate.fail("an unresolvable remote endpoint reported no problem")

        # 6. The secret stays out of everything a caller can see.
        if FAKE_KEY in json.dumps(_rag_config.remote_report(cfg, "embed")):
            gate.fail("remote_report leaked the configured token")
        _errs, warns = _rag_config.validate(cfg)
        if FAKE_KEY in json.dumps(warns):
            gate.fail("rag_validate_config's warnings contained the token")
    finally:
        rag_tools.subprocess.Popen = real_popen
        server.shutdown()
        server.server_close()

    gate.summary(
        "a remote embed role was served end to end from a loopback stand-in: the "
        "bearer token travelled, the vectors came back from that host, no local "
        "process was launched (Popen was rigged to raise), the fingerprint changed "
        "with the endpoint and with the model name, an unresolvable endpoint "
        "refused instead of falling back, and the token appeared in no report")
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())


