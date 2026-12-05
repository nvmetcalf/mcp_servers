"""Prove the fetch guard pins the address it validated.

The property: guarded_get resolves a name once, validates that answer, and then
makes the socket go to that exact address. It must never resolve the name a second
time, because the second answer is the one that opens the socket -- that is DNS
rebinding, and re-checking the first answer cannot close it.

How this is tested without owning a nameserver. Two real HTTP servers are started
on the same port at two different loopback addresses:

    A = 127.0.0.1:P   the address the policy is told it validated
    B = 127.0.0.2:P   the address a second lookup would return

The policy's answer is injected (patching _host_is_public) because a test cannot
authoritatively answer DNS for a hostile domain. What is NOT injected is the
transport's resolver: socket.getaddrinfo is genuinely poisoned to return B for the
requested name, so if the transport ever resolves the name itself it lands on B and
this gate sees it. Which server received the request is the whole measurement, and
it is read from the server's own bound address, not inferred.

The detector self-test runs the identical harness with a plain unpinned session and
requires B to receive the request. If it does not, the harness cannot detect an
unpinned fetch and reporting "pinned" would mean nothing -- so the gate refuses to
report rather than printing a clean sheet it did not earn.
"""

import http.server
import json
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib  # noqa: E402
import content_safety  # noqa: E402

HOST_A = "127.0.0.1"          # where the policy says to go
HOST_B = "127.0.0.2"          # where a second DNS answer would send us
NAME_A = "validated.example"  # one name per policy answer, so the pin differs
NAME_B = "redirected.example"

gate = _gate_lib.Gate("_pin_test.py")


class _Handler(http.server.BaseHTTPRequestHandler):
    """Answers with the address it was bound to, which is the measurement."""

    protocol_version = "HTTP/1.1"
    log_file = None          # set per server: where to append request records
    redirect_to = None       # when set, /redirect answers 302

    def do_GET(self):  # noqa: N802 - required name
        record = {"bound": self.server.server_address[0],
                  "path": self.path,
                  "host_header": self.headers.get("Host")}
        if self.log_file:
            _gate_lib.append_record(self.log_file, record)
        if self.path == "/redirect" and self.redirect_to:
            self.send_response(302)
            self.send_header("Location", self.redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps(record).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):   # silence the default stderr chatter
        pass


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def _records(path):
    """Complete records only. A torn tail is a write in flight, not a finding.

    The old reader did json.loads on every line, so an interleaved append from two
    handler threads raised out of the middle of a control and the gate died with a
    traceback instead of reporting a result.
    """
    return _gate_lib.read_records(path)


def _clear(path):
    return _gate_lib.remove_log(path)


def _start(host, port, log_file, redirect_to=None):
    handler = type("H", (_Handler,), {"log_file": log_file,
                                      "redirect_to": redirect_to})
    srv = _Server((host, port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _free_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind((HOST_A, 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def detector_selftest():
    """The harness must be able to catch an UNPINNED fetch, or it proves nothing.

    Same poisoned resolver, same two servers, a plain requests.Session instead of the
    pinned adapter: the request must land on B. If it lands on A then "landed on A"
    carries no information and every control below this one is theatre.
    """
    import requests

    harness = _gate_lib.selftest_jsonl_log()
    port = _free_port()
    log_a = _gate_lib.scratch_log_path("_pin_selftest_a.jsonl")
    log_b = _gate_lib.scratch_log_path("_pin_selftest_b.jsonl")
    for path in (log_a, log_b):
        _clear(path)
    srv_a = srv_b = None
    real_getaddrinfo = socket.getaddrinfo
    try:
        srv_a = _start(HOST_A, port, log_a)
        try:
            srv_b = _start(HOST_B, port, log_b)
        except OSError as exc:
            raise AssertionError("cannot bind %s:%d, so rebinding cannot be "
                                 "simulated here: %s" % (HOST_B, port, exc))

        def poisoned(host, *args, **kwargs):
            if host in (NAME_A, NAME_B):
                return [(socket.AF_INET, socket.SOCK_STREAM, 0, "",
                         (HOST_B, port))]
            return real_getaddrinfo(host, *args, **kwargs)

        socket.getaddrinfo = poisoned
        try:
            requests.get("http://%s:%d/selftest" % (NAME_A, port), timeout=5)
        except requests.RequestException:
            pass                      # irrelevant: only the destination matters
        finally:
            socket.getaddrinfo = real_getaddrinfo

        hit_a = [r for r in _records(log_a) if r["path"] == "/selftest"]
        hit_b = [r for r in _records(log_b) if r["path"] == "/selftest"]
        if not hit_b:
            raise AssertionError(
                "an UNPINNED request did not reach %s, so this harness cannot "
                "detect a missing pin (A got %d, B got %d)"
                % (HOST_B, len(hit_a), len(hit_b)))
        if hit_a:
            raise AssertionError("the unpinned control also reached %s; the two "
                                 "servers are not distinguishable" % HOST_A)
        return ("%s; an unpinned request reached %s and not %s, so landing on %s "
                "is evidence of a pin" % (harness, HOST_B, HOST_A, HOST_A))
    finally:
        socket.getaddrinfo = real_getaddrinfo
        for srv in (srv_a, srv_b):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for path in (log_a, log_b):
            _clear(path)


def main():
    gate.run_selftest(detector_selftest)

    port = _free_port()
    log_a = _gate_lib.scratch_log_path("_pin_a.jsonl")
    log_b = _gate_lib.scratch_log_path("_pin_b.jsonl")
    for path in (log_a, log_b):
        _clear(path)

    real_getaddrinfo = socket.getaddrinfo
    real_is_public = content_safety._host_is_public
    lookups = []
    srv_a = srv_b = None
    try:
        srv_a = _start(HOST_A, port, log_a,
                       redirect_to="http://%s:%d/final" % (NAME_B, port))
        try:
            srv_b = _start(HOST_B, port, log_b)
        except OSError as exc:
            gate.abort("cannot bind %s:%d to simulate a second DNS answer: %s"
                       % (HOST_B, port, exc))

        policy_answers = {NAME_A: [HOST_A], NAME_B: [HOST_B]}

        def fake_is_public(host):
            addrs = policy_answers.get((host or "").lower())
            if addrs is None:
                return real_is_public(host)
            return True, list(addrs)

        def poisoned(host, *args, **kwargs):
            """What a rebinding nameserver would answer at FETCH time."""
            if host in policy_answers:
                lookups.append(host)
                return [(socket.AF_INET, socket.SOCK_STREAM, 0, "",
                         (HOST_B, port))]
            return real_getaddrinfo(host, *args, **kwargs)

        socket.getaddrinfo = poisoned
        content_safety._host_is_public = fake_is_public

        # ---- 1. the fetch lands on the validated address, not the DNS answer
        response, error = content_safety.guarded_get(
            "http://%s:%d/basic" % (NAME_A, port), timeout=5, retries=0)
        if error:
            gate.abort("guarded_get refused a valid pinned fetch: %s" % error)
        hit_a = [r for r in _records(log_a) if r["path"] == "/basic"]
        hit_b = [r for r in _records(log_b) if r["path"] == "/basic"]
        if not hit_a:
            gate.fail("the pinned fetch did not reach the validated address %s "
                      "(A got %d request(s), B got %d)"
                      % (HOST_A, len(hit_a), len(hit_b)))
        if hit_b:
            gate.fail("the pinned fetch reached %s -- the name was resolved a "
                      "second time, which is the DNS rebinding window this guard "
                      "exists to close" % HOST_B)

        # ---- 2. the name is resolved once: never during the fetch
        if lookups:
            gate.fail("the transport resolved the name %d time(s) during the fetch "
                      "(%s); the validated answer must be reused, not re-asked"
                      % (len(lookups), sorted(set(lookups))))

        # ---- 3. the response records what was pinned
        if response.pinned_to != [HOST_A]:
            gate.fail("response.pinned_to is %r, expected [%r]; a caller relies on "
                      "this to see whether a pin was applied at all"
                      % (response.pinned_to, HOST_A))

        # ---- 4. pinning must not rewrite the Host header
        if hit_a and hit_a[0]["host_header"] != "%s:%d" % (NAME_A, port):
            gate.fail("the server saw Host %r, expected %r. Routing the socket by "
                      "address must not change the name the request carries -- that "
                      "is why _new_conn is overridden and _dns_host is not"
                      % (hit_a[0]["host_header"], "%s:%d" % (NAME_A, port)))

        # ---- 5. a redirect hop gets its OWN pin
        _clear(log_a)
        _clear(log_b)
        lookups[:] = []
        response2, error2 = content_safety.guarded_get(
            "http://%s:%d/redirect" % (NAME_A, port), timeout=5, retries=0)
        if error2:
            gate.fail("a redirect between two validated hosts was refused: %s"
                      % error2)
        hop_a = [r for r in _records(log_a) if r["path"] == "/redirect"]
        hop_b = [r for r in _records(log_b) if r["path"] == "/final"]
        if not hop_a:
            gate.fail("the first hop never reached %s" % HOST_A)
        if not hop_b:
            gate.fail("the redirect hop never reached %s, so the second host did "
                      "not get its own pin (either the first host's pin broke the "
                      "fetch, or no pin was applied at all)" % HOST_B)
        if hop_b and hop_b[0]["host_header"] != "%s:%d" % (NAME_B, port):
            gate.fail("hop 2 sent Host %r, expected %r"
                      % (hop_b[0]["host_header"], "%s:%d" % (NAME_B, port)))
        if response2 is not None and response2.pinned_to != [HOST_B]:
            gate.fail("after the redirect, pinned_to is %r, expected [%r]: the pin "
                      "must be re-keyed per hop, not inherited"
                      % (response2.pinned_to, HOST_B))
        if lookups:
            gate.fail("the redirect hop resolved a name (%s) instead of using the "
                      "address its own policy check produced" % sorted(set(lookups)))

        # ---- 6. a socket that lands somewhere unapproved is refused
        real_create = content_safety.urllib3.util.connection.create_connection
        try:
            content_safety._host_is_public = (
                lambda host, _p=policy_answers: (True, [HOST_B])
                if host in _p else real_is_public(host))

            def lying_connect(address, *args, **kwargs):
                """Pretend a connect toward HOST_B ended up connected to HOST_A."""
                return real_create((HOST_A, address[1]), *args, **kwargs)

            content_safety.urllib3.util.connection.create_connection = \
                lying_connect
            conn = content_safety._PinnedHTTPConnection(NAME_A, port)
            conn.pinned_addresses = (HOST_B,)
            try:
                conn._new_conn()
                gate.fail("a socket connected to %s was accepted while the policy "
                          "allowed only %s -- the peer check is what keeps this "
                          "honest if a urllib3 upgrade stops calling _new_conn"
                          % (HOST_A, HOST_B))
            except content_safety.PinningError as exc:
                if "connected to" not in str(exc):
                    gate.fail("PinningError did not name the peer: %s" % exc)
            except Exception as exc:  # noqa: BLE001
                gate.fail("_new_conn raised %s, expected PinningError: %s"
                          % (type(exc).__name__, exc))
            finally:
                try:
                    conn.close()
                except Exception:
                    # This connection was opened to prove it refuses to reach an
                    # unapproved peer. Whether it tears down cleanly says nothing
                    # about that, and raising here would replace the pinning
                    # finding with a teardown traceback -- so it is
                    # intentionally ignored.
                    pass
        finally:
            content_safety.urllib3.util.connection.create_connection = real_create
            content_safety._host_is_public = fake_is_public

        # ---- 7. no pin means refusal, never a fresh lookup
        lookups[:] = []
        conn2 = content_safety._PinnedHTTPConnection(NAME_A, port)
        conn2.pinned_addresses = ()
        try:
            conn2._new_conn()
            gate.fail("a connection with no pinned address connected anyway; it "
                      "must refuse, because falling back to a lookup is the race")
        except content_safety.PinningError:
            pass
        except Exception as exc:  # noqa: BLE001
            gate.fail("unpinned connection raised %s, expected PinningError: %s"
                      % (type(exc).__name__, exc))
        finally:
            try:
                conn2.close()
            except Exception:
                # Intentional: the finding under test is that this connection
                # refused to connect at all. A failure closing a socket that
                # never opened cannot change that, and must not bury it.
                pass
        if lookups:
            gate.fail("the no-pin path performed a DNS lookup (%s); refusing is the "
                      "only correct behaviour" % sorted(set(lookups)))

        # ---- 8. pinning must leave the TLS identity alone
        mixin = content_safety._PinnedConnectionMixin
        for rewritten in ("host", "_dns_host", "server_hostname"):
            if rewritten in mixin.__dict__:
                gate.fail("_PinnedConnectionMixin overrides %r; overriding the name "
                          "would send Host: 127.0.0.1 and verify the certificate "
                          "against an IP address" % rewritten)
        https_conn = content_safety._PinnedHTTPSConnection(NAME_A, 443)
        if https_conn.host != NAME_A:
            gate.fail("an HTTPS pinned connection reports host %r, expected %r; SNI "
                      "and certificate matching both derive from this"
                      % (https_conn.host, NAME_A))
        if not issubclass(content_safety._PinnedHTTPSConnection,
                          content_safety.urllib3.connection.HTTPSConnection):
            gate.fail("_PinnedHTTPSConnection no longer derives from urllib3's "
                      "HTTPSConnection, so TLS may be bypassed entirely")
        https_conn.close()

    finally:
        socket.getaddrinfo = real_getaddrinfo
        content_safety._host_is_public = real_is_public
        for srv in (srv_a, srv_b):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for path in (log_a, log_b):
            left_behind = _clear(path)
            if left_behind:
                gate.note("a scratch log was left behind, not deleted: %s"
                          % left_behind)

    gate.note("the policy's DNS answer is injected; the transport's resolver is "
              "genuinely poisoned, and which server received the request is read "
              "from that server's own bound address")
    gate.note("the TLS server name is asserted structurally (the mixin must not "
              "override host/_dns_host/server_hostname, and the pinned HTTPS "
              "connection must still derive from HTTPSConnection); no TLS "
              "handshake is run here")
    if gate.ok:
        gate.summary("pinning holds: fetched the validated address while DNS said "
                     "otherwise, resolved zero times in the transport, re-pinned "
                     "per redirect hop, refused an unapproved peer and a pin-less "
                     "connection, and left Host and the TLS name untouched")
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())




