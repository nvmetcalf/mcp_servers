"""Prove max_bytes bounds the DOWNLOAD, not just the bytes handed to the caller.

The failure this closes is subtle because the old behaviour looked correct from the
outside: reading the body whole and slicing it afterwards still returned an error
message naming the cap accurately. What it did not do was stop the peer. Measured
against a local server streaming a chunked body, a 1024-byte cap let the host push
8,388,608 bytes before anything complained -- every byte of memory the cap existed to
refuse had already been spent.

So the measurement here is taken on the SERVER side: how many bytes it managed to
write before the client went away. A cap that is enforced while bytes arrive leaves
the peer far short of the total; a cap applied after buffering lets it finish. The
client's own error string is checked too, but only as a secondary claim, because
that string was already accurate in the broken version.

The detector self-test fetches the same body with no cap at all and requires the
server to have written all of it. If an uncapped read also comes up short, then
"the server came up short" proves nothing and the gate refuses to report.
"""

import http.server
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib  # noqa: E402
import content_safety  # noqa: E402
import requests  # noqa: E402

HOST = "127.0.0.1"
NAME = "capcheck.example"
BIG = 8 * 1024 * 1024          # same order the original measurement used
CAP = 1024
CHUNK = 65536

gate = _gate_lib.Gate("_cap_test.py")


class _Handler(http.server.BaseHTTPRequestHandler):
    """Streams a chunked body and records how much it actually got out."""

    protocol_version = "HTTP/1.1"
    log_file = None
    redirect_to = None

    def do_GET(self):  # noqa: N802 - required name
        # The query string carries the control tag, so records from different
        # controls are distinguishable without ever deleting the log mid-run:
        # Windows refuses to remove a file another thread has open for append, and
        # a handler still writing from the previous control made that a real crash.
        route = self.path.split("?", 1)[0]
        tag = self.path.split("?", 1)[1] if "?" in self.path else ""
        if route.startswith("/redirect/"):
            target = "/body/%s?hop=%s" % (route.rsplit("/", 1)[1], tag)
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self._record(self.path, 0, 0)
            return
        if route == "/small":
            body = b"alpha beta gamma"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self._record(self.path, len(body), len(body))
            return
        if route.startswith("/exact/"):
            total = int(route.rsplit("/", 1)[1])
            body = bytes(bytearray((i * 7 + 11) % 251 for i in range(total)))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self._record(self.path, len(body), total)
            return
        total = int(route.rsplit("/", 1)[1])
        self.send_response(200)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        sent = 0
        try:
            while sent < total:
                size = min(CHUNK, total - sent)
                self.wfile.write(b"%x\r\n" % size)
                self.wfile.write(b"x" * size)
                self.wfile.write(b"\r\n")
                self.wfile.flush()
                sent += size
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            # The client stopped reading. That is the outcome a working cap is
            # supposed to cause, so it is recorded, not reported as a server fault.
            pass
        self._record(self.path, sent, total)

    def _record(self, path, sent, total):
        if not self.log_file:
            return
        # Serialised through _gate_lib. Handler threads finish at the same moment
        # -- the 8 MB body thread is still writing when the next control's request
        # is served -- and an unlocked append let two records interleave.
        _gate_lib.append_record(self.log_file, {"path": path, "sent": sent,
                                                "total": total})

    def log_message(self, *args):
        pass


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request, client_address):
        """Swallow the reset traceback socketserver would print.

        A peer that hangs up mid-body is the expected outcome of a working cap, and
        _verify_all.py merges stderr into stdout and reads the tail as the verdict --
        so a stack trace here would be mistaken for the gate's own summary.
        """
        try:
            request.close()
        except OSError:
            pass


def _start(log_file, redirect_to=None):
    handler = type("H", (_Handler,), {"log_file": log_file,
                                      "redirect_to": redirect_to})
    srv = _Server((HOST, 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _clear(path):
    return _gate_lib.remove_log(path)


def _records(path):
    return _gate_lib.read_records(path)


def _wait_for(path, needle, timeout=10.0):
    """The handler records on exit, which can lag the client's return."""
    return _gate_lib.wait_for_record(path, needle, timeout)


def _nothing_recorded(path, what):
    """A failure message that says what IS in the log, not just that it is empty.

    The original said "recorded nothing" and left it there. Half a record on disk
    is a different finding from an empty file -- it means the write was torn, not
    that the transfer never happened -- and that distinction is the difference
    between fixing the harness and fixing the guard.
    """
    return ("%s; the log held %d complete record(s) and an unterminated tail of "
            "%r" % (what, len(_records(path)),
                    _gate_lib.pending_tail(path)[:80]))


class _Policy:
    """Inject the policy's DNS answer so a loopback target is fetchable.

    Only the address-approval answer is injected. The transfer itself is a real
    socket against a real server, which is the part whose byte count matters.
    """

    def __enter__(self):
        self.real = content_safety._host_is_public

        def fake(host):
            if (host or "").lower() == NAME:
                return True, [HOST]
            return self.real(host)

        content_safety._host_is_public = fake
        return self

    def __exit__(self, *exc):
        content_safety._host_is_public = self.real
        return False


def detector_selftest():
    """An UNCAPPED fetch must pull the whole body, or a short write means nothing.

    Without this, "the server only wrote 200 KB of the 8 MB" is indistinguishable
    from "the server cannot finish a body", and the gate would print a pass for a
    harness that never measured anything.
    """
    harness = _gate_lib.selftest_jsonl_log()
    log = _gate_lib.scratch_log_path("_cap_selftest.jsonl")
    _clear(log)
    srv = None
    probe = 2 * 1024 * 1024
    try:
        srv, port = _start(log)
        with _Policy():
            _response, error = content_safety.guarded_get(
                "http://%s:%d/body/%d" % (NAME, port, probe),
                timeout=30, retries=0)
        if error:
            raise AssertionError("uncapped fetch was refused: %s" % error)
        record = _wait_for(log, "/body/%d" % probe)
        if record is None:
            raise AssertionError("the server recorded no transfer, so bytes "
                                 "written cannot be measured at all")
        if record["sent"] != record["total"]:
            raise AssertionError("an UNCAPPED read delivered only %d of %d bytes, "
                                 "so a short write cannot be attributed to the cap"
                                 % (record["sent"], record["total"]))
        return ("%s; an uncapped fetch delivered all %d bytes, so a server that "
                "comes up short is evidence the cap stopped the download"
                % (harness, record["sent"]))
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        _clear(log)


def main():
    gate.run_selftest(detector_selftest)

    log = _gate_lib.scratch_log_path("_cap_main.jsonl")
    _clear(log)
    srv = None
    real_session_close = requests.Session.close
    try:
        srv, port = _start(log)

        # ---- 1. the cap stops the DOWNLOAD, measured on the server
        with _Policy():
            _r, error = content_safety.guarded_get(
                "http://%s:%d/body/%d?c=1" % (NAME, port, BIG),
                timeout=30, retries=0, max_bytes=CAP)
        record = _wait_for(log, "/body/%d?c=1" % BIG)
        if record is None:
            gate.abort(_nothing_recorded(log, "the server recorded nothing for the "
                                              "capped fetch"))
        if not error:
            gate.fail("an %d byte body passed a %d byte cap" % (BIG, CAP))
        else:
            if str(CAP) not in error or "cap" not in error.lower():
                gate.fail("the refusal does not name the cap (%r); this half was "
                          "already true in the broken version, so it is necessary "
                          "and nowhere near sufficient" % error)
            gate.note("capped fetch: server wrote %d of %d bytes before the client "
                      "stopped (%s)" % (record["sent"], record["total"], error))
            if record["sent"] >= record["total"]:
                gate.fail("THE CAP DID NOT BOUND THE DOWNLOAD: the peer delivered "
                          "all %d bytes for a %d byte cap. The body was buffered "
                          "whole and sliced afterwards, which spends the memory the "
                          "cap exists to refuse while still returning a message that "
                          "names the cap correctly" % (record["sent"], CAP))
            if record["sent"] > record["total"] // 4:
                gate.fail("the peer delivered %d of %d bytes for a %d byte cap; a "
                          "cap that bites while bytes arrive stops far short of the "
                          "total" % (record["sent"], record["total"], CAP))

        # ---- 2. an under-cap body arrives intact, byte for byte
        exact = 5000
        expected = bytes(bytearray((i * 7 + 11) % 251
                                   for i in range(exact)))
        with _Policy():
            response, error = content_safety.guarded_get(
                "http://%s:%d/exact/%d?c=2" % (NAME, port, exact),
                timeout=30, retries=0, max_bytes=100000)
        if error:
            gate.fail("a %d byte body was refused by a 100000 byte cap: %s"
                      % (exact, error))
        else:
            if response.content != expected:
                gate.fail("the under-cap body is corrupted: %d bytes came back, "
                          "expected %d and a specific pattern. A capped call is "
                          "reassembled by hand, so it must be indistinguishable "
                          "from one requests buffered itself"
                          % (len(response.content), len(expected)))
            # .text must be what the SAME body produces with no cap at all. The
            # property is "the caller cannot tell it was reassembled by hand", and
            # that is a comparison against an uncapped fetch -- not against a
            # hand-decoded expectation, which would just re-encode whatever
            # decoding policy requests happens to use (this body is not valid
            # UTF-8, and the server declares charset=utf-8).
            with _Policy():
                plain, plain_error = content_safety.guarded_get(
                    "http://%s:%d/exact/%d?c=2b" % (NAME, port, exact),
                    timeout=30, retries=0)
            if plain_error:
                gate.fail("the uncapped comparison fetch was refused: %s"
                          % plain_error)
            else:
                if plain.content != response.content:
                    gate.fail("a capped call returns different bytes than the same "
                              "uncapped call: %d vs %d"
                              % (len(response.content), len(plain.content)))
                if plain.text != response.text:
                    gate.fail("response.text on a capped call (%r...) differs from "
                              "the uncapped one (%r...). Assigning _content is how "
                              "requests caches a body itself; if .text diverges, "
                              "callers can tell the body was rebuilt by hand"
                              % (response.text[:24], plain.text[:24]))

            # ---- 3. the capped path must not drop the pin
            if response.pinned_to != [HOST]:
                gate.fail("a capped response reports pinned_to %r, expected [%r]; "
                          "capping and pinning are separate controls and both have "
                          "to survive being used together"
                          % (response.pinned_to, HOST))

        # ---- 4. the cap survives a redirect hop
        with _Policy():
            _r, error = content_safety.guarded_get(
                "http://%s:%d/redirect/%d?c=4" % (NAME, port, BIG),
                timeout=30, retries=0, max_bytes=CAP)
        hop = _wait_for(log, "/body/%d?hop=c=4" % BIG)
        if hop is None:
            gate.fail(_nothing_recorded(
                log, "the redirected body was never fetched, so the cap on hop 2 "
                     "was never exercised (%s)" % error))
        else:
            if not error or str(CAP) not in error:
                gate.fail("the %d byte cap did not apply after a redirect: %r"
                          % (CAP, error))
            if hop["sent"] >= hop["total"]:
                gate.fail("the peer delivered all %d bytes on the redirected hop "
                          "for a %d byte cap -- the cap is set on the first "
                          "request and lost on the hop" % (hop["sent"], CAP))

        # ---- 5. a streamed response releases the Session that opened it
        # The caller receives the response and never the session, so without the
        # binding the pool and its sockets survive until collection.
        closes = []

        def counting_close(self):
            closes.append(1)
            return real_session_close(self)

        requests.Session.close = counting_close
        try:
            with _Policy():
                clean, error = content_safety.guarded_get(
                    "http://%s:%d/exact/1000?c=5a" % (NAME, port),
                    timeout=30, retries=0, stream=True)
            if error:
                gate.fail("a streamed under-cap fetch was refused: %s" % error)
            else:
                b"".join(clean.iter_content(4096))
                before = len(closes)
                clean.close()
                if len(closes) == before:
                    gate.fail("closing a cleanly read streamed response did not "
                              "close its Session")

            with _Policy():
                partial, error = content_safety.guarded_get(
                    "http://%s:%d/body/%d?c=5b" % (NAME, port, BIG),
                    timeout=30, retries=0, stream=True)
            if error:
                gate.fail("a streamed fetch was refused: %s" % error)
            else:
                walker = partial.iter_content(CHUNK)
                next(walker, None)
                walker.close()
                before = len(closes)
                partial.close()
                if len(closes) == before:
                    gate.fail("a caller that walked away mid-body leaked the "
                              "Session: closing the response must release the "
                              "pool, because the caller was never handed it")

            with _Policy():
                capped, error = content_safety.guarded_get(
                    "http://%s:%d/body/%d?c=5c" % (NAME, port, BIG),
                    timeout=30, retries=0, stream=True, max_bytes=CAP)
            if error:
                gate.fail("a capped streamed fetch was refused up front: %s" % error)
            else:
                before = len(closes)
                tripped = False
                try:
                    for _chunk in capped.iter_content(1024):
                        pass
                except OSError:
                    tripped = True
                if not tripped:
                    gate.fail("a capped streamed body did not raise once it passed "
                              "the cap")
                if len(closes) == before:
                    gate.fail("the capped stream did not release its Session when "
                              "the cap tripped -- this is the path that used to "
                              "leak, because nothing downstream ever saw the object")
        finally:
            requests.Session.close = real_session_close

    finally:
        requests.Session.close = real_session_close
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        time.sleep(0.4)          # let handler threads finish recording
        left_behind = _clear(log)
        if left_behind:
            gate.note("the scratch log was left behind, not deleted: %s"
                      % left_behind)

    gate.note("the byte counts are taken on the server, not from the client: the "
              "refusal message named the cap accurately even in the version that "
              "buffered the whole body, so the message alone proves nothing")
    if gate.ok:
        gate.summary("max_bytes bounds the download: the peer was stopped well "
                     "short of the total, the cap held across a redirect hop, an "
                     "under-cap body came back byte-exact with .content/.text and "
                     "the pin intact, and streamed responses released their Session "
                     "on a clean read, on walking away, and on tripping the cap")
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())



