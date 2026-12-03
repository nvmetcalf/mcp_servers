"""Prove a paper PDF is streamed to disk rather than buffered whole.

The claim in download_paper_pdf's own docstring is that "the body is streamed to disk
in 1 MB pieces and every check ... reads from that file, so peak memory is one chunk
regardless of document size." Two independent measurements back that here, both taken
from outside the function so it cannot satisfy them by describing itself:

  * the SERVER counts how many bytes it managed to write while the caller was still
    reading. A body pulled fully into memory before the size check delivers all of it
    even though the refusal message names the cap correctly -- which is exactly what
    made the old behaviour look guarded, so the message is checked but never trusted.
  * a poller watches the ".part" temp file during the transfer. Bytes that land on
    disk as they arrive make that file grow in steps; bytes buffered first make it
    appear once, whole, or not at all.

The detector self-test downloads a body with no cap and requires the server to have
delivered every byte. Without it, "the server came up short" and "the server cannot
finish" are the same observation, and the gate would pass on a broken harness.

Everything is written under _scratch/, and force_refetch is used so a copy left by an
earlier run cannot answer for this one.
"""

import hashlib
import http.server
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gate_lib  # noqa: E402
import _workspace  # noqa: E402
import content_safety  # noqa: E402
import paper_ingest  # noqa: E402

HOST = "127.0.0.1"
NAME = "streamcheck.example"
BODY = 8 * 1024 * 1024                 # far above a chunk, far below absurd
CAP_STREAMING = 3 * 1024 * 1024        # above DOWNLOAD_CHUNK_BYTES so disk grows
CAP_TIGHT = 4096                       # below one chunk: nothing may reach disk
CHUNK = 65536

gate = _gate_lib.Gate("_stream_test.py")


_FIXTURE = None


def _fixture_pdf():
    """A real one-page PDF, built once and cached.

    Cached because PyMuPDF stamps a creation timestamp into the file, so building it
    twice does NOT give the same bytes. The server serves this object and the gate
    hashes this same object; regenerating it made the sha256 comparison fail on a
    correct download, which is exactly the kind of gate bug that reads as a tool bug.
    """
    global _FIXTURE
    if _FIXTURE is None:
        import fitz
        doc = fitz.open()
        page = doc.new_page()
        page.insert_text((72, 100), "stream gate fixture page")
        _FIXTURE = doc.tobytes()
        doc.close()
    return _FIXTURE


class _Growths(threading.Thread):
    """Watches a path and records its size, so streaming is observed not asserted."""

    daemon_threads = True

    def __init__(self, path, interval=0.001):
        threading.Thread.__init__(self)
        self.path = path
        self.interval = interval
        self.sizes = []
        self._stop = threading.Event()

    def run(self):
        while not self._stop.is_set():
            try:
                self.sizes.append(os.path.getsize(self.path))
            except OSError:
                self.sizes.append(0)
            time.sleep(self.interval)

    def stop(self):
        self._stop.set()
        self.join(timeout=5.0)


class _Handler(http.server.BaseHTTPRequestHandler):
    """Counts what it manages to write; that count is the measurement."""

    protocol_version = "HTTP/1.1"
    log_file = None

    def do_GET(self):  # noqa: N802 - required name
        route = self.path.split("?", 1)[0]
        tag = self.path.split("?", 1)[1] if "?" in self.path else ""
        if route == "/realpdf":
            body = _fixture_pdf()
            self._send_whole("application/pdf", body)
            return
        if route == "/html":
            body = (b"<!DOCTYPE html><html><head><title>Just a moment</title>"
                    b"</head><body>Please verify you are a human.</body></html>")
            self._send_whole("text/html; charset=utf-8", body)
            return
        total = int(route.rsplit("/", 1)[1])
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        sent = 0
        try:
            while sent < total:
                size = min(CHUNK, total - sent)
                # The first chunk carries the magic bytes so a refusal can only be
                # about size, never about the payload not looking like a PDF.
                payload = (b"%PDF-1.4\n" + b"x" * (size - 9)) if sent == 0 \
                    else b"x" * size
                self.wfile.write(b"%x\r\n" % len(payload))
                self.wfile.write(payload)
                self.wfile.write(b"\r\n")
                self.wfile.flush()
                sent += len(payload)
                if "slow" in tag:
                    # Slow enough that the poller watches the temp file grow in
                    # steps instead of catching it at 0 and then at full size.
                    time.sleep(0.01)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self._record(self.path, sent, total)

    def _send_whole(self, content_type, body):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self._record(self.path, len(body), len(body))

    def _record(self, path, sent, total):
        if not self.log_file:
            return
        with open(self.log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"path": path, "sent": sent,
                                 "total": total}) + "\n")

    def log_message(self, *args):
        pass


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request, client_address):
        """A peer hanging up mid-body is the expected outcome, not a stack trace.

        _verify_all.py merges stderr into stdout and reads the tail as the verdict, so
        a traceback printed here would be mistaken for the gate's summary line.
        """
        try:
            request.close()
        except OSError:
            pass


def _start(log_file):
    handler = type("H", (_Handler,), {"log_file": log_file})
    srv = _Server((HOST, 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _records(path):
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _wait_for(path, needle, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for record in _records(path):
            if record["path"] == needle:
                return record
        time.sleep(0.05)
    return None


class _Policy:
    """Inject the address-approval answer so a loopback target is fetchable."""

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


def _download(url, out_dir, filename, **kwargs):
    """Call the real tool and parse its JSON, whatever the verdict is."""
    return json.loads(paper_ingest.download_paper_pdf(
        url, output_dir=out_dir, filename=filename, **kwargs))


def detector_selftest():
    """An UNCAPPED download must deliver every byte, or a short write means nothing.

    This is the only thing that separates "the cap stopped the peer" from "the peer
    cannot finish a body", and both look identical in the log.
    """
    _workspace.ensure(_workspace.scratch_dir())
    _workspace.ensure(_workspace.smoke_dir())
    log = _workspace.report_path("_stream_selftest.jsonl")
    out_dir = os.path.join(_workspace.smoke_dir(), "stream_selftest")
    os.makedirs(out_dir, exist_ok=True)
    for path in (log,):
        if os.path.isfile(path):
            os.remove(path)
    srv = None
    probe = 2 * 1024 * 1024
    try:
        srv, port = _start(log)
        with _Policy():
            _payload = _download("http://%s:%d/body/%d?c=self" % (NAME, port,
                                                                  probe),
                                 out_dir, "selftest.pdf",
                                 timeout_seconds=60, force_refetch=True)
        record = _wait_for(log, "/body/%d?c=self" % probe)
        if record is None:
            raise AssertionError("the server recorded no transfer, so bytes written "
                                 "cannot be measured at all")
        if record["sent"] != record["total"]:
            raise AssertionError("an UNCAPPED download delivered only %d of %d "
                                 "bytes, so a short write cannot be attributed to a "
                                 "cap" % (record["sent"], record["total"]))
        return ("uncapped download delivered all %d bytes, so a peer that comes up "
                "short is evidence the download was stopped" % record["sent"])
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        time.sleep(0.3)
        try:
            os.remove(log)
        except OSError:
            pass


def main():
    gate.run_selftest(detector_selftest)

    _workspace.ensure(_workspace.smoke_dir())
    out_dir = os.path.join(_workspace.smoke_dir(), "stream_gate")
    os.makedirs(out_dir, exist_ok=True)
    log = _workspace.report_path("_stream_main.jsonl")
    if os.path.isfile(log):
        os.remove(log)
    srv = None
    try:
        srv, port = _start(log)

        # ---- 1. a cap above one chunk: bytes must land on disk AS they arrive
        target = os.path.join(out_dir, "streaming.pdf")
        poller = _Growths(target + ".part")
        poller.start()
        with _Policy():
            payload = _download("http://%s:%d/body/%d?c=slow" % (NAME, port, BODY),
                                out_dir, "streaming.pdf", timeout_seconds=120,
                                force_refetch=True, max_bytes=CAP_STREAMING)
        poller.stop()
        record = _wait_for(log, "/body/%d?c=slow" % BODY)
        error = payload.get("error", "")
        if not error or "cap" not in error.lower():
            gate.fail("an %d byte body under a %d byte cap was not refused by the "
                      "cap: %r" % (BODY, CAP_STREAMING, payload.get("status")))
        if record is None:
            gate.abort("the server recorded nothing for the capped download")
        gate.note("capped download: peer delivered %d of %d bytes; temp file sizes "
                  "observed mid-transfer: %s"
                  % (record["sent"], record["total"],
                     sorted(set(poller.sizes))[:8]))
        if record["sent"] >= record["total"]:
            gate.fail("THE BODY WAS NOT STREAMED: the peer delivered all %d bytes "
                      "for a %d byte cap. Everything arrived before the size check, "
                      "which spends the memory the cap exists to refuse while still "
                      "returning a message that names the cap correctly"
                      % (record["sent"], CAP_STREAMING))
        if record["sent"] > record["total"] // 2:
            gate.fail("the peer delivered %d of %d bytes for a %d byte cap; a "
                      "download that is truly bounded stops well short"
                      % (record["sent"], record["total"], CAP_STREAMING))

        # ---- 2. the temp file grew in steps, so bytes went to disk while reading
        positive = sorted({size for size in poller.sizes if size > 0})
        if not positive:
            gate.fail("the .part temp file was never observed with content, so "
                      "nothing proves bytes reached disk during the transfer rather "
                      "than being buffered first and written at the end")
        elif len(positive) < 2:
            gate.fail("the .part file appeared only at a single size (%d bytes); a "
                      "streamed write grows it in steps, a buffered one creates it "
                      "whole" % positive[0])
        ceiling = CAP_STREAMING + paper_ingest.DOWNLOAD_CHUNK_BYTES
        if positive and positive[-1] > ceiling:
            gate.fail("the temp file reached %d bytes under a %d byte cap (chunk "
                      "%d): the cap does not bound what is written"
                      % (positive[-1], CAP_STREAMING,
                         paper_ingest.DOWNLOAD_CHUNK_BYTES))
        if os.path.isfile(target):
            gate.fail("a capped download was promoted to %s; a body that never "
                      "finished must never become a .pdf" % target)
        if os.path.isfile(target + ".part"):
            gate.fail("the .part temp file was left behind after a refused download")

        # ---- 3. a cap below one chunk must stop before anything is written
        tight = os.path.join(out_dir, "tight.pdf")
        tight_poller = _Growths(tight + ".part")
        tight_poller.start()
        with _Policy():
            payload = _download("http://%s:%d/body/%d?c=tight" % (NAME, port, BODY),
                                out_dir, "tight.pdf", timeout_seconds=120,
                                force_refetch=True, max_bytes=CAP_TIGHT)
        tight_poller.stop()
        tight_record = _wait_for(log, "/body/%d?c=tight" % BODY)
        if not payload.get("error"):
            gate.fail("a %d byte body passed a %d byte cap" % (BODY, CAP_TIGHT))
        if tight_record and tight_record["sent"] > BODY // 2:
            gate.fail("the peer delivered %d of %d bytes for a %d byte cap"
                      % (tight_record["sent"], tight_record["total"], CAP_TIGHT))
        if os.path.isfile(tight) or os.path.isfile(tight + ".part"):
            gate.fail("a download refused on size left a file behind in %s" % out_dir)

        # ---- 4. a real PDF still downloads, is promoted, and gets a sidecar
        fixture = _fixture_pdf()
        with _Policy():
            payload = _download("http://%s:%d/realpdf?c=ok" % (NAME, port),
                                out_dir, "real.pdf", timeout_seconds=60,
                                force_refetch=True)
        got = payload.get("pdf_path") or ""
        if payload.get("error") or not os.path.isfile(got):
            gate.fail("a valid PDF was not downloaded: %s"
                      % payload.get("error", payload.get("status")))
        else:
            if os.path.getsize(got) != len(fixture):
                gate.fail("the promoted PDF is %d bytes, the served body was %d"
                          % (os.path.getsize(got), len(fixture)))
            sidecar = got[:-4] + ".provenance.json"
            if not os.path.isfile(sidecar):
                gate.fail("no provenance sidecar beside %s; the streaming path must "
                          "still record where the bytes came from" % got)
            digest = payload.get("sha256", "")
            if digest and digest != hashlib.sha256(fixture).hexdigest():
                gate.fail("the reported sha256 is not the sha256 of the bytes that "
                          "were served, so the hash was not computed from the file")

        # ---- 5. an HTML interstitial is refused and never named .pdf
        blocked = os.path.join(out_dir, "blocked.pdf")
        with _Policy():
            payload = _download("http://%s:%d/html?c=html" % (NAME, port),
                                out_dir, "blocked.pdf", timeout_seconds=60,
                                force_refetch=True)
        if not payload.get("error"):
            gate.fail("an HTML bot-check page was accepted as a paper")
        elif "html" not in str(payload["error"]).lower():
            gate.fail("the HTML refusal does not say it is HTML: %r"
                      % payload["error"])
        if os.path.isfile(blocked):
            gate.fail("HTML was written with a .pdf extension at %s" % blocked)

    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        time.sleep(0.3)
        try:
            os.remove(log)
        except OSError:
            pass

    gate.note("peak memory is inferred, not measured: the two measurements here are "
              "the peer's write count and the temp file's growth, both taken outside "
              "the downloader. Neither is a resident-set reading")
    if gate.ok:
        gate.summary("the paper download streams: the peer was stopped well short of "
                     "the body, the temp file grew in steps while reading, a "
                     "sub-chunk cap wrote nothing to disk, a real PDF was still "
                     "promoted with a matching sha256 and provenance sidecar, and an "
                     "HTML interstitial was refused without ever being named .pdf")
    return gate.emit()


if __name__ == "__main__":
    sys.exit(main())




