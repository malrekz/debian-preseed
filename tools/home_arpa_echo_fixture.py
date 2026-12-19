"""Disposable HTTP/WSS acceptance workload, never installed by preseed.

Run only as a non-root process in the reviewed disposable container on the
isolated target. The operator owns its lifecycle; no host files or services
are used. No public network calls, arbitrary echo, or credential handling.
"""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import re
import threading

HOST = "echo.home.arpa"
ORIGIN = "https://" + HOST
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PAYLOAD = re.compile(rb"home-arpa-accept-[a-f0-9]{16}")
PAGE = b"""<!doctype html><html lang="en"><meta charset="utf-8">
<title>Private gateway browser acceptance</title>
<h1>Private gateway browser acceptance</h1>
<p>HTTPS and three independent WSS connections, using this browser's normal trust and proxy.</p>
<pre id="result" aria-live="polite">RUNNING</pre>
<script src="/accept.js" defer></script></html>"""
SCRIPT = br"""'use strict';
const result = document.getElementById('result');
function one() {
    return new Promise((resolve, reject) => {
        const bytes = crypto.getRandomValues(new Uint8Array(8));
        const payload = 'home-arpa-accept-' + Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
        const ws = new WebSocket('wss://echo.home.arpa/');
        let echoed = false;
        const timer = setTimeout(() => { ws.close(); reject(new Error('deadline')); }, 7000);
        ws.onopen = () => ws.send(payload);
        ws.onmessage = event => {
            if (echoed || event.data !== payload) {
                clearTimeout(timer); ws.close(); reject(new Error('echo mismatch')); return;
            }
            echoed = true;
            ws.close(1000);
        };
        ws.onerror = () => { clearTimeout(timer); reject(new Error('WebSocket failure')); };
        ws.onclose = event => {
            clearTimeout(timer);
            if (echoed && event.wasClean && event.code === 1000) resolve();
            else reject(new Error('unclean or incomplete WebSocket'));
        };
    });
}
(async () => {
    try {
        if (location.origin !== 'https://echo.home.arpa' || !isSecureContext) throw new Error('insecure origin');
        for (let i = 0; i < 3; i++) await one();
        result.textContent = 'PASS: HTTPS and 3/3 independent WSS echoes with clean close';
    } catch (error) {
        result.textContent = 'FAIL: ' + error.message;
    }
})();
"""


class Server(ThreadingHTTPServer):
    # Browsers may preconnect before fetching the acceptance page. Bound
    # concurrent requests so an idle speculative socket cannot monopolize it.
    daemon_threads = True
    slots = threading.BoundedSemaphore(4)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def get_request(self):
        conn, peer = super().get_request()
        conn.settimeout(8)
        return conn, peer

    def handle_error(self, request, client_address):
        # Do not log request data, headers or client identity.
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "home-arpa-accept-fixture"
    sys_version = ""

    def log_message(self, *_args):
        pass

    def reply(self, status, body=b"", content_type="text/plain"):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; connect-src wss://echo.home.arpa; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.headers.get_all("Host") != [HOST]:
            self.reply(400)
            return
        if self.headers.get("Upgrade", "").lower() == "websocket":
            self.websocket()
        elif self.path == "/":
            self.reply(200, PAGE, "text/html; charset=utf-8")
        elif self.path == "/accept.js":
            self.reply(200, SCRIPT, "application/javascript; charset=utf-8")
        else:
            self.reply(404)

    def read_exact(self, size):
        data = self.rfile.read(size)
        if len(data) != size:
            raise ValueError("truncated fixture frame")
        return data

    def frame(self, opcode):
        first, length = self.read_exact(2)
        if first != (0x80 | opcode) or not 0x80 <= length <= 0x80 + 125:
            raise ValueError("unexpected fixture frame")
        mask = self.read_exact(4)
        return bytes(value ^ mask[i % 4] for i, value in enumerate(self.read_exact(length & 0x7f)))

    def send_frame(self, opcode, payload):
        self.wfile.write(bytes((0x80 | opcode, len(payload))) + payload)
        self.wfile.flush()

    def websocket(self):
        self.close_connection = True
        key = self.headers.get("Sec-WebSocket-Key", "")
        try:
            valid_key = len(key) == 24 and len(base64.b64decode(key, validate=True)) == 16
        except ValueError:
            valid_key = False
        if (self.path != "/" or self.headers.get_all("Origin") != [ORIGIN]
                or self.headers.get_all("Sec-WebSocket-Version") != ["13"]
                or self.headers.get_all("Sec-WebSocket-Key") != [key] or not valid_key
                or "upgrade" not in {v.strip().lower() for v in self.headers.get("Connection", "").split(",")}):
            self.reply(400)
            return
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(
            hashlib.sha1((key + GUID).encode("ascii"), usedforsecurity=False).digest()).decode("ascii"))
        # Ignore optional extension/subprotocol offers; negotiate neither.
        self.end_headers()
        self.wfile.flush()
        try:
            payload = self.frame(1)
            if PAYLOAD.fullmatch(payload) is None:
                raise ValueError("unexpected fixture message")
            self.send_frame(1, payload)
            closing = self.frame(8)
            if closing != b"\x03\xe8":
                raise ValueError("unexpected fixture close")
            self.send_frame(8, closing)
        except (OSError, ValueError):
            return


def main():
    if os.getuid() == 0 or os.environ.get("HOME_ARPA_ACCEPT_FIXTURE") != "disposable-v1":
        raise SystemExit("Use the explicitly reviewed non-root disposable fixture only.")
    with Server(("0.0.0.0", 8080), Handler) as server:
        server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
