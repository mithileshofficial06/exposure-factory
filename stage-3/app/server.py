"""HTTP front end (standard library only)."""
import gc
import json
import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .assets import Raw
from .journal import Journal
from .service import Service


MAX_BODY = 256 * 1024 * 1024


def _bad_length():
    return {"error": {"code": "validation_failed", "message": "Content-Length is malformed or too large"}}


def make_handler(service):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        def _serve(self):
            length_text = self.headers.get("Content-Length") or "0"
            if not length_text.isascii() or not length_text.isdigit() or int(length_text) > MAX_BODY:
                self.close_connection = True
                status, payload, raw = 422, _bad_length(), b""
            else:
                length = int(length_text)
                raw = self.rfile.read(length) if length else b""
                headers = {name.lower(): value.strip() for name, value in self.headers.items()}
                status, payload = service.handle(self.command, self.path, headers, raw)
            content_type = "application/json"
            if isinstance(payload, Raw):
                data, content_type = payload.data, payload.content_type
            else:
                data = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode()
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self._headers_buffer.append(b"\r\n")
            # one write for the head and the body: two small writes on a kept-alive connection
            # wait for each other (Nagle and delayed acknowledgement) about 40 ms
            self.wfile.write(b"".join(self._headers_buffer) + data)
            self._headers_buffer = []

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        def log_message(self, *args):
            pass

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256


def main():
    service = Service(Journal(os.environ.get("DATA_DIR", "/data")))
    # The state is large and long-lived: a full collection of it would stall a request for
    # hundreds of milliseconds, and requests leave no cycles that younger generations miss.
    gc.collect()
    gc.freeze()
    gc.set_threshold(5000, 20, 1000000)
    sys.setswitchinterval(0.001)  # many short requests: hand the interpreter over quickly
    port = int(os.environ.get("PORT", "8080"))
    Server(("0.0.0.0", port), make_handler(service)).serve_forever()


if __name__ == "__main__":
    main()
