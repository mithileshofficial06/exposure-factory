"""HTTP front end (standard library only)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .journal import Journal
from .service import Service


def make_handler(service):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _serve(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            headers = {name.lower(): value.strip() for name, value in self.headers.items()}
            status, payload = service.handle(self.command, self.path, headers, raw)
            data = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode()
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        def log_message(self, *args):
            pass

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256


def main():
    service = Service(Journal(os.environ.get("DATA_DIR", "/data")))
    port = int(os.environ.get("PORT", "8080"))
    Server(("0.0.0.0", port), make_handler(service)).serve_forever()


if __name__ == "__main__":
    main()
