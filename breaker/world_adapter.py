"""Bridge from the supplied simulator to the Stage 2 API pipeline."""
import json
from urllib.parse import urlencode


class NoDiskJournal:
    """Keep measurement focused on plan decisions; the service still handles requests."""

    def read(self):
        return ()

    def append(self, record):
        pass

    def restart_with(self, record):
        pass

    def wait_durable(self):
        pass


class Adapter:
    def __init__(self, service, planner):
        self.service = service(NoDiskJournal(), planner)

    def call(self, method, path, body=None, token=None, key=None):
        headers = {"authorization": f"Bearer {token}", "idempotency-key": key}
        raw = json.dumps(body).encode() if body is not None else b""
        return self.service.handle(method, path, headers, raw)

    def reset(self, body):
        assert self.call("POST", "/_test/reset", body)[0] == 204

    def post(self, path, token, body, key):
        return self.call("POST", path, body, token, key)

    def get(self, path, token, **params):
        query = "?" + urlencode(params) if params else ""
        status, body = self.call("GET", path + query, token=token)
        assert status == 200, (status, body)
        return body
