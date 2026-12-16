"""In-process client for the service, used by tests and the simulation."""
import itertools
import json
import tempfile

from app.journal import Journal
from app.service import Service

RESET = {
    "teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]}],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}


class Client:
    def __init__(self, directory=None, planner=None):
        self.directory = directory or tempfile.mkdtemp()
        self.planner = planner
        self.counter = itertools.count()
        self.open()

    def open(self):
        kwargs = {} if self.planner is None else {"planner": self.planner}
        self.service = Service(Journal(self.directory), **kwargs)

    def call(self, method, path, token=None, body=None, key=None, raw=None):
        headers = {}
        if token:
            headers["authorization"] = "Bearer " + token
        if key:
            headers["idempotency-key"] = key
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        status, payload = self.service.handle(method, path, headers, data)
        if hasattr(payload, "data"):      # a body that is not built from a Python value
            return status, json.loads(payload.data)
        return status, json.loads(json.dumps(payload))

    def post(self, path, token, body, key="auto"):
        if key == "auto":
            key = "k%d" % next(self.counter)
        return self.call("POST", path, token, body, key)

    def reset(self, body=RESET):
        return self.call("POST", "/_test/reset", body=body)
