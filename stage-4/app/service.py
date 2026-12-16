"""Request pipeline: token, role, path ids, body, repeated key, stale day, state."""
import gc
import json
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit

from . import routes, snapshot
from .assets import ASSETS, Raw
from .fairlock import FairLock
from .errors import ApiError, conflict, invalid
from .model import State, caller_kind
from .planner import plan_upgrades


WARM_AFTER = 0.3   # seconds without a request before the export is rebuilt


class Service:
    def __init__(self, journal, planner=plan_upgrades):
        self.journal = journal
        self.planner = planner
        self.lock = FairLock()
        self.last_request = time.monotonic()
        self.state = self._adopt(State())
        for record in journal.read():
            self._replay(record)

    def _adopt(self, state):
        state.planner = self.planner
        return state

    # ---- recovery -----------------------------------------------------
    def _replay(self, record):
        kind = record["t"]
        if kind == "reset":
            self.state = self._adopt(State.from_reset(record["body"]))
        elif kind == "import":
            self.state = self._adopt(snapshot.load(record["doc"]))
        else:
            self._replay_request(record)

    def _replay_request(self, record):
        state = self.state
        if record["status"] in (200, 201):
            route = routes.BY_NAME[record["route"]]
            req = route.parse(record["body"], state, record["params"])
            if route.restore:
                route.restore(state, record["params"], req, record["response"], record["caller"])
            else:
                route.apply(state, record["params"], req, record["caller"])
            state.accept(req["day"])
        state.remember(record["caller"], record["key"], record["path"], record["body"],
                       record["status"], record["response"])

    # ---- keeping the export warm --------------------------------------
    def start_warmer(self):
        """Rebuild the export document in a quiet moment after each change, so that the first export
        after a run of requests finds it ready. The build happens under the same lock as requests and
        is keyed by the state's revision, so an export is never older than the last answered request."""
        threading.Thread(target=self._warm_loop, daemon=True).start()

    def _warm_loop(self):
        while True:
            time.sleep(WARM_AFTER)
            if time.monotonic() - self.last_request < WARM_AFTER:
                continue
            self._warm_once()

    def _warm_once(self):
        """Build the export in small steps, taking the lock for one step at a time so that requests are
        never held up for long. If a request changes anything meanwhile, the half-built document is dropped."""
        with self.lock:
            state = self.state
            cache = state.export_cache
            if not state.initialised or (cache is not None and cache[0] == state.revision):
                return
            revision, steps = state.revision, snapshot.export_steps(state)
            gc.freeze()           # what the state holds now is long-lived: leave it to no collection
        while True:
            with self.lock:
                if self.state is not state or state.revision != revision:
                    return
                try:
                    next(steps)
                except StopIteration as done:
                    state.export_cache = (revision, done.value)
                    return
            time.sleep(0.005)     # let a waiting request in

    # ---- entry point --------------------------------------------------
    def handle(self, method, target, headers, raw_body):
        """Returns (status, payload or None). headers keys are lower case."""
        self.last_request = time.monotonic()
        url = urlsplit(target)
        path = unquote(url.path)
        try:
            try:
                with self.lock:
                    return self._dispatch(method, path, url.query, headers, raw_body)
            finally:  # outside the lock; the journal thread syncs batches
                self.journal.wait_durable()
                self.last_request = time.monotonic()
        except ApiError as error:
            return error.status, error.body()
        except Exception:  # never drop a connection: an unforeseen defect is a 500
            return 500, {"error": {"code": "internal_error", "message": "unexpected failure"}}

    def _dispatch(self, method, path, query, headers, raw_body):
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if path in ASSETS and method == "GET":
            return 200, ASSETS[path]
        if path.startswith("/_test/"):
            return self._test_endpoint(method, path, raw_body)
        route, params, known = routes.match(method, path)
        if route is None:
            if known:
                raise ApiError(405, "method_not_allowed", "method not allowed")
            raise ApiError(404, "not_found", "no such endpoint")
        caller = self._authenticate(headers)
        if caller_kind(caller) not in route.roles:
            raise ApiError(403, "forbidden", "token may not make this call")
        if route.resolve:
            route.resolve(self.state, caller, params)
        if not route.mutates:
            return route.read(self.state, caller, params, parse_qs(query, keep_blank_values=True))
        body = _json_body(raw_body)
        req = route.parse(body, self.state, params)
        key = _idempotency_key(headers)
        prior = self.state.idempotency.get((caller, key))
        if prior is not None:
            if prior[0] != path or prior[1] != body:
                raise conflict("idempotency_key_reuse", "key used with a different request")
            return prior[2], prior[3]
        status, response = self._execute(route, params, req, caller)
        self.state.remember(caller, key, path, body, status, response)
        self.state.revision += 1
        self.journal.append({"t": "req", "caller": caller, "key": key, "route": route.name,
                             "params": params, "path": path, "body": body,
                             "status": status, "response": response})
        return status, response

    def _execute(self, route, params, req, caller):
        state = self.state
        try:
            if req["day"] < state.stale_before(route.late):
                raise conflict("stale_time", "day is lower than the lowest day this request may carry")
            status, response = route.apply(state, params, req, caller)
        except ApiError as error:
            return error.status, error.body()
        state.accept(req["day"])
        state.flush_facts()
        return status, response

    def _authenticate(self, headers):
        scheme, _, token = headers.get("authorization", "").partition(" ")
        caller = self.state.token_owner.get(token) if scheme.lower() == "bearer" else None
        if caller is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        return caller

    # ---- test endpoints -----------------------------------------------
    def _test_endpoint(self, method, path, raw_body):
        if path == "/_test/export" and method == "GET":
            return 200, Raw("application/json", snapshot.export(self.state))
        if path == "/_test/reset" and method == "POST":
            body = _json_body(raw_body)
            state = _guarded(State.from_reset, body)
            self.journal.restart_with(b'{"t":"reset","body":' + raw_body + b"}")
        elif path == "/_test/import" and method == "POST":
            doc = _json_body(raw_body)
            gc.disable()       # building millions of long-lived objects: nothing for a collector to find
            try:
                state = _guarded(snapshot.load, doc)
            finally:
                gc.enable()
            self.journal.restart_with(b'{"t":"import","doc":' + raw_body + b"}")
        else:
            raise ApiError(404, "not_found", "no such endpoint")
        self.state = self._adopt(state)
        return 204, None


def _guarded(build, document):
    """Build a state from an untrusted document; any defect is a 422."""
    try:
        return build(document)
    except ApiError:
        raise
    except Exception as exc:
        raise invalid("document is not valid: %s" % exc) from exc


def _json_body(raw):
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise invalid("body is not valid JSON") from exc


def _idempotency_key(headers):
    key = headers.get("idempotency-key")
    if key is None or not 1 <= len(key) <= 200 or not all(" " <= c <= "~" for c in key):
        raise invalid("Idempotency-Key must be 1 to 200 printable characters")
    return key
