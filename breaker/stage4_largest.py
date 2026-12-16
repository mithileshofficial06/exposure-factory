"""Largest Stage 4 quarter over loopback from a separate Docker container."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
import json
from socket import IPPROTO_TCP, TCP_NODELAY
import sys
from time import perf_counter, sleep
from types import ModuleType
from urllib.parse import urlencode


class Loopback:
    def __init__(self):
        self.conn = HTTPConnection("127.0.0.1", 8080, timeout=120)
        deadline = perf_counter() + 60
        while True:
            try:
                self.conn.connect()
                break
            except ConnectionRefusedError:
                if perf_counter() >= deadline:
                    raise
                sleep(0.2)
        self.conn.sock.setsockopt(IPPROTO_TCP, TCP_NODELAY, 1)
        self.calls = 0
        self.slowest = (0.0, "")
        self.breaches = []
        self.capture_after_plan = None
        self.cold_export = None
        self.slowest_regular = (0.0, "")
        self.slowest_plan = 0.0

    def request(self, method, path, body=None, token=None, key=None):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
        start = perf_counter()
        self.conn.request(method, path, body, headers)
        response = self.conn.getresponse()
        raw = response.read()
        elapsed = perf_counter() - start
        self.calls += 1
        self.slowest = max(self.slowest, (elapsed, f"{method} {path}"))
        limit = 10 if method == "POST" and path in ("/_test/reset", "/_test/import") else 1
        if limit == 1:
            self.slowest_regular = max(self.slowest_regular, (elapsed, f"{method} {path}"))
        if method == "POST" and path == "/plans":
            self.slowest_plan = max(self.slowest_plan, elapsed)
        if elapsed > limit:
            self.breaches.append((round(elapsed, 3), method, path))
        return response.status, raw, elapsed

    def reset(self, body):
        assert self.request("POST", "/_test/reset", body)[0] == 204

    def post(self, path, token, body, key):
        status, raw, _ = self.request("POST", path, body, token, key)
        received = perf_counter()
        if path == "/plans" and status == 201 and body["day"] == self.capture_after_plan:
            gap = perf_counter() - received
            self.cold_export = self.request("GET", "/_test/export")
            print(f"final plan-to-export gap={gap * 1000:.3f}ms", flush=True)
        return status, json.loads(raw)

    def get(self, path, token, **params):
        query = "?" + urlencode(params) if params else ""
        status, raw, _ = self.request("GET", path + query, token=token)
        assert status == 200, (status, raw[:300])
        return json.loads(raw)

    def close(self):
        self.conn.close()


def checkpoint(http, ops, final_day):
    rows = []
    for day in (0, 30, 90, final_day):
        rows.append(http.get("/summary", ops, as_of=day))
        rows.append(http.get("/exposures", ops, as_of=day, limit=500))
        rows.append(http.get("/summary", ops, as_of=day, known=day))
        rows.append(http.get("/exposures", ops, as_of=day, known=day, limit=500))
    result = sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
    print("largest historical checkpoint", result, flush=True)
    return result


def main(args):
    sys.path.insert(0, args.kit)
    # The simulator's own HTTP class is unused. Its model has no dependency on httpx.
    sys.modules["httpx"] = ModuleType("httpx")
    import world_3, world_4

    quarter = world_4.make_quarter(args.seed, profile=args.profile, **world_3.largest(args.profile))
    ops = quarter["reset"]["ops_token"]
    final_day = len(quarter["days"]) - 1
    http = Loopback()
    try:
        if args.mode == "checkpoint":
            checkpoint(http, ops, final_day)
            return
        http.capture_after_plan = final_day
        world = world_4.World(quarter, http)
        while not world.finished():
            world.step()
            if world.day % 30 == 0:
                print("largest quarter day", world.day, "peak", http.slowest, flush=True)
        world_4.audit(world, days=[0, 30, 90, final_day])
        print(f"largest {args.profile}: loss={world.result.loss}, days={world.result.days}, "
              f"requests={http.calls}, slowest={http.slowest}, breaches={http.breaches[:10]}", flush=True)
        print(f"regular peak={http.slowest_regular}, plan peak={http.slowest_plan:.3f}s", flush=True)
        before = checkpoint(http, ops, final_day)
        assert http.cold_export is not None
        status, exported, seconds = http.cold_export
        assert status == 200
        print(f"immediate cold export bytes={len(exported)} time={seconds:.3f}s", flush=True)
        cold = json.loads(exported)
        assert cold["plans"][-1]["day"] == final_day
        del cold
        for i in range(3):
            status, warm, seconds = http.request("GET", "/_test/export")
            assert status == 200 and warm == exported
            print(f"warm export {i + 1} time={seconds:.3f}s", flush=True)
        del warm
        http.reset(quarter["reset"])
        status, raw, seconds = http.request("POST", "/_test/import", exported)
        print(f"full import status={status} time={seconds:.3f}s", flush=True)
        assert status == 204, raw[:400]
        assert checkpoint(http, ops, final_day) == before
        status, restored, seconds = http.request("GET", "/_test/export")
        assert status == 200 and restored == exported
        print(f"cold export after import bytes={len(restored)} time={seconds:.3f}s", flush=True)
        print(f"deadline breaches={http.breaches[:20]}", flush=True)
    finally:
        http.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["run", "checkpoint"])
    parser.add_argument("--kit", default="/kit")
    parser.add_argument("--profile", default="shared")
    parser.add_argument("--seed", type=int, default=43)
    main(parser.parse_args())
