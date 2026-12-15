"""Independent Stage 2 mixed HTTP and checkpoint probes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, RemoteDisconnected
from itertools import count
import json
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter
from urllib.parse import urlencode


def http(method, path, body=None, token=None, key=None):
    conn = HTTPConnection("127.0.0.1", 8080, timeout=12)
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    start = perf_counter()
    try:
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        result = resp.read()
        return resp.status, json.loads(result) if result else None, perf_counter() - start
    except RemoteDisconnected:
        return "disconnect", None, perf_counter() - start
    finally:
        conn.close()


def config(n=1):
    return {
        "feed_token": "feed",
        "scanner_token": "scan",
        "ops_token": "ops",
        "teams": [{"team_id": f"t{i}", "token": f"team{i}"} for i in range(min(n, 20))],
        "deployments": [
            {"deployment_id": f"d{i:03}", "team_id": f"t{i % 20}",
             "criticality": 1 + i % 5, "windows": list(range(7))}
            for i in range(n)
        ],
    }


def mixed():
    assert http("POST", "/_test/reset", config(300))[0] == 204
    keys = count()
    def post(path, body, token, key=None):
        return http("POST", path, body, token, key if key is not None else f"k{next(keys)}")

    def release(task):
        package, minor = task
        return post("/releases", {"ecosystem": "wren", "package": package, "version": f"1.{minor}.0", "day": 0}, "feed")
    packages = [f"p{i:02}" for i in range(100)]
    with ThreadPoolExecutor(16) as pool:
        assert all(r[0] == 201 for r in pool.map(release, ((p, v) for p in packages for v in range(30))))
    installed = [{"ecosystem": "wren", "package": p, "version": "1.0.0"} for p in packages[:30]]

    def load_scan(i):
        return post(f"/deployments/d{i:03}/scans", {"day": 0, "packages": installed}, "scan")
    with ThreadPoolExecutor(16) as pool:
        assert all(r[0] == 200 for r in pool.map(load_scan, range(300)))

    def load_advisory(i):
        # Half affect the fleet's running version; half affect only possible targets.
        low = 0 if i < 300 else 1 + i % 27
        hi = low + 1 + (i // 27) % (29 - low)
        body = {"advisory_id": f"a{i:03}", "ecosystem": "wren", "package": "p00", "day": 0,
                "severity": 1 + i % 100, "likelihood": i % 1000,
                "ranges": [{"introduced": f"1.{low}.0", "fixed": f"1.{hi}.0"}]}
        return post("/advisories", body, "feed")
    with ThreadPoolExecutor(16) as pool:
        assert all(r[0] == 201 for r in pool.map(load_advisory, range(600)))

    assert http("GET", "/summary", token="ops")[1]["open_exposures"] == 90000
    for day in range(1, 4):
        gate = Barrier(50)
        def one(i):
            gate.wait(timeout=10)
            if i < 3:
                return "same plan", 201, post("/plans", {"day": day, "slots": 1000}, "ops", f"plan{day}")
            if i < 13:
                body = {"day": day, "packages": installed}
                return "scan", 200, post(f"/deployments/d{i:03}/scans", body, "scan")
            if i < 23:
                return "summary", 200, http("GET", "/summary", token="ops")
            if i < 35:
                path = "/exposures?" + urlencode({"limit": 500, "after": "d004/a009"})
                return "page", 200, http("GET", path, token="ops")
            if i < 45:
                return "foreign deployment", 404, http("GET", "/deployments/d000", token="team1")
            return "own deployment", 200, http("GET", "/deployments/d000", token="team0")
        with ThreadPoolExecutor(50) as pool:
            rows = list(pool.map(one, range(50)))
        assert all(actual[0] == expected for _, expected, actual in rows), rows
        plans = [r[1] for name, _, r in rows if name == "same plan"]
        assert plans[0] == plans[1] == plans[2] and len(plans[0]["plan"]["upgrades"]) == 300
        slow = sorted(((r[2], name) for name, _, r in rows), reverse=True)
        print(f"day {day} latency peak={slow[0]} over 1 s={sum(t > 1 for t, _ in slow)}")


def checkpoint():
    from hashlib import sha256

    def fresh_reads():
        replay = http("POST", "/plans", {"day": 1, "slots": 1000}, "ops", "plan1")
        assert replay[0] == 201 and len(replay[1]["plan"]["upgrades"]) == 300
        summary = http("GET", "/summary", token="ops")
        assert summary[0] == 200 and summary[1]["open_exposures"] == 90000
        dep = http("GET", "/deployments/d008", token="team8")
        assert dep[0] == 200 and dep[1]["deployment"]["last_scan_day"] == 3
        data = json.dumps([replay[1], summary[1], dep[1]], sort_keys=True).encode()
        return sha256(data).hexdigest()

    print("checkpoint digest", fresh_reads(), flush=True)


def roundtrip():
    status, doc, duration = http("GET", "/_test/export")
    assert status == 200
    print(f"full export {duration:.3f}s", flush=True)
    assert http("POST", "/_test/reset", config())[0] == 204
    status, _, duration = http("POST", "/_test/import", doc)
    assert status == 204
    print(f"full import {duration:.3f}s", flush=True)
    checkpoint()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["mixed", "checkpoint", "roundtrip"])
    args = parser.parse_args()
    {"mixed": mixed, "checkpoint": checkpoint, "roundtrip": roundtrip}[args.mode]()
