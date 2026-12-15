"""Write floods against a running service: python flood.py http://host:port
Resets the service, then posts each kind of write 50 in flight and prints the slowest."""
import concurrent.futures as cf
import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1]


def call(job):
    method, path, token, body, key = job
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode())
    req.add_header("Authorization", "Bearer " + token)
    if key:
        req.add_header("Idempotency-Key", key)
    start = time.perf_counter()
    try:
        resp = urllib.request.urlopen(req, timeout=20)
    except urllib.error.HTTPError as err:
        resp = err
    resp.read()
    return resp.status, time.perf_counter() - start


def flood(name, jobs, expect):
    with cf.ThreadPoolExecutor(50) as pool:
        results = list(pool.map(call, jobs))
    bad = [r[0] for r in results if r[0] not in expect]
    times = sorted(r[1] for r in results)
    print("%-10s n=%d slowest %.3fs p99 %.3fs  unexpected statuses: %s" % (
        name, len(jobs), times[-1], times[int(len(times) * .99)], bad[:3]))


teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)]
deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": 1 + i % 5,
         "windows": [i % 7, (i + 3) % 7]} for i in range(300)]
call(("POST", "/_test/reset", "x", {"teams": teams, "deployments": deps, "feed_token": "f",
                                    "scanner_token": "s", "ops_token": "o"}, None))
flood("releases", [("POST", "/releases", "f", {"package": "p%02d" % (i % 100), "version": "1.%d.0" % (i // 100),
                    "day": 0}, "r%d" % i) for i in range(3000)], (201,))
flood("advisories", [("POST", "/advisories", "f", {"advisory_id": "A%03d" % i, "package": "p%02d" % (i % 100),
                     "ranges": [{"introduced": None, "fixed": "1.20.0"}], "severity": i % 100,
                     "likelihood": i % 1000, "day": 0}, "a%d" % i) for i in range(600)], (201,))
flood("scans", [("POST", "/deployments/d%03d/scans" % i, "s", {"day": 1, "packages": [
    {"package": "p%02d" % ((i + k) % 100), "version": "1.%d.0" % (i % 25)} for k in range(30)]}, "s%d" % i)
    for i in range(300)], (200,))
flood("changes", [("POST", "/deployments/d%03d/changes" % (i % 300), "o", {"day": 2, "criticality": 1 + i % 5},
                   "c%d" % i) for i in range(600)], (200,))
flood("tokens", [("POST", "/tokens", "o", {"team_id": "t%d" % (i % 20), "token": "n%d" % i, "day": 3},
                  "k%d" % i) for i in range(200)], (200,))
