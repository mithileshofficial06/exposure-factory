"""Fresh connection per request, 50 in flight: 3,000 releases then 600 scans of 30 packages.
python flood_full.py http://host:port [repeats]"""
import concurrent.futures as cf
import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1]
REPEATS = int(sys.argv[2]) if len(sys.argv) > 2 else 1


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


ECO = ("plain", "wren", "heron", "crane")
TEXT = {"plain": "1.%d.0", "wren": "1.%d.0", "heron": "1.%d", "crane": "1.%d-1"}


def ecosystem_of(package_number):
    return ECO[package_number % 4]


teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)]
deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": 1 + i % 5,
         "windows": [i % 7, (i + 3) % 7]} for i in range(300)]
worst = 0
for run in range(REPEATS):
    call(("POST", "/_test/reset", "x", {"teams": teams, "deployments": deps, "feed_token": "f",
                                        "scanner_token": "s", "ops_token": "o"}, None))
    jobs = [("POST", "/releases", "f", {"ecosystem": ecosystem_of(i % 100), "package": "p%02d" % (i % 100),
             "version": TEXT[ecosystem_of(i % 100)] % (i // 100), "day": 0}, "r%d-%d" % (run, i)) for i in range(3000)]
    jobs += [("POST", "/deployments/d%03d/scans" % (i % 300), "s", {"day": 1, "packages": [
        {"ecosystem": ecosystem_of((i + k) % 100), "package": "p%02d" % ((i + k) % 100),
         "version": TEXT[ecosystem_of((i + k) % 100)] % ((i + k) % 29)} for k in range(30)]},
        "s%d-%d" % (run, i)) for i in range(600)]
    stats = []
    for batch in (jobs[:3000], jobs[3000:]):
        with cf.ThreadPoolExecutor(50) as pool:
            stats += list(pool.map(call, batch))
    times = sorted(t for _, t in stats)
    bad = [s for s, _ in stats if s not in (200, 201)]
    worst = max(worst, times[-1])
    print("run %d: slowest %.3fs p99 %.3fs p50 %.3fs failures %s" % (
        run, times[-1], times[int(len(times) * .99)], times[len(times) // 2], bad[:3]))
print("worst of all runs: %.3fs" % worst)
