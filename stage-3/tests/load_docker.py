"""Docker load/durability run: build, 50 concurrent clients, kill -9, restart, verify."""
import concurrent.futures as cf
import json
import subprocess
import sys
import time
import urllib.request

PORT = 18080


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout.strip()


def call(method, path, token=None, body=None, key=None):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), method=method,
                                 data=None if body is None else json.dumps(body).encode())
    for k, v in (("Authorization", token and "Bearer " + token), ("Idempotency-Key", key)):
        if v:
            req.add_header(k, v)
    t = time.perf_counter()
    try:
        r = urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as e:
        r = e
    data = r.read()
    return r.status, (json.loads(data) if data else None), time.perf_counter() - t


def start():
    sh("docker", "rm", "-f", "expo-load")
    sh("docker", "run", "-d", "--name", "expo-load", "--cpus", "2", "-m", "3g", "-e", "PORT=8080",
       "-p", "%d:8080" % PORT, "-v", "expo-load-data:/data", "exposure-load")
    for _ in range(120):
        try:
            if call("GET", "/health")[0] == 200:
                return
        except Exception:
            time.sleep(0.5)
    raise SystemExit("not healthy")


sh("docker", "build", "-q", "-t", "exposure-load", sys.argv[1])
sh("docker", "volume", "rm", "-f", "expo-load-data")
start()
teams = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)]
deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": 1 + i % 5,
         "windows": [i % 7, (i + 2) % 7, (i + 4) % 7]} for i in range(300)]
assert call("POST", "/_test/reset", None, {"teams": teams, "deployments": deps, "feed_token": "f",
                                           "scanner_token": "s", "ops_token": "o"})[0] == 204
vers = ["%d.%d.0" % (a, b) for a in range(1, 6) for b in range(6)]
jobs = [("POST", "/releases", "f", {"package": "p%02d" % p, "version": v, "day": 0}, "r%d-%s" % (p, v))
        for p in range(100) for v in vers]
with cf.ThreadPoolExecutor(50) as pool:
    res = list(pool.map(lambda j: call(*j), jobs))
assert all(r[0] == 201 for r in res), [r for r in res if r[0] != 201][:2]
times = [r[2] for r in res]
advs = [("POST", "/advisories", "f", {"advisory_id": "A%03d" % i, "package": "p%02d" % (i % 100),
        "ranges": [{"introduced": None, "fixed": "3.0.0"}], "severity": 10 + i % 90,
        "likelihood": i % 1000, "day": 0}, "a%d" % i) for i in range(600)]
with cf.ThreadPoolExecutor(50) as pool:
    res = list(pool.map(lambda j: call(*j), advs))
assert all(r[0] == 201 for r in res), [r for r in res if r[0] != 201][:2]
times += [r[2] for r in res]
scans = [("POST", "/deployments/d%03d/scans" % i, "s", {"day": 1, "packages": [
    {"package": "p%02d" % ((i + k) % 100), "version": "1.0.0"} for k in range(30)]}, "sc%d" % i)
    for i in range(300)]
with cf.ThreadPoolExecutor(50) as pool:
    res = list(pool.map(lambda j: call(*j), scans))
assert all(r[0] == 200 for r in res), res[0]
times += [r[2] for r in res]
plans = [("POST", "/plans", "o", {"day": d, "slots": 100}, "pl%d" % d) for d in range(2, 12)]
with cf.ThreadPoolExecutor(50) as pool:
    res = list(pool.map(lambda j: call(*j), plans))
assert all(r[0] in (201, 409) for r in res)  # concurrent days may arrive out of order
plan_times = [r[2] for r in res]
mixed = [("GET", "/exposures?limit=500", "o", None, None)] * 100 + [("GET", "/summary", "o", None, None)] * 100
with cf.ThreadPoolExecutor(50) as pool:
    res = list(pool.map(lambda j: call(*j), mixed))
mixed_times = [r[2] for r in res]
mix = []
for i in range(150):
    kind = i % 5
    if kind == 0:
        mix.append(("POST", "/plans", "o", {"day": 20 + i // 5, "slots": 15}, "mp%d" % i))
    elif kind == 1:
        mix.append(("POST", "/deployments/d%03d/scans" % (i % 300), "s", {"day": 20 + i // 5, "packages": [
            {"package": "p%02d" % ((i + k) % 100), "version": "1.%d.0" % (i % 5)} for k in range(30)]}, "ms%d" % i))
    elif kind == 2:
        mix.append(("GET", "/summary", "o", None, None))
    elif kind == 3:
        mix.append(("GET", "/exposures?limit=500", "o", None, None))
    else:
        mix.append(("POST", "/releases", "f", {"package": "p%02d" % (i % 100), "version": "9.%d.0" % i,
                                                "day": 20 + i // 5}, "mr%d" % i))
with cf.ThreadPoolExecutor(50) as pool:
    res = list(pool.map(lambda j: call(*j), mix))
mix_times = [r[2] for r in res]
print("mixed 150 requests: statuses", sorted(set(r[0] for r in res)), "max %.3fs, over 0.5s: %d" % (
    max(mix_times), sum(t > 0.5 for t in mix_times)))
before = [call("GET", "/_test/export")[1]]
print("writes slowest %.3fs  10 concurrent plans slowest %.3fs  reads slowest %.3fs" % (
    max(times), max(plan_times), max(mixed_times)))
sh("docker", "kill", "-s", "KILL", "expo-load")
t = time.perf_counter()
sh("docker", "start", "expo-load")
while True:
    try:
        if call("GET", "/health")[0] == 200:
            break
    except Exception:
        time.sleep(0.2)
print("restart to healthy %.1fs" % (time.perf_counter() - t))
after = call("GET", "/_test/export")[1]
print("state identical after kill -9:", after == before[0])
print("plan replay:", call("POST", "/plans", "o", {"day": 50, "slots": 100}, "plz")[0])
sh("docker", "rm", "-f", "expo-load")
