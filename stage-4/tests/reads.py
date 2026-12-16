"""Concurrent reads of the present and the past against a service that holds a played quarter:
python tests/reads.py http://host:port ops-token  (fresh connection per request, 50 in flight)"""
import concurrent.futures as cf
import json
import sys
import time
import urllib.request

BASE, TOKEN = sys.argv[1], sys.argv[2]


def get(path):
    req = urllib.request.Request(BASE + path, headers={"Authorization": "Bearer " + TOKEN})
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=30) as response:
        body = response.read()
    return time.perf_counter() - start, len(body), path


summary = json.loads(get("/summary")[2] and urllib.request.urlopen(urllib.request.Request(
    BASE + "/summary", headers={"Authorization": "Bearer " + TOKEN})).read())
last = summary["day"]
paths = []
for day in range(0, last + 1, max(1, last // 25)):
    paths += ["/exposures?limit=500&as_of=%d" % day, "/summary?as_of=%d" % day,
              "/deployments/d001?as_of=%d" % day, "/exposures?limit=100&deployment_id=d002&as_of=%d" % day]
paths += ["/exposures?limit=500", "/summary"] * 20
with cf.ThreadPoolExecutor(50) as pool:
    results = list(pool.map(get, paths))
results.sort(reverse=True)
print("requests", len(results), "slowest %.3fs (%s, %d bytes)" % (results[0][0], results[0][2], results[0][1]),
      "median %.3fs" % results[len(results) // 2][0])
