"""Reads of the past against a service that holds a played quarter, 50 in flight, fresh connection each:
python tests/reads_known.py http://host:port ops-token"""
import concurrent.futures as cf
import json
import sys
import time
import urllib.request

BASE, TOKEN = sys.argv[1], sys.argv[2]


def get(path):
    req = urllib.request.Request(BASE + path, headers={"Authorization": "Bearer " + TOKEN})
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=60) as response:
        body = response.read()
    return time.perf_counter() - start, len(body), path


last = json.loads(urllib.request.urlopen(urllib.request.Request(
    BASE + "/summary", headers={"Authorization": "Bearer " + TOKEN})).read())["day"]
paths = []
for known in range(3, last + 1, max(1, last // 12)):
    for back in (0, 4, 9):
        if known - back >= 0:
            day = known - back
            paths += ["/exposures?limit=500&as_of=%d&known=%d" % (day, known), "/summary?as_of=%d&known=%d" % (day, known)]
paths += ["/exposures?limit=500&as_of=%d" % d for d in range(0, last + 1, max(1, last // 10))]
paths += ["/summary?as_of=%d" % d for d in range(0, last + 1, max(1, last // 10))]
paths += ["/exposures?limit=500", "/summary"] * 10
for label, workers in (("one at a time", 1), ("50 in flight", 50)):
    with cf.ThreadPoolExecutor(workers) as pool:
        results = sorted(pool.map(get, paths), reverse=True)
    print("%s: %d reads, slowest %.3fs (%s), median %.3fs" % (
        label, len(results), results[0][0], results[0][2], results[len(results) // 2][0]), flush=True)
