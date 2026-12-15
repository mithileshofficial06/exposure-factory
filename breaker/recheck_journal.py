"""Exercise both the 3,000-release contract and the reset/write handoff."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Barrier
from time import perf_counter
from http.client import HTTPConnection

from probe_stage1 import config, http


def flood():
    assert http("POST", "/_test/reset", config(300))[0] == 204
    start = Barrier(50)

    def writer(worker):
        conn = HTTPConnection("127.0.0.1", 8080, timeout=12)
        mine = []
        try:
            start.wait(timeout=10)
            for i in range(worker, 3000, 50):
                body = {"package": f"p{i // 30:02}", "version": f"1.{i % 30}.0", "day": 0}
                stamp = perf_counter()
                conn.request("POST", "/releases", json.dumps(body), {
                    "Content-Type": "application/json",
                    "Authorization": "Bearer feed",
                    "Idempotency-Key": f"flood-{i}",
                })
                response = conn.getresponse()
                assert response.status == 201 and json.loads(response.read()) == {"release": body}
                mine.append(perf_counter() - stamp)
        finally:
            conn.close()
        return mine

    with ThreadPoolExecutor(50) as pool:
        durations = [duration for group in pool.map(writer, range(50)) for duration in group]
    assert len(durations) == 3000
    breaches = sum(value > 1 for value in durations)
    print(f"release flood: peak={max(durations):.3f}s over 1s={breaches}/{len(durations)}")
    return breaches == 0


def reset_overlap():
    cfg = config()
    assert http("POST", "/_test/reset", cfg)[0] == 204
    for attempt in range(30):
        # At most 50 logical requests. A reset and unique same-day writes
        # may be ordered either way. Every call has a specified success status.
        gate = Barrier(50)
        def one(i):
            gate.wait(timeout=10)
            if i == 0:
                return 204, http("POST", "/_test/reset", cfg)
            body = {"package": "lib", "version": f"{attempt}.{i}.0", "day": 0}
            return 201, http("POST", "/releases", body, "feed", f"overlap-{attempt}-{i}")
        with ThreadPoolExecutor(50) as pool:
            responses = [pool.submit(one, i) for i in range(50)]
            for i, response in enumerate(responses):
                try:
                    expected, actual = response.result()
                    status, _, elapsed = actual
                    if status != expected or elapsed > (10 if i == 0 else 1):
                        print(f"reset overlap round={attempt} request={i} expected={expected} "
                              f"actual={status} elapsed={elapsed:.3f}s", flush=True)
                        return False
                except (TimeoutError, OSError) as error:
                    print(f"reset overlap round={attempt} request={i} raised {error!r}", flush=True)
                    return False
    print("reset overlap: 30 rounds, all expected responses")
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["flood", "reset-overlap"])
    options = parser.parse_args()
    raise SystemExit(0 if (flood() if options.mode == "flood" else reset_overlap()) else 1)

