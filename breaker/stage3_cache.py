"""Check export cache revisions immediately after acknowledged writes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import sys
from threading import Barrier
from time import sleep
from types import ModuleType

from stage2_api import CFG
from stage3_largest import Loopback


def expect_stamp(client, key, count=0):
    status, raw, elapsed = client.request("GET", "/_test/export")
    assert status == 200, status
    document = json.loads(raw)
    stamps = {row["key"] for row in document["idempotency"] if row["caller"] == "ops"}
    assert key in stamps and len(stamps) >= count, (key, len(stamps))
    return elapsed


def change(client, token, dep, value, day, key):
    status, raw, elapsed = client.request("POST", f"/deployments/{dep}/changes",
                                          {"day": day, "criticality": value}, token, key)
    assert status == 200, (status, raw[:300])
    return elapsed


def light():
    client = Loopback()
    try:
        client.reset(CFG)
        change(client, "ops", "d1", 3, 1, "before")
        sleep(0.35)
        expect_stamp(client, "before")
        change(client, "ops", "d1", 4, 2, "after")
        expect_stamp(client, "after", 2)
        print("export includes the latest acknowledged write after warming", flush=True)
    finally:
        client.close()


def full(kit):
    sys.path.insert(0, kit)
    sys.modules["httpx"] = ModuleType("httpx")
    import world_3

    quarter = world_3.make_quarter(43, profile="shared", **world_3.largest("shared"))
    token = quarter["reset"]["ops_token"]
    dep = quarter["reset"]["deployments"][0]["deployment_id"]
    reader = Loopback()
    writer = Loopback()
    try:
        day = reader.get("/summary", token)["day"]
        value = reader.get(f"/deployments/{dep}", token)["deployment"]["criticality"]
        for i, jitter in enumerate((0.12, 0.15, 0.18, 0.21, 0.24, 0.27)):
            first, latest = f"race-anchor-{i}", f"race-write-{i}"
            change(writer, token, dep, value, day, first)
            sleep(jitter)
            sync = Barrier(2)

            def write():
                sync.wait()
                return change(writer, token, dep, value, day, latest)

            with ThreadPoolExecutor(1) as pool:
                pending = pool.submit(write)
                sync.wait()
                concurrent_read = expect_stamp(reader, first)
                write_time = pending.result()
            after_read = expect_stamp(reader, latest)
            print(f"cache race {i + 1}: anchor and acknowledged write present, "
                  f"concurrent read={concurrent_read:.3f}s write={write_time:.3f}s "
                  f"read after write={after_read:.3f}s", flush=True)
    finally:
        reader.close()
        writer.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["light", "full"])
    parser.add_argument("--kit", default="/kit")
    args = parser.parse_args()
    light() if args.mode == "light" else full(args.kit)
