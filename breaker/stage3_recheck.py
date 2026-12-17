"""Stage 3 repair checks for the historical day and dependency planner."""
from time import perf_counter
import sys

import stage3_light as fixture
from stage2_api import CFG, client, scan


def historical_days():
    send = fixture.send
    send("/_test/reset", CFG, want=204)
    for exp in (31, 40, 400):
        day = 10 ** exp
        row = {"package": "lib", "day": day, "version": f"{exp}.0.0"}
        send("/releases", row, "feed", f"big-{exp}", 201)
        assert send(f"/summary?as_of={day}", token="ops")["day"] == day
        assert send(f"/exposures?as_of={day}", token="ops")["exposures"] == []
        assert send(f"/deployments/d1?as_of={day}", token="ops")["deployment"]["last_scan_day"] is None
        for route in ("/summary", "/exposures", "/deployments/d1"):
            err = send(f"{route}?as_of={day + 1}", token="ops", want=422)
            assert err["error"]["code"] == "validation_failed"
        print(f"as_of 10^{exp}: summary, exposures and deployment pass; following day refused")


def constraint_bundle(binary_clients, timed=False):
    """One library, an API, downstream worker, and clients with two compatible releases."""
    require = fixture.requirement
    old, fixed = fixture.OLD, fixture.FIX
    catalog = {("lib", old): [], ("lib", fixed): [], ("helper", old): []}
    for package in ("api", *(f"cl{i:02}" for i in range(binary_clients)), "worker"):
        catalog[package, old] = [require("lib", (None, fixed))]
    catalog["api", "2.0.0"] = [require("lib", (fixed, None))]
    catalog["api", "3.0.0"] = [require("lib", (fixed, None))]
    helper_choices = [(None, "2.0.0"), ("1.0.0", None), ("1.0.0", "2.0.0")]
    clients = [f"cl{i:02}" for i in range(binary_clients)]
    for package in clients:
        for minor, bounds in enumerate(helper_choices[:2]):
            catalog[package, f"2.{minor}.0"] = [require("lib", (fixed, None)), require("helper", bounds)]
    for minor, bounds in enumerate(helper_choices):
        catalog["worker", f"2.{minor}.0"] = [
            require("lib", (fixed, None)), require("api", ("2.0.0", "3.0.0")),
            require("helper", bounds),
        ]
    fixture.publish(catalog)
    running = dict.fromkeys(["lib", "api", *clients, "worker", "helper"], old)
    scan(fixture.send, "d1", fixture.installed(running))
    slots = len(running) - 1
    witness = dict.fromkeys(["api", *clients, "worker"], "2.0.0") | {"lib": fixed}
    assert len(witness) == slots and fixture.allowed(catalog, running, witness)
    assert fixture.send("/exposures?deployment_id=d1", token="ops")["exposures"][0]["version"] == old
    if timed:
        start = perf_counter()
    moves = fixture.plan(1, slots)
    if timed:
        print(f"constraint plan time={perf_counter() - start:.3f}s", flush=True)
    assert fixture.allowed(catalog, running, moves) and len(moves) <= slots
    good = "lib" in moves and len(moves) == slots
    print(f"constraint bundle clients={binary_clients + 2} releases={len(catalog)} "
          f"slots={slots} upgrades={len(moves)} closes={good}", flush=True)
    scan(fixture.send, "d1", fixture.installed(running | (moves if good else witness)), day=2)
    assert fixture.send("/exposures?deployment_id=d1", token="ops")["exposures"] == []
    if not good:
        print("Legal witness closes exposure after being scanned:", witness, flush=True)
    return good


if __name__ == "__main__":
    if sys.argv[1] == "light":
        fixture.example()
        assert not fixture.larger_bundle()
        for count in (8, 10, 12):
            assert not fixture.larger_bundle(count)
        assert constraint_bundle(4)
        historical_days()
        fixture.history()
    elif sys.argv[1] == "worst":
        fixture.send = client(8080, timeout=120)
        for count in map(int, sys.argv[2:] or ["10", "18"]):
            constraint_bundle(count, timed=True)
