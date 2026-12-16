"""Stage 3 checks using only the public HTTP service."""
from itertools import product
import sys

from stage2_api import CFG, client, ranges, scan

send = client(8080)
ALL = (None, None)
OLD = "1.0.0"
FIX = "1.1.0"


def requirement(package, bounds):
    return {"package": package, "range": dict(zip(("introduced", "fixed"), bounds))}


def publish(catalog):
    send("/_test/reset", CFG, want=204)
    for serial, ((package, version), requires) in enumerate(catalog.items()):
        body = dict(package=package, version=version, day=0, requires=requires)
        result = send("/releases", body, "feed", f"release-{serial}", 201)
        assert result["release"]["requires"] == requires
    ranges(send, None, "lib", "A", FIX)


def installed(versions):
    return [{"package": p, "version": v} for p, v in versions.items()]


def compare(text):
    return tuple(int(x) for x in text.split("."))


def allowed(catalog, running, moves):
    deps = running | moves
    for package, version in deps.items():
        for req in catalog[package, version]:
            required = req["package"]
            if package not in moves and required not in moves:
                continue
            v = deps.get(required)
            low, high = req["range"]["introduced"], req["range"]["fixed"]
            if v is None or (low and compare(v) < compare(low)) or (high and compare(v) >= compare(high)):
                return False
    return all(compare(v) > compare(running[p]) for p, v in moves.items())


def check(catalog, running, moves, slots):
    assert len(moves) <= slots and allowed(catalog, running, moves), moves
    if len(moves) == slots or "lib" in moves:
        return
    free = [p for p in running if p not in moves]
    candidates = [[None] + [v for p, v in catalog if p == package and compare(v) > compare(running[p])]
                  for package in free]
    for choice in product(*candidates):
        extra = {package: v for package, v in zip(free, choice) if v is not None}
        merged = moves | extra
        assert not ("lib" in extra and len(merged) <= slots and allowed(catalog, running, merged)), merged


def plan(day, slots):
    result = send("/plans", {"day": day, "slots": slots}, "ops", f"plan-{day}", 201)["plan"]
    assert all(row["deployment_id"] == "d1" and row["ecosystem"] == "plain" for row in result["upgrades"])
    result = {row["package"]: row["version"] for row in result["upgrades"]}
    return result


def example():
    cat = {
        ("lib", OLD): [], ("lib", FIX): [], ("lib", "2.0.0"): [],
        ("api", OLD): [requirement("lib", (None, FIX))],
        ("worker", OLD): [requirement("lib", (None, FIX))],
        ("api", "2.0.0"): [requirement("lib", (FIX, None))],
        ("worker", "2.0.0"): [requirement("lib", (FIX, "2.0.0"))],
    }
    publish(cat)
    initial = {p: OLD for p in ("lib", "api", "worker")}
    scan(send, "d1", installed(initial))
    for slots in (2, 3):
        moves = plan(slots, slots)
        check(cat, initial, moves, slots)
        print(f"example slots={slots}: {moves}")


def larger_bundle(clients=6):
    cat = {("lib", OLD): [], ("lib", FIX): []}
    names = [f"client{i}" for i in range(clients)]
    for p in names:
        cat[p, OLD] = [requirement("lib", (None, FIX))]
    cat[names[0], "2.0.0"] = [requirement("lib", (FIX, None))]
    cat[names[0], "3.0.0"] = [requirement("lib", (FIX, None))]
    for p in names[1:-1]:
        for minor in range(15):
            cat[p, f"2.{minor}.0"] = [requirement("lib", (FIX, None))]
    cat[names[-1], "2.0.0"] = [requirement("lib", (FIX, None)),
                                 requirement(names[0], ("2.0.0", "3.0.0"))]
    publish(cat)
    initial = {p: OLD for p in ["lib", *names]}
    scan(send, "d1", installed(initial))
    slots = clients + 1
    moves = plan(1, slots)
    witness = {p: "2.0.0" for p in names} | {"lib": FIX}
    assert len(witness) == slots and allowed(cat, initial, witness)
    print(f"bundle clients={clients} releases={len(cat)} slots={slots} upgrades={len(moves)}")
    return len(moves) < slots or "lib" not in moves or not allowed(cat, initial, moves)


def history():
    cat = {
        ("lib", OLD): [requirement("mid", ALL)], ("lib", FIX): [],
        ("mid", OLD): [requirement("lib", ALL)],
        ("root", OLD): [requirement("mid", ("2.0.0", None))],
    }
    publish(cat)
    scan(send, "d1", installed({"lib": OLD, "mid": OLD, "root": OLD}), day=1)
    scan(send, "d1", installed({"lib": OLD, "mid": OLD}), day=2)
    send("/deployments/d1/changes", {"day": 3, "criticality": 5}, "ops", "change")
    send("/advisories/A/exploited", {"day": 3}, "feed", "flag")
    scan(send, "d1", installed({"lib": FIX, "mid": OLD}), day=10)
    checkpoint()


def checkpoint():
    from hashlib import sha256
    import json
    all_rows = []
    for day, want in ((0, None), (1, ["root"]), (2, []), (3, []), (9, []), (10, None)):
        rows = send(f"/exposures?deployment_id=d1&as_of={day}", token="ops")["exposures"]
        s = send(f"/summary?as_of={day}", token="ops")
        d = send(f"/deployments/d1?as_of={day}", token="ops")["deployment"]
        assert bool(rows) == (want is not None), (day, rows)
        if rows:
            assert rows[0]["via"] == want and rows[0]["opened_day"] == 1 and rows[0]["fix_by"] == 8
            assert rows[0]["exploited"] == (day >= 3) and rows[0]["overdue"] == (day > 8)
        assert s["risk"] == {0: 0, 1: 270, 2: 270, 3: 4500, 9: 22500, 10: 0}[day], s
        assert d["last_scan_day"] == {0: None, 1: 1, 2: 2, 3: 2, 9: 2, 10: 10}[day]
        all_rows.append((rows, s, d))
    print("historical checkpoint", sha256(json.dumps(all_rows, sort_keys=True).encode()).hexdigest())


def large_day():
    send("/_test/reset", CFG, want=204)
    day = 10 ** 31
    send("/releases", {"day": day, "package": "lib", "version": OLD}, "feed", "big", 201)
    assert send("/summary", token="ops")["day"] == day
    return send(f"/summary?as_of={day}", token="ops", want=422)["error"]["code"]


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "light":
        example()
        print("bounded-search failure reproduced", larger_bundle())
        print("accepted day refused by as_of", large_day())
        history()
    elif mode == "history":
        history()
    elif mode == "checkpoint":
        checkpoint()
    elif mode == "roundtrip":
        export = send("/_test/export")
        send("/_test/reset", CFG, want=204)
        send("/_test/import", export, want=204)
        checkpoint()
