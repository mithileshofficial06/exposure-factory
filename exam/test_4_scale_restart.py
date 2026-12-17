import threading, time, random
import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS
from helpers import *

NT, ND, NP, NV, NA = 20, 300, 100, 30, 600
LS = {}


def timed_par(fn, items, n=50, limit=float(__import__("os").environ.get("EXAM_LIMIT", "1.0")), what=""):
    def one(x):
        t = time.time()
        r = fn(x)
        return r, time.time() - t
    out = par(one, items, n)
    worst = max(t for _, t in out)
    assert worst < limit, "%s: slowest request %.2fs" % (what, worst)
    return [r for r, _ in out]


def load(server):
    """Build the full-size state once: 20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 packages per deployment."""
    if LS.get("built"):
        bind(server.url)
        return LS
    bind(server.url)
    cfg = {"teams": [{"team_id": "t%02d" % i, "token": "TT%02d" % i} for i in range(NT)],
           "deployments": [{"deployment_id": "d%03d" % i, "team_id": "t%02d" % (i % NT), "criticality": 1 + i % 5,
                            "windows": [i % 7, (i + 3) % 7]} for i in range(ND)],
           "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    t = time.time()
    reset(cfg)
    assert time.time() - t < 10
    LS["cfg"] = cfg
    pk = ["p%02d" % i for i in range(NP)]
    items = [(p, "1.%d.0" % v) for p in pk for v in range(NV)]
    rs = timed_par(lambda x: release(x[0], x[1], 0)[0], items, what="releases")
    assert all(s == 201 for s in rs)
    advs = {}
    for i in range(NA):
        a = "ADV%03d" % i
        advs[a] = {"package": pk[i % NP], "ranges": [rng("1.%d.0" % (i % 5), "1.%d.0" % (12 + i % 12)), rng("1.25.0", None)],
                   "severity": (i * 7) % 101, "likelihood": (i * 13) % 1001}
    rs = timed_par(lambda a: advisory(a, advs[a]["package"], advs[a]["ranges"], advs[a]["severity"], advs[a]["likelihood"], 0)[0],
                   list(advs), what="advisories")
    assert all(s == 201 for s in rs)
    running = {}
    for d in range(ND):
        running["d%03d" % d] = {pk[(d + 3 * j) % NP]: "1.%d.0" % ((d + j) % NV) for j in range(30)}
    rs = timed_par(lambda d: scan(d, sorted(running[d].items()), 1)[0], list(running), what="scans")
    assert all(s == 200 for s in rs)
    LS.update(built=True, advs=advs, running=running, pk=pk, crit={c["deployment_id"]: c["criticality"] for c in cfg["deployments"]},
              win={c["deployment_id"]: c["windows"] for c in cfg["deployments"]},
              team={c["deployment_id"]: c["team_id"] for c in cfg["deployments"]})
    by = {}
    for a, ad in advs.items():
        by.setdefault(ad["package"], []).append(a)
    LS["by_pkg"] = by
    return LS


def model_exposures(L):
    out = {}
    for d, run in L["running"].items():
        for p, v in run.items():
            for a in L["by_pkg"].get(p, ()):
                if inside(v, L["advs"][a]["ranges"]):
                    out[(d, a)] = v
    return out


def test_full_load_state_and_exposures(server):
    """Data volume: up to 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per deployment; 1 s per request; 50 in flight."""
    L = load(server)
    m = model_exposures(L)
    assert len(m) > 1000
    got, after, worst = [], None, 0
    while True:
        p = {"limit": 500}
        if after:
            p["after"] = after
        r, t = timed("GET", "/exposures?" + "&".join("%s=%s" % kv for kv in p.items()), OPS)
        worst = max(worst, t)
        j = expect(r, 200)
        got += j["exposures"]
        if not j["has_more"]:
            break
        after = "%s/%s" % (j["exposures"][-1]["deployment_id"], j["exposures"][-1]["advisory_id"])
    assert worst < float(__import__("os").environ.get("EXAM_LIMIT", "1.0")), worst
    assert [(e["deployment_id"], e["advisory_id"]) for e in got] == sorted(m)
    risk = 0
    for e in got:
        ad = L["advs"][e["advisory_id"]]
        assert e["version"] == m[(e["deployment_id"], e["advisory_id"])] and e["package"] == ad["package"]
        assert e["opened_day"] == 1 and e["fix_by"] == 1 + fixby_off(ad["severity"])
        assert e["exploited"] is False and e["overdue"] is False
        risk += L["crit"][e["deployment_id"]] * ad["severity"]
    r, t = timed("GET", "/summary", OPS)
    assert t < float(__import__("os").environ.get("EXAM_LIMIT", "1.0"))
    assert expect(r, 200) == {"day": 1, "open_exposures": len(m), "overdue": 0, "exploited_open": 0, "risk": risk}
    # team scoping at scale
    r, t = timed("GET", "/exposures?limit=500", "TT03")
    assert t < float(__import__("os").environ.get("EXAM_LIMIT", "1.0"))
    mine = [e for e in all_exposures("TT03")]
    assert len(mine) == sum(1 for (d, a) in m if L["team"][d] == "t03")
    assert all(L["team"][e["deployment_id"]] == "t03" for e in mine)
    r, t = timed("GET", "/deployments/d007", "TT07")
    assert t < float(__import__("os").environ.get("EXAM_LIMIT", "1.0")) and expect(r, 200)["deployment"]["packages"] == [{"package": p, "version": v} for p, v in sorted(L["running"]["d007"].items())]
    expect(call("GET", "/deployments/d007", "TT08"), 404, "not_found")
    # 50 concurrent readers
    rs = timed_par(lambda i: call("GET", "/exposures?limit=100&after=d0%02d/ADV000" % (i % 99), OPS)[0], range(150), 50, what="concurrent exposures")
    assert all(s == 200 for s in rs)


def apply_upgrades(L, ups, day):
    per = {}
    for u in ups:
        per.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
    for d, u in per.items():
        L["running"][d].update(u)
    rs = par(lambda d: scan(d, sorted(L["running"][d].items()), day)[0], list(per), 30)
    assert all(s == 200 for s in rs), rs


def closable_pairs(L, day):
    out = set()
    for (d, a), v in model_exposures(L).items():
        if day % 7 not in L["win"][d]:
            continue
        p = L["advs"][a]["package"]
        cur = vt(v)
        for x in range(NV):
            ver = "1.%d.0" % x
            if vt(ver) > cur and not inside(ver, L["advs"][a]["ranges"]):
                out.add((d, p)); break
    return out


def validate_plan(L, plan_, day, slots):
    ups = plan_["upgrades"]
    assert plan_["day"] == day and plan_["slots"] == slots and len(ups) <= slots
    seen = set()
    for u in ups:
        k = (u["deployment_id"], u["package"])
        assert k not in seen
        seen.add(k)
        assert day % 7 in L["win"][k[0]]
        cur = L["running"][k[0]].get(k[1])
        assert cur is not None
        v = u["version"]
        assert vt(v) > vt(cur) and v.startswith("1.") and v.endswith(".0") and 0 <= int(v.split(".")[1]) < NV
    return seen


def test_full_load_plans_over_a_quarter(server):
    """Rules 3 and 4 hold at full size; each plan within 1 s; 180 days; 1,000 slots."""
    L = load(server)
    day = 14
    r, t = timed("POST", "/plans", OPS, {"day": day, "slots": 1000})
    assert t < float(__import__("os").environ.get("EXAM_LIMIT", "1.0")), t
    p = expect(r, 201)["plan"]
    seen = validate_plan(L, p, day, 1000)
    cl = closable_pairs(L, day)
    assert len(p["upgrades"]) == min(1000, len(cl)), (len(p["upgrades"]), len(cl))
    assert len(summary_open()) == len(model_exposures(L))   # a plan changes nothing
    apply_upgrades(L, p["upgrades"], day)
    m = model_exposures(L)
    assert summary()["open_exposures"] == len(m)
    # the rest of the quarter, 30 slots a day
    worst = 0
    for day in range(15, 180):
        r, t = timed("POST", "/plans", OPS, {"day": day, "slots": 30})
        worst = max(worst, t)
        p = expect(r, 201)["plan"]
        validate_plan(L, p, day, 30)
        if len(p["upgrades"]) < 30:
            cl = closable_pairs(L, day) - {(u["deployment_id"], u["package"]) for u in p["upgrades"]}
            assert not cl, "day %d: plan stopped at %d of 30 slots with %d closable left" % (day, len(p["upgrades"]), len(cl))
        apply_upgrades(L, p["upgrades"], day)
    assert worst < float(__import__("os").environ.get("EXAM_LIMIT", "1.0")), worst
    m = model_exposures(L)
    s = summary()
    assert s["day"] == 179 and s["open_exposures"] == len(m)
    got = all_exposures()
    assert {(e["deployment_id"], e["advisory_id"]): e["version"] for e in got} == m
    LS["final_summary"] = s
    expect(plan(179, 1), 409, "already_planned")


def summary_open():
    return all_exposures()


def test_full_load_export_import(server):
    """GET /_test/export / POST /_test/import (10 s) at full size; the service behaves as the exporting one would have."""
    L = load(server)
    before_s = summary()
    before_e = all_exposures()
    r, t = timed("GET", "/_test/export")
    assert r[0] == 200 and r[1] is not None
    assert t < float(__import__("os").environ.get("EXAM_LIMIT", "1.0")), "export took %.2fs" % t
    doc = r[1]
    reset(bigcfg(2))
    r, t = timed("POST", "/_test/import", body=doc)
    assert r[0] == 204 and t < 10, (r, t)
    assert summary() == before_s
    assert all_exposures() == before_e
    expect(plan(179, 1), 409, "already_planned")
    expect(release("p00", "1.0.0", 200), 409, "already_released")
    expect(release("p00", "9.0.0", 200), 201)
    expect(release("p00", "9.1.0", 100), 409, "stale_time")


def test_full_load_restart_recovers(server):
    """State survives a restart of the container, including one that gives the process no chance to shut down; start to first healthy response 60 s."""
    load(server)
    s0 = summary()
    e0 = all_exposures()
    server.kill9()
    t = server.start()
    assert t < 60
    assert summary() == s0
    assert all_exposures() == e0
    assert plan(179, 1)[0] == 409


# ------------------------------------------------------------ restart behaviour

def test_restart_keeps_everything(env):
    """Every response the service has sent stays true after it (releases, advisories, scans, changes, tokens, plans, days, keys)."""
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        expect(release("libz", v, 0), 201)
    r1 = call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 80, "likelihood": 5, "day": 1}, key="ka")
    assert r1[0] == 201
    expect(scan("d1", [("libz", "1.0.0")], 2, key="ks"), 200)
    expect(exploited("A1", 3), 200)
    expect(change("d1", 4, criticality=5, windows=[2, 3]), 200)
    st, j, b = issue_token("feed", "t1", "feed-r", 5)
    assert st == 200
    p = call("POST", "/plans", OPS, {"day": 6, "slots": 3}, key="kp")
    assert p[0] == 201
    refusal = scan("d1", [("nope", "1.0.0")], 7, key="kr")
    assert refusal[0] == 409
    sums, exps = summary(), all_exposures()
    d1 = dep("d1")
    env.kill9()
    env.start()
    assert summary() == sums and all_exposures() == exps and dep("d1") == d1
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"] == 3
    assert call("POST", "/advisories", FEED + "zz", {}, key="ka")[0] == 401
    expect(release("x", "1.0.0", 7), 401, "unauthenticated")                      # old feed token still unknown
    assert call("POST", "/advisories", "feed-r", {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 80, "likelihood": 5, "day": 1}, key="ka") == r1
    assert call("POST", "/plans", OPS, {"day": 6, "slots": 3}, key="kp") == p
    assert scan("d1", [("nope", "1.0.0")], 7, key="kr") == refusal
    expect(plan(6, 3), 409, "already_planned")
    expect(advisory("A1", "libz", [rng()], 1, 1, 8, tok="feed-r"), 409, "already_exists")
    expect(release("libz", "1.0.0", 8, tok="feed-r"), 409, "already_released")
    expect(release("zz", "1.0.0", 5, tok="feed-r"), 409, "stale_time")
    st, j, b = issue_token("feed", "t1", FEED, 9)
    assert st == 409 and j["error"]["code"] == "token_taken"       # a token ever held stays taken
    # and again, a second restart
    env.kill9(); env.start()
    assert summary() == sums


def test_kill_during_writes_loses_no_acknowledged_response(env):
    """State survives ... a restart that gives the process no chance to shut down: every response the service has sent stays true after it."""
    acked = []
    lock = threading.Lock()
    stop = threading.Event()

    def worker(w):
        i = 0
        while not stop.is_set():
            pkg, ver, key = "w%d" % w, "1.%d.0" % i, "kw-%d-%d" % (w, i)
            try:
                r = release(pkg, ver, 0, key=key)
            except Exception:
                return
            if r[0] == 201:
                with lock:
                    acked.append((pkg, ver, key, r))
            i += 1
    ts = [threading.Thread(target=worker, args=(w,)) for w in range(10)]
    [t.start() for t in ts]
    time.sleep(2.0)
    env.kill9()
    stop.set()
    [t.join() for t in ts]
    assert len(acked) >= 20, len(acked)
    env.start()
    bad = []

    def chk(a):
        pkg, ver, key, r = a
        s1 = release(pkg, ver, 0, key=key)
        s2 = release(pkg, ver, 0)
        return s1 == r and s2[0] == 409
    sample = acked if len(acked) < 3000 else random.Random(1).sample(acked, 3000)
    res = par(chk, sample, 30)
    assert all(res), "%d of %d acknowledged releases lost or not replayed" % (res.count(False), len(res))


def test_kill_after_scan_and_plan_sequence(env):
    """Every response the service has sent stays true after a kill: a scan acknowledged just before the kill is visible."""
    expect(release("libz", "1.0.0", 0), 201)
    expect(release("libz", "1.1.0", 0), 201)
    for i in range(1, 15):
        expect(scan("d1", [("libz", "1.0.0" if i % 2 else "1.1.0")], i), 200)
        if i % 5 == 0:
            env.kill9(); env.start()
        assert dep("d1")["last_scan_day"] == i
        assert dep("d1")["packages"] == [{"package": "libz", "version": "1.0.0" if i % 2 else "1.1.0"}]
    assert summary()["day"] == 14
