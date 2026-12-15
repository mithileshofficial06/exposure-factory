import random
import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS
from helpers import *


def setup_lib(extra=()):
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0") + tuple(extra):
        expect(release("libz", v, 0), 201)


# ---------------------------------------------------------------- exposures

def test_exposure_opens_on_scan_with_fields(env):
    """An exposure ... opens on the day rule 2 starts to hold, through a scan ... {"deployment_id","advisory_id","package","version","opened_day","fix_by","exploited","overdue"}"""
    setup_lib()
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 75, 120, 3), 201)
    assert all_exposures() == []
    expect(scan("d1", [("libz", "1.0.0")], 4), 200)
    assert all_exposures() == [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
                                "opened_day": 4, "fix_by": 34, "exploited": False, "overdue": False}]
    j = expect(exposures(), 200)
    assert set(j) == {"exposures", "has_more"} and j["has_more"] is False
    assert summary() == {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 75}


def test_exposure_opens_on_advisory_publication(env):
    """...through a scan or through the advisory's publication."""
    setup_lib()
    expect(scan("d1", [("libz", "1.0.0")], 2), 200)
    expect(scan("d2", [("libz", "1.3.0")], 2), 200)
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 20, 5, 9), 201)
    assert all_exposures() == [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
                                "opened_day": 9, "fix_by": 9 + 180, "exploited": False, "overdue": False}]
    expect(advisory("A2", "elsewhere", [rng()], 99, 5, 9), 201)
    assert len(all_exposures()) == 1


@pytest.mark.parametrize("sev,off", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)])
def test_fix_by_by_severity(env, sev, off):
    """fix_by = opened_day + 7 for severity 90 or more, + 30 for 70 to 89, + 90 for 40 to 69 and + 180 below 40."""
    setup_lib()
    expect(advisory("A1", "libz", [rng()], sev, 5, 1), 201)
    expect(scan("d1", [("libz", "1.0.0")], 4), 200)
    e = all_exposures()
    assert len(e) == 1 and e[0]["opened_day"] == 4 and e[0]["fix_by"] == 4 + off, e


def test_close_reopen_and_stay_open(env):
    """It closes on the day it stops holding. An exposure that closes and later holds again is a new exposure. fix-by never changes."""
    setup_lib()
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 95, 5, 0), 201)
    expect(scan("d1", [("libz", "1.0.0")], 1), 200)
    e0 = all_exposures()[0]
    assert (e0["opened_day"], e0["fix_by"]) == (1, 8)
    expect(scan("d1", [("libz", "1.0.0")], 3), 200)           # same report again
    expect(scan("d1", [("libz", "1.1.0")], 4), 200)           # still inside: same exposure, newer version
    e1 = all_exposures()[0]
    assert (e1["opened_day"], e1["fix_by"], e1["version"]) == (1, 8, "1.1.0")
    expect(change("d1", 5, criticality=5), 200)
    assert all_exposures()[0]["fix_by"] == 8                  # a change does not move fix-by
    expect(scan("d1", [("libz", "1.2.0")], 6), 200)           # closes
    assert all_exposures() == []
    expect(scan("d1", [("libz", "1.0.0")], 20), 200)          # reopens: new
    e2 = all_exposures()
    assert len(e2) == 1 and (e2[0]["opened_day"], e2[0]["fix_by"]) == (20, 27)
    expect(scan("d1", [], 21), 200)                           # runs nothing: closes
    assert all_exposures() == []
    expect(scan("d1", [("libz", "1.0.0")], 22), 200)
    expect(scan("d1", [("libz", "1.0.0")], 22), 200)
    assert all_exposures()[0]["opened_day"] == 22
    expect(scan("d1", [("libz", "1.0.0")], 23), 200)
    assert all_exposures()[0]["opened_day"] == 22


def test_exposure_per_deployment_and_advisory(env):
    """An exposure is one deployment exposed to one advisory; ordering by deployment_id, then advisory_id, as strings."""
    cfg = bigcfg(0)
    cfg["deployments"] = [{"deployment_id": i, "team_id": "t1", "criticality": 1, "windows": [0]} for i in ("d", "d-1", "d10", "d2", "D", "d.1")]
    reset(cfg)
    expect(release("p", "1.0.0", 0), 201)
    for a in ("A10", "A2", "a1", "B", "A-1", "A.1", "A1"):
        expect(advisory(a, "p", [rng()], 10, 1, 0), 201)
    for d in ("d", "d-1", "d10", "d2", "D", "d.1"):
        expect(scan(d, [("p", "1.0.0")], 1), 200)
    got = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures()]
    want = sorted((d, a) for d in ("d", "d-1", "d10", "d2", "D", "d.1") for a in ("A10", "A2", "a1", "B", "A-1", "A.1", "A1"))
    assert got == want
    # paging yields the same list, with after strictly continuing
    pages, after = [], None
    for _ in range(100):
        p = {"limit": 5}
        if after:
            p["after"] = after
        j = expect(exposures(**p), 200)
        pages += [(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]]
        assert len(j["exposures"]) <= 5
        if not j["has_more"]:
            break
        after = "%s/%s" % pages[-1]
    assert pages == want


def test_exposures_query_rules(env):
    """limit (1 to 500, default 100), after (<deployment_id>/<advisory_id>), deployment_id filter; 404 / 422 rules; has_more."""
    reset(bigcfg(3, teams=2))
    expect(release("p", "1.0.0", 0), 201)
    for i in range(130):
        expect(advisory("A%03d" % i, "p", [rng()], 10, 1, 0), 201)
    for d in ("d000", "d001", "d002"):
        expect(scan(d, [("p", "1.0.0")], 1), 200)
    j = expect(exposures(), 200)
    assert len(j["exposures"]) == 100 and j["has_more"] is True
    j = expect(exposures(limit=500), 200)
    assert len(j["exposures"]) == 390 and j["has_more"] is False
    j = expect(exposures(limit=390), 200)
    assert len(j["exposures"]) == 390 and j["has_more"] is False
    j = expect(exposures(limit=389), 200)
    assert len(j["exposures"]) == 389 and j["has_more"] is True
    j = expect(exposures(limit=1), 200)
    assert len(j["exposures"]) == 1 and j["has_more"] is True
    for bad in ("0", "501", "-1", "abc", "1.5"):
        expect(exposures(limit=bad), 422, "validation_failed")
    for bad in ("d000", "d000/", "/A001", "a/b/c", "d000-A001", "d 0/A1", "//"):
        expect(exposures(after=bad), 422, "validation_failed")
    # after continues strictly after; the cursor need not exist
    j = expect(exposures(after="d000/A128", limit=500), 200)
    assert [(e["deployment_id"], e["advisory_id"]) for e in j["exposures"][:2]] == [("d000", "A129"), ("d001", "A000")]
    j = expect(exposures(after="d000/A1285", limit=2), 200)
    assert [(e["deployment_id"], e["advisory_id"]) for e in j["exposures"]] == [("d000", "A129"), ("d001", "A000")]
    j = expect(exposures(after="zzz/zzz"), 200)
    assert j == {"exposures": [], "has_more": False}
    # deployment filter
    j = expect(exposures(deployment_id="d001", limit=500), 200)
    assert len(j["exposures"]) == 130 and {e["deployment_id"] for e in j["exposures"]} == {"d001"}
    expect(exposures(deployment_id="nope"), 404, "not_found")
    expect(exposures(deployment_id="d000", after="d000/A100", limit=3), 200)
    # team scoping: bigcfg(3, teams=2) -> d000:t1 d001:t2 d002:t1
    j = expect(exposures("tt1", limit=500), 200)
    assert {e["deployment_id"] for e in j["exposures"]} == {"d000", "d002"} and len(j["exposures"]) == 260
    j = expect(exposures("tt2", limit=500), 200)
    assert {e["deployment_id"] for e in j["exposures"]} == {"d001"}
    expect(exposures("tt2", deployment_id="d000"), 404, "not_found")
    expect(exposures("tt2", deployment_id="nope"), 404, "not_found")
    assert len(expect(exposures("tt1", deployment_id="d002", limit=500), 200)["exposures"]) == 130
    expect(exposures("tt1", limit=0), 422, "validation_failed")


def test_exposure_no_exposures_empty_deployment_filter(env):
    """A deployment_id that is unknown ... is 404; a known one without exposures gives an empty list."""
    j = expect(exposures(deployment_id="d1"), 200)
    assert j == {"exposures": [], "has_more": False}
    j = expect(exposures(T1, deployment_id="d1"), 200)
    assert j == {"exposures": [], "has_more": False}


def test_overdue_exploited_and_summary(env):
    """overdue is true when the highest accepted day is greater than fix_by; weight = criticality x severity x (10 if exploited_day <= d) x (5 if d > fix_by)."""
    setup_lib()
    expect(advisory("A1", "libz", [rng()], 95, 5, 0), 201)      # fix_by = 7
    expect(advisory("A2", "libz", [rng()], 50, 5, 0), 201)      # fix_by = 90
    expect(scan("d1", [("libz", "1.0.0")], 0), 200)             # crit 3
    expect(scan("d3", [("libz", "1.0.0")], 0), 200)             # crit 4
    assert summary() == {"day": 0, "open_exposures": 4, "overdue": 0, "exploited_open": 0, "risk": (3 + 4) * (95 + 50)}
    bump(7)
    assert summary()["overdue"] == 0 and summary()["risk"] == 7 * 145
    bump(8)
    s = summary()
    assert s["overdue"] == 2 and s["risk"] == (3 + 4) * 95 * 5 + (3 + 4) * 50
    assert {e["advisory_id"]: e["overdue"] for e in all_exposures()} == {"A1": True, "A2": False}
    expect(exploited("A2", 9), 200)
    s = summary()
    assert s == {"day": 9, "open_exposures": 4, "overdue": 2, "exploited_open": 2,
                 "risk": 7 * 95 * 5 + 7 * 50 * 10}
    assert all(e["exploited"] == (e["advisory_id"] == "A2") for e in all_exposures())
    bump(91)
    s = summary()
    assert s["overdue"] == 4 and s["risk"] == 7 * 95 * 5 + 7 * 50 * 10 * 5
    # criticality change applies from its day on, to the weight
    expect(change("d1", 92, criticality=1), 200)
    assert summary()["risk"] == (1 + 4) * 95 * 5 + (1 + 4) * 50 * 10 * 5
    # severity 0 still counts as an open exposure with weight 0
    expect(advisory("Z", "libz", [rng()], 0, 0, 93), 201)
    s = summary()
    assert s["open_exposures"] == 6 and s["risk"] == (1 + 4) * 95 * 5 + (1 + 4) * 50 * 10 * 5


def test_exploited_weight_only_from_exploited_day(env):
    """x10 if the advisory's exploited_day <= d: exploited at day 9 counts at day 9."""
    setup_lib()
    expect(advisory("A1", "libz", [rng(None, "1.2.0")], 50, 5, 0), 201)
    expect(scan("d1", [("libz", "1.0.0")], 0), 200)
    bump(3)
    assert summary()["risk"] == 150 and summary()["exploited_open"] == 0
    expect(exploited("A1", 5), 200)
    assert summary()["risk"] == 1500 and summary()["exploited_open"] == 1
    assert all_exposures()[0]["exploited"] is True
    expect(scan("d1", [("libz", "1.2.0")], 6), 200)
    s = summary()
    assert s["open_exposures"] == 0 and s["risk"] == 0 and s["exploited_open"] == 0


# ---------------------------------------------------------------- plans

def check_plan(p, day, slots, running, windows, releases, adv_open):
    """Rules 3 and 4 of section 1, evaluated from the outside.
    running: dep -> {pkg: ver}; adv_open: list of (dep, pkg, ranges) open exposures."""
    ups = p["upgrades"]
    assert p["day"] == day and p["slots"] == slots
    assert len(ups) <= slots
    seen = set()
    for u in ups:
        assert set(u) == {"deployment_id", "package", "version"}, u
        k = (u["deployment_id"], u["package"])
        assert k not in seen, "two upgrades for %s" % (k,)
        seen.add(k)
        assert day % 7 in windows[k[0]], "outside windows %s" % (u,)
        assert running[k[0]].get(k[1]) is not None, "not run %s" % (u,)
        assert u["version"] in releases[k[1]], "not released %s" % (u,)
        assert vt(u["version"]) > vt(running[k[0]][k[1]]), "not newer %s" % (u,)
    if len(ups) < slots:
        for d, pkg, ranges in adv_open:
            if (d, pkg) in seen or day % 7 not in windows[d]:
                continue
            cur = vt(running[d][pkg])
            closing = [v for v in releases[pkg] if vt(v) > cur and not inside(v, ranges)]
            assert not closing, "plan stopped at %d of %d slots though %s %s could still be closed" % (len(ups), slots, d, pkg)


def mk_fleet(n=6, windows=None):
    reset(bigcfg(n, windows))
    for p in ("libz", "libq"):
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            expect(release(p, v, 0), 201)


def test_plan_basic_rules(env):
    """A plan upgrades only deployments whose windows include the plan's day, only packages the deployment runs, and only to a released version newer."""
    setup_lib()
    expect(release("other", "1.0.0", 0), 201)
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 50, 5, 0), 201)
    expect(scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")], 1), 200)   # windows 0,3
    expect(scan("d2", [("libz", "1.0.0")], 1), 200)                       # window 1
    expect(scan("d3", [("libz", "1.2.0")], 1), 200)                       # not exposed
    j = expect(plan(7, 10), 201)["plan"]
    running = {"d1": {"libz": "1.0.0", "other": "1.0.0"}, "d2": {"libz": "1.0.0"}, "d3": {"libz": "1.2.0"}}
    windows = {"d1": [0, 3], "d2": [1], "d3": list(range(7))}
    rel = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"], "other": ["1.0.0"]}
    check_plan(j, 7, 10, running, windows, rel, [("d1", "libz", [rng("1.0.0", "1.2.0")]), ("d2", "libz", [rng("1.0.0", "1.2.0")])])
    d1 = [u for u in j["upgrades"] if u["deployment_id"] == "d1" and u["package"] == "libz"]
    assert len(d1) == 1 and d1[0]["version"] in ("1.2.0", "1.3.0")
    assert not [u for u in j["upgrades"] if u["deployment_id"] == "d2"]
    # a plan changes nothing a deployment runs
    assert dep("d1")["packages"] == [{"package": "libz", "version": "1.0.0"}, {"package": "other", "version": "1.0.0"}]
    assert len(all_exposures()) == 2
    s = summary()
    assert s["open_exposures"] == 2 and s["day"] == 7
    # the team carries it out and the scanner reports: the exposure closes
    expect(scan("d1", [("libz", d1[0]["version"]), ("other", "1.0.0")], 7), 200)
    assert [e["deployment_id"] for e in all_exposures()] == ["d2"]
    # d2's window is day%7==1
    j = expect(plan(8, 10), 201)["plan"]
    d2 = [u for u in j["upgrades"] if u["deployment_id"] == "d2"]
    assert len(d2) == 1 and d2[0]["package"] == "libz" and d2[0]["version"] in ("1.2.0", "1.3.0")
    assert not [u for u in j["upgrades"] if u["deployment_id"] == "d1"]


def test_plan_version_must_leave_ranges_and_slots(env):
    """A plan makes fewer than slots upgrades only when no further upgrade allowed by 3 would close an open exposure."""
    mk_fleet(6, windows=list(range(7)))
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 50, 5, 0), 201)
    expect(advisory("A2", "libz", [rng("1.1.0", "1.3.0")], 40, 5, 0), 201)
    expect(advisory("Q1", "libq", [rng("1.0.0", "1.1.0")], 40, 5, 0), 201)
    run = {}
    for i in range(6):
        d = "d%03d" % i
        run[d] = {"libz": "1.0.0" if i % 2 == 0 else "1.1.0", "libq": "1.0.0"}
        expect(scan(d, sorted(run[d].items()), 1), 200)
    rel = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"], "libq": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]}
    win = {d: list(range(7)) for d in run}
    openx = []
    for e in all_exposures():
        a = {"A1": [rng("1.0.0", "1.2.0")], "A2": [rng("1.1.0", "1.3.0")], "Q1": [rng("1.0.0", "1.1.0")]}[e["advisory_id"]]
        openx.append((e["deployment_id"], e["package"], a))
    # 12 closable (deployment, package) pairs
    for day, slots in ((2, 0), (3, 5), (4, 11)):
        j = expect(plan(day, slots), 201)["plan"]
        check_plan(j, day, slots, run, win, rel, openx)
        assert len(j["upgrades"]) == slots, (slots, j)
    j = expect(plan(5, 12), 201)["plan"]
    check_plan(j, 5, 12, run, win, rel, openx)
    assert len(j["upgrades"]) == 12
    assert {(u["deployment_id"], u["package"]) for u in j["upgrades"]} == {(d, p) for d in run for p in ("libz", "libq")}
    j = expect(plan(6, 1000), 201)["plan"]
    check_plan(j, 6, 1000, run, win, rel, openx)
    assert len(j["upgrades"]) == 12
    # still nothing changed
    assert dep("d000")["packages"] == [{"package": "libq", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]


def test_plan_one_per_deployment_and_package(env):
    """It makes at most slots upgrades and at most one per deployment and package."""
    mk_fleet(2, windows=list(range(7)))
    for i in range(5):
        expect(advisory("A%d" % i, "libz", [rng("1.0.0", "1.%d.0" % (1 + i % 3))], 50, 5, 0), 201)
    expect(scan("d000", [("libz", "1.0.0")], 1), 200)
    j = expect(plan(2, 50), 201)["plan"]
    assert len(j["upgrades"]) == 1 and j["upgrades"][0]["deployment_id"] == "d000"
    # to close all five advisories the upgrade must be outside every range; at least the version must be released and newer
    assert vt(j["upgrades"][0]["version"]) > vt("1.0.0")


def test_plan_windows_follow_day_mod_7_and_changes(env):
    """A day d is in a deployment's windows when d mod 7 is one of its windows; a change applies to plans asked after it."""
    setup_lib()
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 50, 5, 0), 201)
    expect(scan("d1", [("libz", "1.0.0")], 1), 200)       # windows 0,3
    for day in (8, 9, 11, 12, 13):                        # mod 1,2,4,5,6
        assert expect(plan(day, 5), 201)["plan"]["upgrades"] == []
    assert len(expect(plan(14, 5), 201)["plan"]["upgrades"]) == 1       # mod 0
    expect(change("d1", 15, windows=[1, 4]), 200)
    assert expect(plan(17, 5), 201)["plan"]["upgrades"] == []           # mod 3 no longer
    assert len(expect(plan(18, 5), 201)["plan"]["upgrades"]) == 1       # mod 4
    j = expect(plan(21, 5), 201)["plan"]                                # mod 0
    assert j["upgrades"] == []
    assert len(expect(plan(22, 5), 201)["plan"]["upgrades"]) == 1       # mod 1 is in [1,4]


def test_plan_validation_and_conflicts(env):
    """slots is an integer from 0 to 1,000. There is one plan per day: a day that already has one is 409 already_planned."""
    for s in (-1, 1001, "5", 5.5, True, None):
        expect(call("POST", "/plans", OPS, {"day": 3, "slots": s}), 422, "validation_failed")
    expect(call("POST", "/plans", OPS, {"day": 3}), 422, "validation_failed")
    expect(call("POST", "/plans", OPS, {"slots": 3}), 422, "validation_failed")
    assert expect(plan(3, 0), 201) == {"plan": {"day": 3, "slots": 0, "upgrades": []}}
    expect(plan(3, 0), 409, "already_planned")
    expect(plan(3, 500), 409, "already_planned")
    expect(plan(4, 1000), 201)
    expect(plan(2, 1), 409, "stale_time")
    expect(plan(4, 1), 409, "already_planned")


def test_plan_stale_before_conflict_and_day_raise(env):
    """A request whose day is lower ... stale_time; a plan's 201 raises the highest day."""
    expect(plan(10, 1), 201)
    assert summary()["day"] == 10
    expect(plan(9, 1), 409, "stale_time")
    expect(release("a", "1.0.0", 9), 409, "stale_time")


def test_plan_team_executes_and_new_exposure(env):
    """Each deployment's team carries out the plan's upgrades on the plan's day, and the scanner reports the result."""
    setup_lib()
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 91, 5, 0), 201)
    expect(scan("d3", [("libz", "1.0.0")], 0), 200)
    j = expect(plan(7, 3), 201)["plan"]
    assert len(j["upgrades"]) == 1
    u = j["upgrades"][0]
    assert u["deployment_id"] == "d3" and u["package"] == "libz" and vt(u["version"]) >= vt("1.2.0")
    expect(scan("d3", [("libz", u["version"])], 7), 200)
    assert all_exposures() == []
    # a later advisory covering the new version opens a fresh exposure on that day
    expect(release("libz", "2.0.0", 8), 201)
    expect(advisory("A2", "libz", [rng("1.2.0", "2.0.0")], 10, 5, 9), 201)
    e = all_exposures()
    assert len(e) == 1 and e[0]["advisory_id"] == "A2" and e[0]["opened_day"] == 9 and e[0]["fix_by"] == 189


def test_plan_quality_prefers_heavy_exposures(env):
    """A service that plans better than this policy ends the same quarter with a lower loss: with scarce slots the heavy exposures (weights) go first."""
    cfg = bigcfg(3, windows=list(range(7)))
    cfg["deployments"][0]["criticality"] = 5
    cfg["deployments"][1]["criticality"] = 1
    cfg["deployments"][2]["criticality"] = 3
    reset(cfg)
    for p in ("p1", "p2", "p3"):
        for v in ("1.0.0", "1.1.0"):
            expect(release(p, v, 0), 201)
    expect(advisory("X1", "p1", [rng("1.0.0", "1.1.0")], 40, 5, 0), 201)    # fix_by 90
    expect(advisory("X2", "p2", [rng("1.0.0", "1.1.0")], 90, 5, 0), 201)    # fix_by 7, exploited
    expect(advisory("X3", "p3", [rng("1.0.0", "1.1.0")], 100, 5, 0), 201)   # fix_by 7
    expect(scan("d000", [("p1", "1.0.0")], 1), 200)
    expect(scan("d001", [("p2", "1.0.0")], 1), 200)
    expect(scan("d002", [("p3", "1.0.0")], 1), 200)
    expect(exploited("X2", 8), 200)
    # day 10: X1 = 5*40 = 200; X2 = 1*90*10*5 = 4500; X3 = 3*100*5 = 1500
    j = expect(plan(10, 2), 201)["plan"]
    assert summary()["risk"] == 200 + 4500 + 1500
    assert {(u["deployment_id"], u["package"], u["version"]) for u in j["upgrades"]} == {("d001", "p2", "1.1.0"), ("d002", "p3", "1.1.0")}


# ---------------------------------------------------------------- model based

def test_random_walk_against_model(env):
    """Exposures, summary and plans stay consistent through an arbitrary mix of releases, advisories, scans, changes and plans (sections 1, 8-11)."""
    rnd = random.Random(20260101)
    NDEP = 7
    reset(bigcfg(NDEP, windows=None))
    dcrit = {"d%03d" % i: 1 + i % 5 for i in range(NDEP)}
    dwin = {d: list(range(7)) for d in dcrit}
    pool = ["0.9.9", "1.0.0", "1.1.0", "1.2.0", "1.9.0", "1.10.0", "2.0.0", "10.0.0"]
    pkgs = ["pa", "pb", "pc", "pd"]
    rel = {p: set() for p in pkgs}
    advs = {}
    running = {d: {} for d in dcrit}
    opened = {}
    day = 0
    nadv = 0
    for p in pkgs:
        for v in rnd.sample(pool, 3):
            expect(release(p, v, 0), 201); rel[p].add(v)

    def refresh():
        for d in dcrit:
            for a, ad in advs.items():
                v = running[d].get(ad["package"])
                holds = v is not None and inside(v, ad["ranges"])
                if holds and (d, a) not in opened:
                    opened[(d, a)] = day
                if not holds:
                    opened.pop((d, a), None)

    def expected():
        out, risk, over, expl = [], 0, 0, 0
        for (d, a) in sorted(opened):
            ad = advs[a]
            fb = opened[(d, a)] + fixby_off(ad["severity"])
            e = {"deployment_id": d, "advisory_id": a, "package": ad["package"], "version": running[d][ad["package"]],
                 "opened_day": opened[(d, a)], "fix_by": fb,
                 "exploited": ad["exploited_day"] is not None, "overdue": day > fb}
            out.append(e)
            over += e["overdue"]; expl += e["exploited"]
            risk += weight(dcrit[d], ad["severity"], ad["exploited_day"], fb, day)
        return out, {"day": day, "open_exposures": len(out), "overdue": over, "exploited_open": expl, "risk": risk}

    def verify(tag):
        exp_e, exp_s = expected()
        assert all_exposures() == exp_e, tag
        assert summary() == exp_s, tag

    for step in range(70):
        prev = day
        day += rnd.choice([0, 0, 1, 2, 3])
        k = rnd.random()
        if k < 0.12:
            p = rnd.choice(pkgs); c = [v for v in pool if v not in rel[p]]
            if c:
                v = rnd.choice(c); expect(release(p, v, day), 201); rel[p].add(v)
            else:
                day = prev
        elif k < 0.30:
            nadv += 1
            a = "A%02d" % nadv
            vs = sorted(rnd.sample(pool, 2), key=vt)
            ranges = [rng(vs[0], vs[1]), rng(None, vs[0]) if rnd.random() < .2 else rng(vs[1], None)] if rnd.random() < .4 else [rng(vs[0], vs[1])]
            if rnd.random() < .1:
                ranges = [rng(None, None)]
            sev = rnd.choice([0, 20, 39, 40, 69, 70, 89, 90, 100])
            p = rnd.choice(pkgs)
            expect(advisory(a, p, ranges, sev, 10, day), 201)
            advs[a] = {"package": p, "ranges": ranges, "severity": sev, "exploited_day": None}
        elif k < 0.37 and advs:
            a = rnd.choice([x for x in advs if advs[x]["exploited_day"] is None] or [None])
            if a:
                expect(exploited(a, day), 200); advs[a]["exploited_day"] = day
            else:
                day = prev
        elif k < 0.67:
            d = rnd.choice(list(dcrit))
            chosen = {}
            for p in rnd.sample(pkgs, rnd.randint(0, 3)):
                if rel[p]:
                    chosen[p] = rnd.choice(sorted(rel[p]))
            expect(scan(d, sorted(chosen.items()), day), 200)
            running[d] = chosen
        elif k < 0.75:
            d = rnd.choice(list(dcrit))
            f = {}
            if rnd.random() < .6:
                f["criticality"] = rnd.randint(1, 5)
            if rnd.random() < .6 or not f:
                f["windows"] = sorted(rnd.sample(range(7), rnd.randint(1, 7)))
            expect(change(d, day, **f), 200)
            dcrit[d] = f.get("criticality", dcrit[d]); dwin[d] = f.get("windows", dwin[d])
        else:
            slots = rnd.choice([0, 1, 2, 3, 5, 10])
            while True:
                try:
                    j = expect(plan(day, slots), 201)["plan"]
                    break
                except AssertionError:
                    day += 1
            refresh()
            openx = [(d, advs[a]["package"], advs[a]["ranges"]) for (d, a) in sorted(opened)]
            # closable pairs are examined only for exposures; running-package membership is guaranteed by opened
            check_plan(j, day, slots, running, dwin, {p: sorted(rel[p], key=vt) for p in pkgs}, openx)
            per = {}
            for u in j["upgrades"]:
                per.setdefault(u["deployment_id"], {}).update({u["package"]: u["version"]})
            for d, ups in per.items():
                running[d] = dict(running[d], **ups)
                expect(scan(d, sorted(running[d].items()), day), 200)
        refresh()
        verify("step %d" % step)


def test_plan_closes_zero_weight_exposure(env):
    """A plan makes fewer than slots upgrades only when no further upgrade allowed by 3 would close an open exposure (a severity-0 exposure still counts)."""
    expect(release("lib", "1.0.0", 0), 201)
    expect(release("lib", "2.0.0", 0), 201)
    expect(advisory("Z", "lib", [rng(None, "2.0.0")], 0, 0, 0), 201)
    expect(scan("d3", [("lib", "1.0.0")], 0), 200)
    assert len(all_exposures()) == 1
    j = expect(plan(1, 1), 201)["plan"]
    assert j["upgrades"] == [{"deployment_id": "d3", "package": "lib", "version": "2.0.0"}]
