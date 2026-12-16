import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS
from helpers import fixby_off, weight
from helpers2 import *
from test_8_stage3 import relr, req, summ_as, dep_as
from test_9_stage4 import (raw_stage4_views, amend, withdraw, flag, accept, ex4, sm4, get_adv, base_world)


# ------------------------------------------------------------------ late scans

def test_late_scan_window(env):
    """A scan's day may be up to 14 lower than the highest accepted day. Any lower is 409 stale_time. Every other request keeps 3's rule."""
    base_world()
    expect(rel("plain", "bump", "1.0.0", 30), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 15), 409, "stale_time")
    assert dep2("d1")["last_scan_day"] is None
    expect(scn("d1", [("plain", "libz", "1.0.0")], 16), 200)           # 14 days behind
    assert dep2("d1")["last_scan_day"] == 16 and summ()["day"] == 30
    expect(scn("d2", [("plain", "libz", "1.0.0")], 29), 200)
    expect(scn("d2", [], 30), 200)
    expect(rel("plain", "bump2", "1.0.0", 29), 409, "stale_time")      # not a scan
    expect(rawcall("POST", "/deployments/d1/changes", OPS, {"day": 29, "criticality": 2}), 409, "stale_time")
    expect(adv("A1", "plain", "libz", [rng()], 5, 5, 29), 409, "stale_time")
    expect(plan2(29, 1), 409, "stale_time")
    assert summ()["day"] == 30                                          # a late scan does not raise the highest day
    expect(scn("d3", [("plain", "nolib", "1.0.0")], 20), 409, "unknown_release")
    assert dep2("d3")["last_scan_day"] is None


def test_late_scan_rewrites_the_past_not_the_present(env):
    """A scan with a lower day than another scan of the same deployment changes what that deployment runs only until the later scan. last_scan_day is the highest day among the deployment's scans."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng(None, "1.1.0")], 95, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.1.0")], 10), 200)            # not exposed
    expect(rel("plain", "bump", "1.0.0", 12), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 6), 200)             # reported late: it ran 1.0.0 on days 6..9
    d = dep2("d1")
    assert d["last_scan_day"] == 10 and d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    assert all_expos() == []                                           # the present is unchanged
    assert dep2("d1", T1)["last_scan_day"] == 10
    for as_of in (5, 11):
        assert ex4(as_of=as_of) == []
    for as_of in (6, 7, 9):
        e = ex4(as_of=as_of)
        assert len(e) == 1 and (e[0]["opened_day"], e[0]["version"], e[0]["fix_by"]) == (6, "1.0.0", 13), as_of
        assert sm4(as_of)[1]["open_exposures"] == 1
    assert ex4(as_of=10) == []
    g = expect(dep_as("d1", 7), 200)["deployment"]
    assert g["last_scan_day"] == 6 and g["packages"][0]["version"] == "1.0.0"
    g = expect(dep_as("d1", 10), 200)["deployment"]
    assert g["last_scan_day"] == 10 and g["packages"][0]["version"] == "1.1.0"
    # known: the late scan was accepted after a request of day 12
    assert ex4(as_of=7, known=11) == []
    assert len(ex4(as_of=7, known=12)) == 1


def test_late_scan_only_scan_becomes_current(env):
    """A deployment runs, at a moment, what its last scan up to that moment reported: a late scan of a deployment with no later scan is what it runs now."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 40, 5, 1), 201)
    expect(rel("plain", "bump", "1.0.0", 20), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 8), 200)
    d = dep2("d1")
    assert d["last_scan_day"] == 8 and d["packages"][0]["version"] == "1.0.0"
    e = all_expos()
    assert len(e) == 1 and (e[0]["opened_day"], e[0]["fix_by"]) == (8, 98)
    assert ex4(as_of=7) == [] and len(ex4(as_of=8)) == 1
    assert summ() == {"day": 20, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 40}
    # a publication after the late scan's day opens the exposure on the publication day
    expect(adv("A2", "plain", "libz", [rng()], 40, 5, 22), 201)
    e = {x["advisory_id"]: x for x in all_expos()}
    assert e["A2"]["opened_day"] == 22 and e["A1"]["opened_day"] == 8
    # the same day: the later request wins
    expect(scn("d1", [("plain", "libz", "1.2.0")], 22), 200)
    expect(scn("d1", [("plain", "libz", "1.3.0")], 22), 200)
    expect(scn("d1", [("plain", "libz", "1.1.0")], 22), 200)
    assert dep2("d1")["packages"][0]["version"] == "1.1.0"
    expect(scn("d1", [("plain", "libz", "1.0.0")], 10), 200)           # an earlier moment: no change now
    assert dep2("d1")["packages"][0]["version"] == "1.1.0" and dep2("d1")["last_scan_day"] == 22


def test_moments_interleave_scans_and_amendments(env):
    """Requests are ordered by day, and requests with the same day by the order the service accepted them (a late scan between an exposure's opening and an amendment)."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng("1.0.0", "1.1.0")], 50, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 3), 200)             # exposed from 3
    expect(amend("A1", 6, ranges=[rng("1.2.0", None)]), 200)           # closed on 6
    expect(rel("plain", "bump", "1.0.0", 8), 201)
    expect(scn("d1", [("plain", "libz", "1.3.0")], 5), 200)             # late: from day 5 it runs 1.3.0
    # moments: day 3 scan 1.0.0 (exposed), day 5 scan 1.3.0 (closed), day 6 amendment (1.3.0 inside [1.2.0,..): a new exposure)
    for as_of, want in ((3, [3]), (4, [3]), (5, []), (6, [6]), (7, [6]), (8, [6])):
        got = [x["opened_day"] for x in ex4(as_of=as_of)]
        assert got == want, (as_of, got, want)
    assert [x["opened_day"] for x in all_expos()] == [6]


# ------------------------------------------------------------------ reading what was known

def test_known_validation(env):
    """known: a day from as_of up to the highest accepted day. Anything else, or known without as_of, is 422, checked after as_of."""
    base_world()
    expect(rel("plain", "bump", "1.0.0", 20), 201)
    for path in ("/exposures", "/summary"):
        for q in ("known=5", "known=20", "as_of=5&known=4", "as_of=5&known=21", "as_of=5&known=x", "as_of=5&known=", "as_of=5&known=-1", "as_of=5&known=5.5",
                  "as_of=21&known=21", "as_of=x&known=5", "as_of=5&known=1e1", "as_of=30&known=30", "known=0", "as_of=-1&known=3"):
            expect(rawcall("GET", "%s?%s" % (path, q), OPS), 422, "validation_failed")
        for q in ("as_of=5&known=5", "as_of=5&known=20", "as_of=0&known=0", "as_of=20&known=20", "as_of=0&known=20", "as_of=5&known=12"):
            assert rawcall("GET", "%s?%s" % (path, q), OPS)[0] == 200, (path, q)
    expect(rawcall("GET", "/exposures?as_of=5&known=4&limit=0", OPS), 422, "validation_failed")
    expect(rawcall("GET", "/exposures?as_of=5&known=10&limit=0", OPS), 422, "validation_failed")
    expect(rawcall("GET", "/exposures?as_of=5&known=10&after=zzz", OPS), 422, "validation_failed")
    expect(rawcall("GET", "/summary?as_of=5&known=10", T1), 403, "forbidden")
    assert rawcall("GET", "/exposures?as_of=5&known=10&ecosystem=wren&limit=3", OPS) == (200, {"exposures": [], "has_more": False})
    expect(rawcall("GET", "/exposures?as_of=5&known=10&ecosystem=npm", OPS), 422, "validation_failed")


def test_known_is_a_prefix_of_what_was_accepted(env):
    """With known, the response shows day as_of as the service knew it at the end of day known: as if the only requests made were those it accepted before it first accepted a request with a day greater than known."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 40, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 5), 200)            # exposure opened day 5
    expect(rel("plain", "bump", "1.0.0", 20), 201)                      # the first request with a day above 10..19
    expect(scn("d2", [("plain", "libz", "1.0.0")], 8), 200)            # late: accepted after day 20, dated 8
    expect(amend("A1", 21, severity=90), 200)
    expect(flag("A1", 22, since=7), 200)
    expect(accept("d1", "A1", 40, 23), 201)
    now = {x["deployment_id"]: x for x in all_expos()}
    assert set(now) == {"d1", "d2"} and now["d1"]["accepted_until"] == 40 and now["d2"]["accepted_until"] is None
    for known in (8, 10, 19):
        got = ex4(as_of=8, known=known)
        assert [x["deployment_id"] for x in got] == ["d1"], (known, got)
        assert got[0]["exploited"] is False and got[0]["accepted_until"] is None and got[0]["fix_by"] == 5 + 90
        assert sm4(8, known)[1] == {"day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 40}
    got = ex4(as_of=8, known=20)                                        # the late scan is part of it; the amendment of day 21 is not
    assert [x["deployment_id"] for x in got] == ["d1", "d2"] and all(x["fix_by"] == x["opened_day"] + 90 for x in got)
    assert [x["opened_day"] for x in got] == [5, 8]
    assert sm4(8, 20)[1]["risk"] == (3 + 2) * 40
    g = ex4(as_of=8, known=21)
    assert [x["fix_by"] for x in g] == [5 + 90, 8 + 90] and g[0]["exploited"] is False       # day 8 as known: the amendment of day 21 is not part of day 8
    g = ex4(as_of=8, known=22)
    assert all(x["exploited"] for x in g) and sm4(8, 22)[1]["risk"] == (3 + 2) * 40 * 10
    g = ex4(as_of=8, known=23)
    assert [x["accepted_until"] for x in g] == [None, None]            # the acceptance runs from day 23
    g = ex4(as_of=23, known=23)
    assert [x["accepted_until"] for x in g] == [40, None]
    assert ex4(as_of=8) == ex4(as_of=8, known=23) and sm4(8) == sm4(8, 23)


# ------------------------------------------------------------------ accepted risk

def test_acceptance_basics(env):
    """POST /acceptances: 201 {"acceptance": {deployment_id, advisory_id, from, until}}; until at least day; 404 unknown deployment; 409 not_exposed."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng(None, "1.1.0")], 80, 5, 1), 201)
    expect(adv("A2", "plain", "libz", [rng(None, "1.1.0")], 80, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 2), 200)
    expect(scn("d3", [("plain", "libz", "1.0.0")], 2), 200)
    j = expect(accept("d1", "A1", 40, 12), 201)
    assert j == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}
    assert summ()["day"] == 12
    expect(accept("d1", "A1", 12, 12), 201)                              # until == day
    for body in ({"deployment_id": "d1", "advisory_id": "A2", "until": 11, "day": 12}, {"deployment_id": "d1", "advisory_id": "A2", "day": 12},
                 {"deployment_id": "d1", "until": 20, "day": 12}, {"advisory_id": "A2", "until": 20, "day": 12},
                 {"deployment_id": "d1", "advisory_id": "A2", "until": "20", "day": 12}, {"deployment_id": "d1", "advisory_id": "A2", "until": 20.5, "day": 12},
                 {"deployment_id": "d1", "advisory_id": "A2", "until": -1, "day": 12}, {"deployment_id": "d1", "advisory_id": "A2", "until": 20},
                 {"deployment_id": "d1", "advisory_id": "A2", "until": 20, "day": 12, "x": 1}, {"deployment_id": 5, "advisory_id": "A2", "until": 20, "day": 12}):
        expect(rawcall("POST", "/acceptances", OPS, body), 422, "validation_failed")
    expect(accept("nope", "A1", 20, 12), 404, "not_found")
    expect(accept("d2", "A1", 20, 12), 409, "not_exposed")              # d2 runs nothing
    expect(accept("d1", "nope", 20, 12), 409, "not_exposed")            # unknown advisory
    expect(accept("d1", "A1", 20, 11), 409, "stale_time")
    expect(accept("d1", "A1", 20, 12, key=None), 422, "validation_failed")
    expect(accept("d1", "A2", 30, 13, tok=T1), 201)
    expect(accept("d3", "A2", 30, 13, tok=T1), 404, "not_found")
    expect(accept("nope", "A2", 30, 13, tok=T1), 404, "not_found")
    expect(accept("d3", "A2", 30, 13, tok=T2), 201)
    expect(accept("d3", "A1", 30, 13, tok=OPS), 201)
    for t in (FEED, SCAN):
        expect(accept("d1", "A1", 30, 13, tok=t), 403, "forbidden")
    expect(accept("d1", "A1", 30, 13, tok="nope"), 401, "unauthenticated")
    a = accept("d1", "A1", 33, 14, key="ak")
    assert a[0] == 201 and accept("d1", "A1", 33, 14, key="ak") == a
    expect(accept("d1", "A1", 34, 14, key="ak"), 409, "idempotency_key_reuse")
    r = accept("d2", "A1", 34, 14, key="ar")
    assert r[0] == 409 and accept("d2", "A1", 34, 14, key="ar") == r
    expect(scn("d3", [("plain", "libz", "1.2.0")], 15), 200)            # no open exposure any more
    expect(accept("d3", "A1", 40, 16), 409, "not_exposed")


def test_acceptance_effects(env):
    """On a day it is accepted, an exposure is not overdue and its weight is 0. Every exposure record carries accepted_until: the highest until among the acceptances covering the day read."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 95, 5, 1), 201)         # fix_by = opened + 7
    expect(scn("d1", [("plain", "libz", "1.0.0")], 2), 200)             # crit 3; fix_by 9
    expect(flag("A1", 3), 200)
    assert all_expos()[0]["accepted_until"] is None
    assert summ()["risk"] == 3 * 95 * 10
    expect(rel("plain", "bump", "1.0.0", 10), 201)                      # day 10 > fix_by 9: overdue
    assert summ() == {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 3 * 95 * 10 * 5}
    expect(accept("d1", "A1", 14, 10), 201)
    e = all_expos()[0]
    assert (e["accepted_until"], e["overdue"], e["exploited"]) == (14, False, True)
    assert summ() == {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0}
    expect(accept("d1", "A1", 12, 11), 201)
    expect(accept("d1", "A1", 17, 12), 201)
    assert all_expos()[0]["accepted_until"] == 17
    for as_of, until, od, risk in ((9, None, False, 3 * 95 * 10), (10, 14, False, 0), (11, 14, False, 0), (12, 17, False, 0), (14, 17, False, 0),
                                   (17, 17, False, 0), (18, None, True, 3 * 95 * 10 * 5)):
        if as_of > summ()["day"]:
            expect(rel("plain", "bump-%d" % as_of, "1.0.0", as_of), 201)
        e = ex4(as_of=as_of)[0]
        assert (e["accepted_until"], e["overdue"]) == (until, od), (as_of, e)
        assert sm4(as_of)[1]["risk"] == risk and sm4(as_of)[1]["overdue"] == (1 if od else 0), as_of
    assert summ()["open_exposures"] == 1 and len(all_expos()) == 1 and len(all_expos(T1)) == 1
    assert all_expos(T1)[0]["accepted_until"] is None


def test_plan_rule_four_ignores_accepted_exposures(env):
    """Rule 4 does not count an exposure accepted on the plan's day."""
    reset(bigcfg(1, windows=list(range(7))))
    d = Day()
    for v in ("1.0.0", "2.0.0"):
        expect(relr("plain", "libz", v, d()), 201)
    expect(adv("A1", "plain", "libz", [rng(None, "2.0.0")], 50, 5, d()), 201)
    expect(scn("d000", [("plain", "libz", "1.0.0")], d()), 200)
    expect(accept("d000", "A1", 20, d()), 201)
    now = d.d
    p = expect(plan2(now + 1, 1), 201)["plan"]
    assert len(p["upgrades"]) <= 1                       # it may be left alone while accepted, or upgraded anyway
    expect(scn("d000", [("plain", "libz", "1.0.0")], now + 1), 200)    # no change made: still 1.0.0
    p = expect(plan2(21, 1), 201)["plan"]                 # the acceptance has run out: rule 4 counts it again
    assert p["upgrades"] == [{"deployment_id": "d000", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}]


def test_failed_upgrades(env):
    """A team may fail to carry out an upgrade of a plan. The deployment then runs what it ran before, and the scanner reports a change only when there is one."""
    reset(bigcfg(3, windows=list(range(7))))
    d = Day()
    for v in ("1.0.0", "2.0.0"):
        expect(relr("plain", "libz", v, d()), 201)
    expect(adv("A1", "plain", "libz", [rng(None, "2.0.0")], 50, 5, d()), 201)
    for i in range(3):
        expect(scn("d%03d" % i, [("plain", "libz", "1.0.0")], d()), 200)
    p = expect(plan2(d(), 3), 201)["plan"]
    assert len(p["upgrades"]) == 3
    expect(scn("d001", [("plain", "libz", "2.0.0")], d.d), 200)        # only one team carries it out
    assert sorted(e["deployment_id"] for e in all_expos()) == ["d000", "d002"]
    assert dep2("d000")["packages"][0]["version"] == "1.0.0"
    p2 = expect(plan2(d(), 3), 201)["plan"]
    assert sorted(u["deployment_id"] for u in p2["upgrades"]) == ["d000", "d002"]
    assert all(u["version"] == "2.0.0" for u in p2["upgrades"])
