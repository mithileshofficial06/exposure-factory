import io, json, os, random, subprocess, tarfile, tempfile
import httpx
import pytest
import helpers
from conftest import CFG, T1, T2, FEED, SCAN, OPS, Server
from helpers import fixby_off, weight
from helpers2 import *
import vers
import model3
from model3 import World

S2_COMMIT = os.environ.get("EXAM_S2_COMMIT", "31c85fb")
S2_REPO = os.environ.get("EXAM_S2_REPO", r"D:\Projects\2-In-Progress\exposure-factory")


@pytest.fixture(autouse=True)
def raw_stage3_views():
    """stage-3 tests see releases with "requires" and exposures with "via" exactly as the service sends them"""
    old = helpers.STRIP3
    helpers.STRIP3 = False
    yield
    helpers.STRIP3 = old


def req(p, i=None, f=None):
    return {"package": p, "range": {"introduced": i, "fixed": f}}


def relr(eco, pkg, ver, day=0, requires=None, tok=FEED, key=AUTO):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    return rawcall("POST", "/releases", tok, b, key=key)


def summ_as(as_of=None):
    return rawcall("GET", "/summary" + ("" if as_of is None else "?as_of=%s" % as_of), OPS)


def dep_as(d, as_of=None, tok=OPS):
    return rawcall("GET", "/deployments/%s" % d + ("" if as_of is None else "?as_of=%s" % as_of), tok)


# ------------------------------------------------------------------ requires

def test_release_requires_record(env):
    """A release without requires requires nothing. The release record always shows requires, [] when there is none."""
    j = expect(relr("wren", "app", "1.0.0", 0), 201)
    assert j == {"release": {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": []}}
    rq = [req("libz", "1.2.0", "2.0.0"), req("other", None, None), req("third", "1.0.0", None), req("fourth", None, "9.0.0")]
    j = expect(relr("wren", "app", "2.1.0", 1, rq), 201)       # the package it names need not have a release yet
    assert j == {"release": {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 1, "requires": rq}}
    j = expect(relr(None, "app", "1.0.0", 1, []), 201)
    assert j["release"]["requires"] == [] and j["release"]["ecosystem"] == "plain"
    # ten requirements
    ten = [req("r%d" % i, "1.0.0", "2.0.0") for i in range(10)]
    assert expect(relr("wren", "ten", "1.0.0", 2, ten), 201)["release"]["requires"] == ten
    # replay with the same key returns the same record
    first = relr("wren", "rep", "1.0.0", 3, [req("libz", "1.0.0", "2.0.0")], key="rk")
    assert first[0] == 201 and relr("wren", "rep", "1.0.0", 3, [req("libz", "1.0.0", "2.0.0")], key="rk") == first
    expect(relr("wren", "rep", "1.0.0", 3, []), 409, "already_released")


def test_release_requires_invalid(env):
    """A requirement names a package other than the release's own, at most once per release; up to 10; ranges as in 3 in the ecosystem's order."""
    d = Day()
    bad = [
        [req("app", "1.0.0", "2.0.0")],                                # its own package
        [req("libz"), req("libz", "1.0.0", "2.0.0")],                  # twice
        [req("libz"), req("libz")],
        [req("r%d" % i) for i in range(11)],                           # eleven
        [req("libz", "1.0", None)],                                    # not a wren version
        [req("libz", None, "x")],
        [req("libz", "2.0.0", "1.0.0")],                               # introduced not older than fixed
        [req("libz", "1.0.0", "1.0.0+b")],                             # equal versions
        [req("A", None, None)],                                        # not a package name
        [req("", None, None)],
        [{"package": "libz", "range": {"introduced": None, "fixed": None}, "x": 1}],
        [{"package": "libz"}],
        [{"range": {"introduced": None, "fixed": None}}],
        [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
        [{"package": 5, "range": {"introduced": None, "fixed": None}}],
        [{"package": "libz", "range": []}],
        ["libz"], [None], [[]],
        "libz", {"package": "libz"}, 5,
    ]
    for rq in bad:
        expect(relr("wren", "app", "1.0.0", d(), rq), 422, "validation_failed")
    expect(relr("wren", "app", "1.0.0", d(), [req("libz", "1.0.0", "2.0.0")]), 201)       # nothing was recorded by the refused ones
    # the grammar is the ecosystem's own
    expect(relr("plain", "p", "1.0.0", d(), [req("libz", "1.0.0-rc.1", None)]), 422, "validation_failed")
    expect(relr("wren", "p", "1.0.0", d(), [req("libz", "1.0.0-rc.1", None)]), 201)
    expect(relr("heron", "p", "1.0", d(), [req("libz", "1.0rc1", "1!0")]), 201)
    expect(relr("heron", "q", "1.0", d(), [req("libz", "2.0", "1.0.0")]), 422, "validation_failed")   # 1.0.0 == 1.0 < 2.0: reversed
    expect(relr("heron", "q", "1.0", d(), [req("libz", "1.0", "1.0.0")]), 422, "validation_failed")   # same version
    expect(relr("crane", "q", "1.0", d(), [req("libz", "1.0", "1.0-0")]), 422, "validation_failed")
    expect(relr("crane", "q", "1.0", d(), [req("libz", "1.0~rc1", "1.0")]), 201)
    # a refused request is not a release
    expect(scn("d1", [("crane", "q", "1.0")], d()), 200)


# ------------------------------------------------------------------ via

def run_scan(dep, items, d):
    expect(scn(dep, items, d()), 200)


def via_map(**params):
    return {(e["deployment_id"], e["advisory_id"]): e["via"] for e in all_expos(**params)}


def test_via_chains_and_top_level(env):
    """Every exposure gains via: the top-level packages from which the exposure's package can be reached by following requirements between packages the deployment runs, including the package itself when it is top-level; in package order, without repeats."""
    d = Day()
    expect(relr("wren", "libz", "1.0.0", d()), 201)
    expect(relr("wren", "libz", "3.0.0", d()), 201)
    for p in ("api", "worker"):
        expect(relr("wren", p, "1.0.0", d(), [req("libz", "1.0.0", "2.0.0")]), 201)
    expect(relr("wren", "api", "2.0.0", d(), []), 201)
    expect(relr("wren", "app", "1.0.0", d(), [req("api"), req("worker")]), 201)
    expect(relr("wren", "lone", "1.0.0", d()), 201)
    full = [("wren", p, "1.0.0") for p in ("libz", "api", "worker", "app", "lone")]
    expect(scn("d1", full, d()), 200)
    for n, p in enumerate(("libz", "api", "worker", "app", "lone")):
        expect(adv("A-" + p, "wren", p, [rng()], 10, 1, d()), 201)
    v = via_map(deployment_id="d1")
    assert v == {("d1", "A-libz"): ["app"], ("d1", "A-api"): ["app"], ("d1", "A-worker"): ["app"],
                 ("d1", "A-app"): ["app"], ("d1", "A-lone"): ["lone"]}, v
    # app is gone: the clients are top-level and the library is reached by both, in package order
    expect(scn("d1", [("wren", p, "1.0.0") for p in ("libz", "api", "worker", "lone")], d()), 200)
    v = via_map(deployment_id="d1")
    assert v[("d1", "A-libz")] == ["api", "worker"] and v[("d1", "A-api")] == ["api"] and v[("d1", "A-worker")] == ["worker"]
    # a requirement that does not hold is still a requirement between running packages
    expect(scn("d1", [("wren", "libz", "3.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")], d()), 200)
    assert via_map(deployment_id="d1")[("d1", "A-libz")] == ["api", "worker"]
    # api 2.0.0 requires nothing: only the worker still brings libz in
    expect(scn("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "2.0.0"), ("wren", "worker", "1.0.0")], d()), 200)
    v = via_map(deployment_id="d1")
    assert v[("d1", "A-libz")] == ["worker"] and v[("d1", "A-api")] == ["api"]
    # a required package that is not run is no link
    expect(scn("d2", [("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")], d()), 200)
    v = via_map(deployment_id="d2")
    assert v == {("d2", "A-api"): ["api"], ("d2", "A-worker"): ["worker"]}
    # the top-level package of the same name in another ecosystem is another package
    expect(relr("heron", "libz", "1.0", d()), 201)
    expect(scn("d2", [("wren", "api", "1.0.0"), ("heron", "libz", "1.0")], d()), 200)
    expect(adv("H", "heron", "libz", [rng()], 10, 1, d()), 201)
    assert via_map(deployment_id="d2")[("d2", "H")] == ["libz"]


def test_via_cycles_and_names(env):
    """The list is empty when no top-level package reaches it; names are package names in package order without repeats."""
    d = Day()
    expect(relr("wren", "x", "1.0.0", d(), [req("y")]), 201)
    expect(relr("wren", "y", "1.0.0", d(), [req("x")]), 201)
    expect(relr("wren", "z", "1.0.0", d(), [req("x")]), 201)
    expect(scn("d1", [("wren", "x", "1.0.0"), ("wren", "y", "1.0.0")], d()), 200)
    expect(adv("AX", "wren", "x", [rng()], 10, 1, d()), 201)
    expect(adv("AY", "wren", "y", [rng()], 10, 1, d()), 201)
    assert via_map() == {("d1", "AX"): [], ("d1", "AY"): []}
    expect(scn("d1", [("wren", "x", "1.0.0"), ("wren", "y", "1.0.0"), ("wren", "z", "1.0.0")], d()), 200)
    assert via_map() == {("d1", "AX"): ["z"], ("d1", "AY"): ["z"]}
    # several roots reaching one package through several paths, in string order, once each
    for p in ("b", "a-b", "a1", "ab"):
        expect(relr("plain", p, "1.0.0", d(), [req("base", "1.0.0", None), req("mid", None, None)] if p != "ab" else [req("mid")]), 201)
    expect(relr("plain", "mid", "1.0.0", d(), [req("base")]), 201)
    expect(relr("plain", "base", "1.0.0", d()), 201)
    expect(scn("d3", [("plain", p, "1.0.0") for p in ("b", "a-b", "a1", "ab", "mid", "base")], d()), 200)
    expect(adv("AB", "plain", "base", [rng()], 10, 1, d()), 201)
    assert via_map(deployment_id="d3")[("d3", "AB")] == ["a-b", "a1", "ab", "b"]


def test_via_uses_the_release_as_released(env):
    """A package requires another on a deployment when the release of the version the deployment runs lists it (same version: any spelling)."""
    d = Day()
    expect(relr("heron", "x", "1.0", d(), [req("y")]), 201)
    expect(relr("heron", "y", "1.0", d()), 201)
    expect(scn("d1", [("heron", "x", "1.0.0"), ("heron", "y", "1.0.0.0")], d()), 200)
    expect(adv("A", "heron", "y", [rng()], 10, 1, d()), 201)
    e = all_expos()[0]
    assert e["via"] == ["x"] and e["version"] == "1.0.0.0"


# ------------------------------------------------------------------ reading the past

def build_history(d):
    """a small history; returns the days of interest"""
    expect(rel("plain", "libz", "1.0.0", 0), 201)
    expect(rel("plain", "libz", "1.1.0", 0), 201)
    expect(relr("plain", "app", "1.0.0", 0, [req("libz")]), 201)
    expect(adv("A1", "plain", "libz", [rng(None, "1.1.0")], 95, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], 2), 200)
    expect(rawcall("POST", "/deployments/d1/changes", OPS, {"day": 4, "criticality": 5, "windows": [1, 4]}), 200)
    expect(rawcall("POST", "/advisories/A1/exploited", FEED, {"day": 5}), 200)
    expect(scn("d1", [("plain", "libz", "1.1.0")], 6), 200)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 8), 200)
    expect(scn("d1", [("plain", "libz", "1.1.0")], 10), 200)
    expect(scn("d1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], 10), 200)     # same day: only the last counts
    expect(rel("plain", "bump", "1.0.0", 20), 201)


def ex(**kw):
    return expect(rawcall("GET", "/exposures?" + "&".join("%s=%s" % kv for kv in kw.items()), OPS), 200)


def test_as_of_exposures_and_summary(env):
    """With as_of, the response shows the fleet as it stood at the end of that day, after every request whose day was at most as_of, and nothing later."""
    build_history(None)
    s = lambda a: expect(summ_as(a), 200)
    assert s(1) == {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    assert ex(as_of=1) == {"exposures": [], "has_more": False}
    e = ex(as_of=2)["exposures"]
    assert e == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0", "via": ["app"],
                  "opened_day": 2, "fix_by": 9, "exploited": False, "overdue": False}]
    assert s(2) == {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 95}
    assert s(3)["risk"] == 285 and s(4) == {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 5 * 95}
    e5 = ex(as_of=5)["exposures"][0]
    assert e5["exploited"] is True and e5["overdue"] is False
    assert s(5) == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 5 * 95 * 10}
    for a in (6, 7):
        assert ex(as_of=a)["exposures"] == [] and s(a) == {"day": a, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    e8 = ex(as_of=8)["exposures"]
    assert len(e8) == 1 and e8[0]["opened_day"] == 8 and e8[0]["fix_by"] == 15 and e8[0]["exploited"] is True and e8[0]["overdue"] is False
    assert s(8)["risk"] == 4750 and s(17)["overdue"] == 0 and s(17)["risk"] == 4750
    e18 = ex(as_of=18)["exposures"][0]
    assert e18["overdue"] is True
    assert s(18) == {"day": 18, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 5 * 95 * 10 * 5}
    # day 10 saw two scans; the end of that day shows the last
    e10 = ex(as_of=10)["exposures"]
    assert len(e10) == 1 and e10[0]["opened_day"] == 10 and e10[0]["fix_by"] == 17 and e10[0]["via"] == ["app"]
    assert s(9)["open_exposures"] == 1 and ex(as_of=9)["exposures"][0]["opened_day"] == 8
    # the highest accepted day is allowed, and shows the present
    assert ex(as_of=20) == expect(rawcall("GET", "/exposures", OPS), 200)
    assert s(20) == expect(rawcall("GET", "/summary", OPS), 200)
    assert s(0) == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


def test_as_of_deployment(env):
    """GET /deployments/{id}?as_of= shows the criticality and windows it had then, what its latest scan up to that day reported, and that scan's day as last_scan_day (null when none)."""
    build_history(None)
    g = lambda a, d="d1", tok=OPS: expect(dep_as(d, a, tok), 200)["deployment"]
    assert g(0) == {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": [], "last_scan_day": None}
    assert g(1)["last_scan_day"] is None and g(1)["packages"] == []
    d3 = g(3)
    assert d3["last_scan_day"] == 2 and d3["criticality"] == 3 and d3["windows"] == [0, 3]
    assert d3["packages"] == [{"ecosystem": "plain", "package": "app", "version": "1.0.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    d4 = g(4)
    assert d4["criticality"] == 5 and d4["windows"] == [1, 4] and d4["last_scan_day"] == 2
    d7 = g(7)
    assert d7["last_scan_day"] == 6 and d7["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    assert g(9)["last_scan_day"] == 8 and g(9)["packages"][0]["version"] == "1.0.0"
    assert g(10)["last_scan_day"] == 10 and len(g(10)["packages"]) == 2
    assert g(20) == expect(dep_as("d1"), 200)["deployment"]
    assert g(5, "d2")["last_scan_day"] is None
    assert g(3, "d1", T1)["last_scan_day"] == 2
    expect(dep_as("d3", 3, T1), 404, "not_found")
    expect(dep_as("nope", 3), 404, "not_found")


def test_as_of_validation(env):
    """as_of: a day, an integer from 0 to the highest accepted day. Anything else is 422 validation_failed (also with other parameters)."""
    build_history(None)
    for bad in ("-1", "21", "1000", "abc", "1.5", "1e1", "", "0x5", "true", "null", "--1"):
        for path in ("/exposures?as_of=%s", "/summary?as_of=%s", "/deployments/d1?as_of=%s", "/exposures?limit=5&as_of=%s"):
            expect(rawcall("GET", path % bad, OPS), 422, "validation_failed")
    expect(rawcall("GET", "/exposures?as_of=21", T1), 422, "validation_failed")
    expect(rawcall("GET", "/deployments/d1?as_of=21", T1), 422, "validation_failed")
    assert rawcall("GET", "/exposures?as_of=20&limit=500", OPS)[0] == 200
    expect(rawcall("GET", "/summary?as_of=20", T1), 403, "forbidden")
    expect(rawcall("GET", "/summary?as_of=20", None), 401, "unauthenticated")
    expect(rawcall("GET", "/exposures?as_of=0&limit=0", OPS), 422, "validation_failed")
    expect(rawcall("GET", "/exposures?as_of=0&after=nope", OPS), 422, "validation_failed")


def test_as_of_with_other_parameters(env):
    """Every other query parameter of GET /exposures applies as without as_of."""
    d = Day()
    for e in ECOS:
        expect(rel(e, "lib", "1.0.0", d()), 201)
        expect(adv("A-" + e, e, "lib", [rng()], 10, 1, d()), 201)
        expect(adv("B-" + e, e, "lib", [rng()], 10, 1, d()), 201)
    expect(scn("d1", [(e, "lib", "1.0.0") for e in ECOS], d()), 200)
    mid = d.d
    expect(scn("d3", [("wren", "lib", "1.0.0"), ("crane", "lib", "1.0.0")], d()), 200)
    expect(scn("d1", [], d()), 200)
    past = all_expos(as_of=mid)
    assert len(past) == 8 and {e["deployment_id"] for e in past} == {"d1"}
    w = expect(rawcall("GET", "/exposures?as_of=%d&ecosystem=wren" % mid, OPS), 200)["exposures"]
    assert [e["advisory_id"] for e in w] == ["A-wren", "B-wren"]
    j = expect(rawcall("GET", "/exposures?as_of=%d&limit=3" % mid, OPS), 200)
    assert len(j["exposures"]) == 3 and j["has_more"] is True
    j = expect(rawcall("GET", "/exposures?as_of=%d&limit=3&after=d1/B-crane" % mid, OPS), 200)
    assert [e["advisory_id"] for e in j["exposures"]] == ["B-heron", "B-plain", "B-wren"] and j["has_more"] is False
    assert expect(rawcall("GET", "/exposures?as_of=%d&deployment_id=d3" % mid, OPS), 200)["exposures"] == []
    expect(rawcall("GET", "/exposures?as_of=%d&deployment_id=nope" % mid, OPS), 404, "not_found")
    t = expect(rawcall("GET", "/exposures?as_of=%d&limit=500" % mid, T2), 200)["exposures"]
    assert t == []      # d1 belongs to t1
    t = expect(rawcall("GET", "/exposures?as_of=%d&limit=500" % d.d, T2), 200)["exposures"]
    assert {e["deployment_id"] for e in t} == {"d3"} and len(t) == 4
    assert len(all_expos(as_of=d.d, tok=T1)) == 0


def test_as_of_unaffected_by_later_requests(env):
    """... and nothing later: yanks, freezes, plans, tokens and later advisories do not change what a past day showed."""
    d = Day()
    expect(rel("plain", "libz", "1.0.0", d()), 201)
    expect(adv("A1", "plain", "libz", [rng()], 50, 5, d()), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], d()), 200)
    t = d.d
    before = (ex(as_of=t), expect(summ_as(t), 200), expect(dep_as("d1", t), 200))
    expect(rel("plain", "libz", "2.0.0", d()), 201)
    expect(adv("A2", "plain", "libz", [rng()], 99, 5, d()), 201)
    expect(rawcall("POST", "/advisories/A1/exploited", FEED, {"day": d()}), 200)
    expect(yank("plain", "libz", "2.0.0", d()), 200)
    expect(freeze("d1", d.d + 1, d.d + 2, d()), 201)
    expect(rawcall("POST", "/deployments/d1/changes", OPS, {"day": d(), "criticality": 1}), 200)
    expect(scn("d1", [("plain", "libz", "2.0.0")], d()), 200)
    expect(plan2(d(), 5), 201)
    assert (ex(as_of=t), expect(summ_as(t), 200), expect(dep_as("d1", t), 200)) == before


# ------------------------------------------------------------------ plans with requirements

def example_world(n=1):
    reset(bigcfg(n, windows=list(range(7))))
    d = Day()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        expect(relr("wren", "libz", v, d()), 201)
    expect(relr("wren", "api", "1.0.0", d(), [req("libz", None, "1.1.0")]), 201)
    expect(relr("wren", "worker", "1.0.0", d(), [req("libz", None, "1.1.0")]), 201)
    expect(relr("wren", "api", "2.0.0", d(), [req("libz", "1.1.0", None)]), 201)
    expect(relr("wren", "worker", "2.0.0", d(), [req("libz", "1.1.0", "2.0.0")]), 201)
    expect(adv("A", "wren", "libz", [rng(None, "1.1.0")], 50, 5, d()), 201)
    for i in range(n):
        expect(scn("d%03d" % i, [("wren", p, "1.0.0") for p in ("libz", "api", "worker")], d()), 200)
    return d


def test_plan_example_bundle(env):
    """Moving both clients to 2.0.0 and libz to 1.1.0 together closes the exposure, so rule 4 requires a plan that takes fewer than three slots to close it. With two slots no set fits."""
    d = example_world(1)
    assert [e["via"] for e in all_expos()] == [["api", "worker"]]
    for slots in (0, 1, 2):
        p = expect(plan2(d(), slots), 201)["plan"]
        assert p["upgrades"] == [], (slots, p)           # no smaller set of upgrades is allowed by rule 3
    p = expect(plan2(d(), 3), 201)["plan"]
    got = sorted((u["package"], u["version"]) for u in p["upgrades"])
    assert got == [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], p
    assert all(u["ecosystem"] == "wren" and u["deployment_id"] == "d000" for u in p["upgrades"])
    expect(scn("d000", [("wren", u["package"], u["version"]) for u in p["upgrades"]], d()), 200)
    assert all_expos() == []
    p = expect(plan2(d(), 9), 201)["plan"]
    assert p["upgrades"] == []


def test_plan_bundles_share_slots_across_deployments(env):
    """Slots are counted as in the stage before: upgrades of one wren package to one version share a slot."""
    d = example_world(3)
    assert len(all_expos()) == 3
    p = expect(plan2(d(), 3), 201)["plan"]
    per = {}
    for u in p["upgrades"]:
        per.setdefault(u["deployment_id"], []).append((u["package"], u["version"]))
    assert per, p
    for dd, ups in per.items():
        assert sorted(ups) == [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], (dd, ups)
    assert len({(u["package"], u["version"]) for u in p["upgrades"]}) == 3
    p = expect(plan2(d(), 2), 201)["plan"]
    assert p["upgrades"] == []


def test_plan_requirements_on_an_upgraded_package(env):
    """After a deployment's upgrades are carried out together, every requirement of an upgraded package holds, and so does every requirement on an upgraded package."""
    reset(bigcfg(1, windows=list(range(7))))
    d = Day()
    for v in ("1.0.0", "2.0.0"):
        expect(relr("plain", "lib", v, d()), 201)
        expect(relr("plain", "tool", v, d(), [req("lib", None, "2.0.0")] if v == "1.0.0" else [req("lib", "2.0.0", None)]), 201)
    expect(relr("plain", "spare", "1.0.0", d()), 201)
    expect(relr("plain", "spare", "1.1.0", d(), [req("missing")]), 201)
    expect(adv("A", "plain", "lib", [rng(None, "2.0.0")], 50, 5, d()), 201)
    expect(adv("S", "plain", "spare", [rng(None, "1.1.0")], 50, 5, d()), 201)
    expect(scn("d000", [("plain", "lib", "1.0.0"), ("plain", "tool", "1.0.0"), ("plain", "spare", "1.0.0")], d()), 200)
    p = expect(plan2(d(), 1), 201)["plan"]
    assert p["upgrades"] == []         # lib alone would break tool's requirement; spare 1.1.0 requires a package that is not run
    p = expect(plan2(d(), 2), 201)["plan"]
    assert sorted((u["package"], u["version"]) for u in p["upgrades"]) == [("lib", "2.0.0"), ("tool", "2.0.0")]


# ------------------------------------------------------------------ model walk with requirements, history and bundles

PK3 = [("wren", "api"), ("wren", "worker"), ("wren", "libz"), ("plain", "app"), ("plain", "lib"), ("heron", "x"), ("heron", "y")]
POOL3 = {
    "plain": ["1.0.0", "1.1.0", "2.0.0"],
    "wren": ["1.0.0", "1.0.0+b", "1.1.0", "1.2.0", "2.0.0"],
    "heron": ["1.0", "1.0.0", "1.1", "2.0"],
}


def classes(eco):
    out = []
    for v in vers.sort_versions(eco, POOL3[eco]):
        if not out or not vers.same(eco, v, out[-1]):
            out.append(v)
    return out


def check_plan3(p, day, slots, W, running, win, frozen, openx):
    """rules 3 and 4 (stage 3). running: dep -> {(eco,pkg): text}; openx: [(dep, (eco,pkg), ranges)]"""
    ups = p["upgrades"]
    assert p["day"] == day and p["slots"] == slots
    per, seen = {}, set()
    for u in ups:
        assert set(u) == {"deployment_id", "ecosystem", "package", "version"}, u
        k = (u["deployment_id"], u["ecosystem"], u["package"])
        assert k not in seen, k
        seen.add(k)
        d = u["deployment_id"]
        assert day % 7 in win[d] and d not in frozen, u
        per.setdefault(d, {})[(u["ecosystem"], u["package"])] = u["version"]
    for d, up in per.items():
        assert model3.valid_set(W, running[d], up), "rule 3 violated for %s: %s" % (d, up)
    flat = [(d, k[0], k[1], v) for d, up in per.items() for k, v in up.items()]
    used = model3.slots_of(flat)
    assert used <= slots, "%d slots used of %d" % (used, slots)
    if used < slots:
        names = sorted(running)
        for d in names:
            if day % 7 not in win[d] or d in frozen:
                continue
            mine = per.get(d, {})
            for S in model3.candidate_sets(W, running[d], set(mine)):
                both = dict(mine); both.update(S)
                if not model3.valid_set(W, running[d], both):
                    continue
                closes = any(dd == d and k in S and not vers.inside(k[0], S[k], ranges) for dd, k, ranges in openx)
                if not closes:
                    continue
                total = model3.slots_of(flat + [(d, k[0], k[1], v) for k, v in S.items()])
                assert total > slots, "plan used %d of %d slots though %s could still be upgraded together: %s" % (used, slots, d, S)
    return used


def test_random_walk_requirements_history_bundles(env):
    """Rules 3 and 4 with requirements, via, as_of and the full set of earlier features stay consistent through arbitrary requests."""
    for seed in (3, 5):
        run_walk3(seed)


def run_walk3(seed):
    rnd = random.Random(seed)
    N = 4
    reset(bigcfg(N))
    names = ["d%03d" % i for i in range(N)]
    W = World()
    crit0 = {d: 1 + i % 5 for i, d in enumerate(names)}
    crit, win = dict(crit0), {d: list(range(7)) for d in names}
    advs, opened, freezes = {}, {}, {d: [] for d in names}
    running = {d: {} for d in names}
    last_scan = {d: None for d in names}
    hist = {}
    day, nadv = 0, 0

    def snap():
        return {"day": day, "running": {d: dict(v) for d, v in running.items()}, "opened": dict(opened),
                "crit": dict(crit), "win": {d: list(w) for d, w in win.items()}, "last": dict(last_scan)}
    initial = {"day": 0, "running": {d: {} for d in names}, "opened": {}, "crit": dict(crit0),
               "win": {d: list(range(7)) for d in names}, "last": {d: None for d in names}}

    def at(D):
        best = initial
        for k in sorted(hist):
            if k <= D:
                best = hist[k]
        return best

    def refresh():
        for d in names:
            for a, ad in advs.items():
                k = (ad["ecosystem"], ad["package"])
                v = running[d].get(k)
                holds = v is not None and vers.inside(k[0], v, ad["ranges"])
                if holds and (d, a) not in opened:
                    opened[(d, a)] = day
                if not holds:
                    opened.pop((d, a), None)

    def expo_list(s, D):
        out, risk, over, expl = [], 0, 0, 0
        for (d, a) in sorted(s["opened"]):
            ad = advs[a]
            k = (ad["ecosystem"], ad["package"])
            fb = s["opened"][(d, a)] + fixby_off(ad["severity"])
            ed = ad["exploited_day"] if ad["exploited_day"] is not None and ad["exploited_day"] <= D else None
            via = model3.via_of(W, s["running"][d])[k]
            e = {"deployment_id": d, "advisory_id": a, "ecosystem": k[0], "package": k[1], "version": s["running"][d][k], "via": via,
                 "opened_day": s["opened"][(d, a)], "fix_by": fb, "exploited": ed is not None, "overdue": D > fb}
            out.append(e)
            over += e["overdue"]; expl += e["exploited"]
            risk += weight(s["crit"][d], ad["severity"], ed, fb, D)
        return out, {"day": D, "open_exposures": len(out), "overdue": over, "exploited_open": expl, "risk": risk}

    def verify_now(tag):
        ee, es = expo_list(snap(), day)
        assert all_expos() == ee, tag
        assert summ() == es, tag

    def verify_past(D, tag):
        s = at(D)
        ee, es = expo_list(s, D)
        assert all_expos(as_of=D) == ee, (tag, "as_of", D)
        assert expect(summ_as(D), 200) == es, (tag, "as_of", D)
        dd = rnd.choice(names)
        want = {"deployment_id": dd, "team_id": "t1", "criticality": s["crit"][dd], "windows": s["win"][dd],
                "packages": [{"ecosystem": k[0], "package": k[1], "version": v} for k, v in sorted(s["running"][dd].items())],
                "last_scan_day": s["last"][dd]}
        assert expect(dep_as(dd, D), 200)["deployment"] == want, (tag, "dep as_of", D)

    def new_requires(k):
        others = [o for o in PK3 if o[0] == k[0] and o != k]
        out = []
        for o in rnd.sample(others, min(len(others), rnd.choice([0, 0, 1, 2]))):
            cl = classes(k[0])
            c = rnd.random()
            if c < .25:
                r = (None, None)
            elif c < .5:
                r = (None, rnd.choice(cl[1:]))
            elif c < .75:
                r = (rnd.choice(cl[:-1]), None)
            else:
                i, j = sorted(rnd.sample(range(len(cl)), 2)); r = (cl[i], cl[j])
            out.append((o[1], {"introduced": r[0], "fixed": r[1]}))
        return out

    def add_release(k, v, d_):
        rq = new_requires(k)
        j = expect(relr(k[0], k[1], v, d_, [req(p, r["introduced"], r["fixed"]) for p, r in rq]), 201)
        assert j["release"]["requires"] == [req(p, r["introduced"], r["fixed"]) for p, r in rq]
        W.releases.setdefault(k, {})[v] = rq

    def released(k, v):
        return model3.find_release(W.texts(k), k[0], v) is not None

    for k in PK3:
        for v in rnd.sample(POOL3[k[0]], 3):
            if not released(k, v):
                add_release(k, v, 0)
    for step in range(70):
        prev = day
        day += rnd.choice([0, 0, 1, 2, 3])
        x = rnd.random()
        if x < 0.10:
            k = rnd.choice(PK3); v = rnd.choice(POOL3[k[0]])
            if released(k, v):
                expect(relr(k[0], k[1], v, day, []), 409, "already_released"); day = prev
            else:
                add_release(k, v, day)
        elif x < 0.24:
            nadv += 1
            a = "A%02d" % nadv
            k = rnd.choice(PK3)
            cl = classes(k[0])
            i, j = sorted(rnd.sample(range(len(cl)), 2))
            ranges = [rng(cl[i], cl[j])] if rnd.random() < .8 else [rng(None, None)]
            sev = rnd.choice([0, 20, 40, 70, 90, 100])
            expect(adv(a, k[0], k[1], ranges, sev, 10, day), 201)
            advs[a] = {"ecosystem": k[0], "package": k[1], "ranges": ranges, "severity": sev, "exploited_day": None}
        elif x < 0.29:
            c = [a for a in advs if advs[a]["exploited_day"] is None]
            if c:
                a = rnd.choice(c); expect(rawcall("POST", "/advisories/%s/exploited" % a, FEED, {"day": day}), 200); advs[a]["exploited_day"] = day
            else:
                day = prev
        elif x < 0.34:
            k = rnd.choice([k for k in PK3 if W.texts(k)]); v = rnd.choice(W.texts(k))
            if W.is_yanked(k[0], k[1], v):
                expect(yank(k[0], k[1], v, day), 409, "already_yanked"); day = prev
            else:
                expect(yank(k[0], k[1], v, day), 200); W.yanked.add((k[0], k[1], v))
        elif x < 0.40:
            d = rnd.choice(names); frm = day + rnd.randint(0, 5); until = frm + rnd.randint(0, 2)
            expect(freeze(d, frm, until, day), 201); freezes[d].append((frm, until))
        elif x < 0.66:
            d = rnd.choice(names)
            chosen = {}
            for k in rnd.sample(PK3, rnd.randint(0, 5)):
                if W.texts(k):
                    v = rnd.choice(W.texts(k))
                    chosen[k] = rnd.choice([w for w in POOL3[k[0]] if vers.same(k[0], v, w)])
            expect(scn(d, [(k[0], k[1], v) for k, v in chosen.items()], day), 200)
            running[d] = chosen; last_scan[d] = day
        elif x < 0.72:
            d = rnd.choice(names)
            f = {}
            if rnd.random() < .6:
                f["criticality"] = rnd.randint(1, 5)
            if rnd.random() < .6 or not f:
                f["windows"] = sorted(rnd.sample(range(7), rnd.randint(1, 7)))
            expect(rawcall("POST", "/deployments/%s/changes" % d, OPS, dict(f, day=day)), 200)
            crit[d] = f.get("criticality", crit[d]); win[d] = f.get("windows", win[d])
        else:
            slots = rnd.choice([0, 1, 2, 3, 4, 6, 12])
            while True:
                r = plan2(day, slots)
                if r[0] == 201:
                    break
                day += 1
            p = r[1]["plan"]
            refresh()
            frozen = {d for d in names if any(a <= day <= b for a, b in freezes[d])}
            openx = [(d, (advs[a]["ecosystem"], advs[a]["package"]), advs[a]["ranges"]) for (d, a) in sorted(opened)]
            check_plan3(p, day, slots, W, running, win, frozen, openx)
            per = {}
            for u in p["upgrades"]:
                per.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
            for d, ups in per.items():
                running[d] = {**running[d], **ups}
                expect(scn(d, [(k[0], k[1], v) for k, v in sorted(running[d].items())], day), 200)
                last_scan[d] = day
        refresh()
        hist[day] = snap()
        verify_now("seed %d step %d" % (seed, step))
        if step % 9 == 8:
            for D in rnd.sample(range(0, day + 1), min(3, day + 1)):
                verify_past(D, "seed %d step %d" % (seed, step))
    for D in range(0, day + 1):
        verify_past(D, "seed %d final" % seed)


# ------------------------------------------------------------------ taking over a stage-2 export; history survives export, import and restart

def build_stage2_service():
    tmp = tempfile.mkdtemp(prefix="exam-s2-")
    raw = subprocess.run(["git", "-C", S2_REPO, "archive", S2_COMMIT, "stage-2"], capture_output=True)
    assert raw.returncode == 0, raw.stderr
    with tarfile.open(fileobj=io.BytesIO(raw.stdout)) as t:
        t.extractall(tmp)
    return Server(os.path.join(tmp, "stage-2"))


class S2:
    def __init__(self, url):
        self.c = httpx.Client(base_url=url, timeout=30, trust_env=False)

    def call(self, m, path, tok=None, body=None, key=None):
        h = {}
        if tok:
            h["Authorization"] = "Bearer " + tok
        if key:
            h["Idempotency-Key"] = key
        r = self.c.request(m, path, headers=h, content=None if body is None else json.dumps(body))
        return r.status_code, (r.json() if r.content else None)


def test_import_of_a_stage_2_export(env):
    """POST /_test/import also accepts a document exported by the stage-2 service. Its releases require nothing, every package keeps its ecosystem, the quarter continues, a response completed before the export is repeated exactly, and as_of must also be at least the highest day the document records."""
    s2srv = build_stage2_service()
    try:
        c = S2(s2srv.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        sent = {}

        def go(name, m, path, tok=None, body=None, key=None):
            r = c.call(m, path, tok, body, key or name)
            sent[name] = ((m, path, tok, body, key or name), r)
            return r
        assert go("r1", "POST", "/releases", FEED, {"package": "libz", "ecosystem": "heron", "version": "1.0", "day": 0})[0] == 201
        assert go("r2", "POST", "/releases", FEED, {"package": "libz", "ecosystem": "heron", "version": "2.0", "day": 0})[0] == 201
        assert go("r3", "POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})[0] == 201
        assert go("a1", "POST", "/advisories", FEED, {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [rng(None, "2.0")], "severity": 95, "likelihood": 5, "day": 1})[0] == 201
        assert go("s1", "POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]})[0] == 200
        assert go("e1", "POST", "/advisories/A1/exploited", FEED, {"day": 3})[0] == 200
        assert go("y1", "POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 4})[0] == 200
        assert go("f1", "POST", "/freezes", OPS, {"deployment_id": "d1", "from": 6, "until": 6, "day": 5})[0] == 201
        assert go("p1", "POST", "/plans", OPS, {"day": 7, "slots": 3})[0] == 201
        ref = go("ref", "POST", "/deployments/d1/scans", SCAN, {"day": 8, "packages": [{"package": "none", "version": "1.0.0"}]})
        assert ref[0] == 409
        sum_ = c.call("GET", "/summary", OPS)[1]
        exp_ = c.call("GET", "/exposures?limit=500", OPS)[1]["exposures"]
        d1 = c.call("GET", "/deployments/d1", OPS)[1]["deployment"]
        doc = httpx.get(s2srv.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s2srv.close()
    H = 7
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc)[0] == 204
    assert rawcall("GET", "/summary", OPS)[1] == sum_
    es = all_expos()
    assert [{k: v for k, v in e.items() if k != "via"} for e in es] == exp_
    assert all(e["via"] == [e["package"]] for e in es) and len(es) == 1         # nothing requires anything
    assert dep2("d1") == d1
    for name, ((m, path, tok, body, key), resp) in sent.items():
        again = rawcall(m, path, tok, body, key=key)
        assert again == resp, (name, again, resp)
    assert "requires" not in sent["r1"][1][1]["release"]            # replayed exactly as the stage-2 service sent it
    # as_of is at least the highest day the document records
    for bad in range(0, H):
        expect(rawcall("GET", "/exposures?as_of=%d" % bad, OPS), 422, "validation_failed")
        expect(summ_as(bad), 422, "validation_failed")
        expect(dep_as("d1", bad), 422, "validation_failed")
    assert ex(as_of=H)["exposures"] == es and expect(summ_as(H), 200) == sum_
    assert expect(dep_as("d1", H), 200)["deployment"] == dep2("d1")
    # the quarter continues, and history from here on is kept
    expect(rel("heron", "libz", "2.5", 9), 201)
    expect(scn("d1", [("heron", "libz", "2.5")], 10), 200)
    assert ex(as_of=H)["exposures"] == es and ex(as_of=9)["exposures"] == es
    assert ex(as_of=10)["exposures"] == []
    expect(rawcall("GET", "/exposures?as_of=6", OPS), 422, "validation_failed")
    expect(rawcall("GET", "/exposures?as_of=11", OPS), 422, "validation_failed")


def answers(highest):
    out = {}
    for D in range(0, highest + 1):
        out[D] = (all_expos(as_of=D), expect(summ_as(D), 200), expect(dep_as("d1", D), 200), expect(dep_as("d2", D), 200))
    return out


def story_for_history():
    d = Day()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        expect(relr("wren", "libz", v, d()), 201)
    expect(relr("wren", "api", "1.0.0", d(), [req("libz", None, "1.1.0")]), 201)
    expect(relr("wren", "api", "2.0.0", d(), [req("libz", "1.1.0", None)]), 201)
    expect(adv("A1", "wren", "libz", [rng(None, "1.1.0")], 95, 5, d()), 201)
    expect(adv("A2", "wren", "api", [rng(None, "2.0.0")], 45, 5, d()), 201)
    expect(scn("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")], d()), 200)
    expect(scn("d2", [("wren", "libz", "1.0.0")], d()), 200)
    expect(rawcall("POST", "/deployments/d1/changes", OPS, {"day": d(), "criticality": 2}), 200)
    expect(rawcall("POST", "/advisories/A1/exploited", FEED, {"day": d()}), 200)
    expect(plan2(d(), 3), 201)
    expect(scn("d1", [("wren", "libz", "1.1.0"), ("wren", "api", "2.0.0")], d()), 200)
    expect(scn("d2", [("wren", "libz", "1.1.0")], d(5)), 200)
    expect(rel("plain", "bump", "1.0.0", d(30)), 201)
    return d.d


def test_history_survives_export_import(env):
    """After an import, the service behaves as the exporting one would have (including reading the past)."""
    top = story_for_history()
    before = answers(top)
    s, doc = rawcall("GET", "/_test/export")
    assert s == 200
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc)[0] == 204
    assert answers(top) == before
    assert expect(rawcall("GET", "/summary", OPS), 200) == before[top][1]


def test_history_survives_restart(env):
    """State survives a restart of the container, including one that gives the process no chance to shut down: every response stays true, as_of included."""
    top = story_for_history()
    before = answers(top)
    env.kill9(); env.start()
    assert answers(top) == before
    expect(rawcall("GET", "/exposures?as_of=%d" % (top + 1), OPS), 422, "validation_failed")


def test_plan_large_bundle_is_found(env):
    """A plan's upgrades take fewer than slots slots only when no set of upgrades of one deployment, which rule 3 allows to be added to the plan together, would close an open exposure (a library and six clients take seven slots, among many releases)."""
    reset(bigcfg(1, windows=list(range(7))))
    d = Day()
    names = ["client%d" % i for i in range(6)]
    for v in ("1.0.0", "1.1.0"):
        expect(relr("plain", "lib", v, d()), 201)
    for c in names:
        expect(relr("plain", c, "1.0.0", d(), [req("lib", None, "1.1.0")]), 201)
    for v in ("2.0.0", "3.0.0"):
        expect(relr("plain", names[0], v, d(), [req("lib", "1.1.0", None)]), 201)
    for c in names[1:-1]:
        for m in range(15):
            expect(relr("plain", c, "2.%d.0" % m, d(), [req("lib", "1.1.0", None)]), 201)
    expect(relr("plain", names[-1], "2.0.0", d(), [req("lib", "1.1.0", None), req(names[0], "2.0.0", "3.0.0")]), 201)
    expect(adv("A", "plain", "lib", [rng(None, "1.1.0")], 80, 5, d()), 201)
    expect(scn("d000", [("plain", p, "1.0.0") for p in ["lib"] + names], d()), 200)
    assert len(all_expos()) == 1
    p = expect(plan2(d(), 7), 201)["plan"]
    got = {u["package"]: u["version"] for u in p["upgrades"]}
    assert len(p["upgrades"]) == 7 and set(got) == set(names) | {"lib"}, p
    assert got["lib"] == "1.1.0" and got[names[0]] == "2.0.0" and got[names[-1]] == "2.0.0"


def test_as_of_with_huge_days(env):
    """as_of: a day, an integer from 0 to the highest accepted day (days are exact integers of any size)."""
    for big in (10 ** 31, 10 ** 40 + 7):
        expect(rel("plain", "libz", "1.%d.0" % (len(str(big))), big), 201)
        assert expect(rawcall("GET", "/summary", OPS), 200)["day"] == big
        assert expect(summ_as(big), 200)["day"] == big
        assert expect(rawcall("GET", "/exposures?as_of=%d" % big, OPS), 200) == {"exposures": [], "has_more": False}
        assert expect(dep_as("d1", big), 200)["deployment"]["deployment_id"] == "d1"
        expect(summ_as(big + 1), 422, "validation_failed")
        assert expect(summ_as(big - 1), 200)["day"] == big - 1


def test_plan_twenty_clients_bundle_in_time(env):
    """Rule 4 (a library, a helper and twenty clients whose releases constrain each other: a legal bundle takes 21 slots) and "Per-request timeout 1 s"."""
    reset(bigcfg(1, windows=list(range(7))))
    d = Day()
    OLD, FIX = "1.0.0", "1.1.0"
    clients = ["cl%02d" % i for i in range(18)]
    for v in (OLD, FIX):
        expect(relr("plain", "lib", v, d()), 201)
    expect(relr("plain", "helper", OLD, d()), 201)
    for p in ["api"] + clients + ["worker"]:
        expect(relr("plain", p, OLD, d(), [req("lib", None, FIX)]), 201)
    for v in ("2.0.0", "3.0.0"):
        expect(relr("plain", "api", v, d(), [req("lib", FIX, None)]), 201)
    helper_choices = [(None, "2.0.0"), ("1.0.0", None), ("1.0.0", "2.0.0")]
    for p in clients:
        for m, (i, f) in enumerate(helper_choices[:2]):
            expect(relr("plain", p, "2.%d.0" % m, d(), [req("lib", FIX, None), req("helper", i, f)]), 201)
    for m, (i, f) in enumerate(helper_choices):
        expect(relr("plain", "worker", "2.%d.0" % m, d(), [req("lib", FIX, None), req("api", "2.0.0", "3.0.0"), req("helper", i, f)]), 201)
    expect(adv("A", "plain", "lib", [rng(None, FIX)], 80, 5, d()), 201)
    run = ["lib", "api"] + clients + ["worker", "helper"]
    expect(scn("d000", [("plain", p, OLD) for p in run], d()), 200)
    assert len(all_expos()) == 1
    slots = len(run) - 1
    r, t = helpers.timed("POST", "/plans", OPS, {"day": d(), "slots": slots})
    assert t < 1.0, "plan took %.2fs" % t
    p = expect(r, 201)["plan"]
    got = {u["package"]: u["version"] for u in p["upgrades"]}
    assert len(p["upgrades"]) == slots and set(got) == (set(run) - {"helper"}), (len(p["upgrades"]), got)
    assert got["lib"] == FIX
