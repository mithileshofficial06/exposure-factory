import copy, uuid
import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS
from helpers import *


def test_health(env):
    """GET /health returns 200 once the service is ready."""
    assert call("GET", "/health")[0] == 200


def test_reset_valid_and_invalid_leave_state(env):
    """An invalid body is 422 validation_failed and changes nothing. (and 204 on valid)"""
    expect(release("libz", "1.0.0", 3), 201)
    bad = []

    def mut(f):
        c = copy.deepcopy(CFG); f(c); bad.append(c)
    mut(lambda c: c["teams"].append({"team_id": "t1", "token": "zzz"}))
    mut(lambda c: c["teams"].append({"team_id": "t9", "token": T1}))
    mut(lambda c: c["deployments"].append({"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]}))
    mut(lambda c: c["deployments"].append({"deployment_id": "dx", "team_id": "nope", "criticality": 1, "windows": [0]}))
    mut(lambda c: c["teams"][0].update(token=""))
    mut(lambda c: c["teams"][0].update(team_id=""))
    for v in (0, 6, "3", True, 3.5, None):
        mut(lambda c, v=v: c["deployments"][0].update(criticality=v))
    for w in ([], [7], [-1], [1, 1], ["1"], "0", [True], None):
        mut(lambda c, w=w: c["deployments"][0].update(windows=w))
    mut(lambda c: c.update(extra=1))
    mut(lambda c: c["teams"][0].update(extra=1))
    mut(lambda c: c["deployments"][0].update(extra=1))
    for k in ("feed_token", "scanner_token", "ops_token", "teams", "deployments"):
        mut(lambda c, k=k: c.pop(k))
    mut(lambda c: c.update(feed_token=""))
    mut(lambda c: c.update(ops_token=5))
    mut(lambda c: c.update(teams={}))
    mut(lambda c: c["deployments"][0].pop("windows"))
    mut(lambda c: c["deployments"][0].pop("team_id"))
    for c in bad:
        expect(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    expect(call("POST", "/_test/reset", raw="{nope"), 422, "validation_failed")
    expect(call("POST", "/_test/reset", body=[]), 422, "validation_failed")
    expect(release("libz", "1.0.0", 3), 409, "already_released")  # state and tokens unchanged
    assert summary()["day"] == 3


def test_reset_clears_everything(env):
    """After a reset the highest accepted day is 0 and there are no releases, advisories, scans or plans."""
    expect(release("libz", "1.0.0", 5), 201)
    expect(advisory("A1", "libz", [rng("1.0.0", "2.0.0")], 50, 10, 6), 201)
    expect(scan("d1", [("libz", "1.0.0")], 7), 200)
    expect(plan(7, 5), 201)
    st, _, _ = issue_token("feed", "t1", "newfeed", 8)
    assert st == 200
    reset()
    assert summary() == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    expect(release("libz", "1.0.0", 0), 201)
    expect(call("GET", "/advisories/A1", OPS), 404, "not_found")
    d = dep("d1")
    assert d["packages"] == [] and d["last_scan_day"] is None
    expect(plan(7, 5), 201)
    assert all_exposures() == []
    expect(release("x", "1.0.0", 7, tok=FEED), 201)  # configured feed token works again


def test_error_shape_and_unknown_fields(env):
    """Errors are {"error": {"code","message"}}; a request body, or an object inside it, with a field that is not named for it is 422."""
    expect(release("libz", "1.0.0", 0), 201)
    expect(advisory("A0", "libz", [rng()], 1, 1, 0), 201)
    cases = [
        ("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 0, "x": 1}),
        ("POST", "/advisories", FEED, {"advisory_id": "Ax", "package": "a", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 0, "x": 1}),
        ("POST", "/advisories", FEED, {"advisory_id": "Ax", "package": "a", "ranges": [{"introduced": None, "fixed": None, "x": 1}], "severity": 1, "likelihood": 1, "day": 0}),
        ("POST", "/advisories/A0/exploited", FEED, {"day": 1, "x": 1}),
        ("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [], "x": 1}),
        ("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}),
        ("POST", "/deployments/d1/changes", OPS, {"day": 1, "criticality": 2, "x": 1}),
        ("POST", "/plans", OPS, {"day": 1, "slots": 1, "x": 1}),
    ]
    for m, p, t, b in cases:
        expect(call(m, p, t, b), 422, "validation_failed")
    # malformed / not an object / empty
    for raw in ("{", "[]", "null", "", "5", '"x"'):
        expect(call("POST", "/releases", FEED, raw=raw), 422, "validation_failed")
        expect(call("POST", "/plans", OPS, raw=raw), 422, "validation_failed")
    assert summary()["day"] == 0


@pytest.mark.parametrize("bad", [-1, "1", 1.5, True, None, [], {}])
def test_day_must_be_nonneg_integer(env, bad):
    """Every request that changes state carries day, an integer 0 or more."""
    expect(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": bad}), 422, "validation_failed")
    expect(call("POST", "/plans", OPS, {"day": bad, "slots": 1}), 422, "validation_failed")
    expect(call("POST", "/deployments/d1/scans", SCAN, {"day": bad, "packages": []}), 422, "validation_failed")
    expect(call("POST", "/deployments/d1/changes", OPS, {"day": bad, "criticality": 2}), 422, "validation_failed")
    expect(call("POST", "/advisories/A9/exploited", FEED, {"day": bad}), 404, "not_found")  # path id checked first
    assert summary()["day"] == 0


def test_day_missing_and_huge(env):
    """day is an integer 0 or more; the service takes the day from the request ... all arithmetic is exact."""
    expect(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0"}), 422, "validation_failed")
    expect(release("a", "1.0.0", 0), 201)
    big = 10 ** 12
    expect(release("a", "1.1.0", big), 201)
    assert summary()["day"] == big
    expect(release("a", "1.2.0", big - 1), 409, "stale_time")


# ---------------------------------------------------------------- auth

def test_auth_401(env):
    """A missing or unknown token is 401 unauthenticated."""
    for t in (None, "wrong", "", FEED + "x"):
        expect(call("GET", "/summary", t), 401, "unauthenticated")
        expect(call("POST", "/releases", t, {"package": "a", "version": "1.0.0", "day": 0}), 401, "unauthenticated")
        expect(call("GET", "/deployments/d1", t), 401, "unauthenticated")
        expect(call("GET", "/exposures", t), 401, "unauthenticated")
    # token is checked before the body, the path ids and the role
    expect(call("POST", "/releases", "wrong", raw="{"), 401, "unauthenticated")
    expect(call("POST", "/deployments/nope/scans", "wrong", {}), 401, "unauthenticated")
    expect(call("GET", "/deployments/nope", None), 401, "unauthenticated")


def test_role_matrix_403(env):
    """A token that is known but not allowed to make the call is 403 forbidden. (role table)"""
    expect(release("libz", "1.0.0", 0), 201)
    expect(advisory("A1", "libz", [rng()], 1, 1, 0), 201)
    toks = {"feed": FEED, "scan": SCAN, "team": T1, "ops": OPS}
    eps = [
        ("POST", "/releases", {"package": "q", "version": "1.0.0", "day": 1}, {"feed"}),
        ("POST", "/advisories", {"advisory_id": "Q", "package": "q", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": 1}, {"feed"}),
        ("POST", "/advisories/A1/exploited", {"day": 1}, {"feed"}),
        ("POST", "/deployments/d1/scans", {"day": 1, "packages": []}, {"scan"}),
        ("POST", "/deployments/d1/changes", {"day": 1, "criticality": 2}, {"ops"}),
        ("POST", "/tokens", {"team_id": "t1", "token": "qq", "day": 1, "role": True}, {"ops"}),
        ("POST", "/plans", {"day": 1, "slots": 1}, {"ops"}),
        ("GET", "/deployments/d1", None, {"team", "ops"}),
        ("GET", "/advisories/A1", None, {"ops"}),
        ("GET", "/exposures", None, {"team", "ops"}),
        ("GET", "/summary", None, {"ops"}),
    ]
    for m, p, b, allowed in eps:
        for name, t in toks.items():
            if name in allowed:
                continue
            # role is checked before the body: an invalid body must still give 403
            r = call(m, p, t, {"zzz": 1} if m == "POST" else None)
            expect(r, 403, "forbidden")
    # nothing changed
    assert summary()["day"] == 0


def test_team_scoping_404(env):
    """Another team's deployment is 404 not_found to a team, not 403."""
    assert dep("d1", T1)["deployment_id"] == "d1"
    expect(call("GET", "/deployments/d3", T1), 404, "not_found")
    expect(call("GET", "/deployments/zzz", T1), 404, "not_found")
    expect(call("GET", "/deployments/zzz", OPS), 404, "not_found")
    expect(call("GET", "/advisories/nope", OPS), 404, "not_found")
    assert dep("d3", T2)["team_id"] == "t2"


def test_check_order(env):
    """A request is checked in this order: the token, what the caller may do, the ids in the path, the body, a repeated key, stale_time, then the state."""
    # role before path ids
    expect(call("POST", "/deployments/nope/scans", T1, {"day": 0, "packages": []}), 403, "forbidden")
    # path ids before body
    expect(call("POST", "/deployments/nope/scans", SCAN, {"bogus": 1}), 404, "not_found")
    expect(call("POST", "/advisories/nope/exploited", FEED, {"bogus": 1}), 404, "not_found")
    expect(call("POST", "/deployments/nope/changes", OPS, {"bogus": 1}), 404, "not_found")
    # body before stale_time
    expect(release("a", "1.0.0", 40), 201)
    expect(call("POST", "/releases", FEED, {"package": "a", "version": "1.x", "day": 1}), 422, "validation_failed")
    # stale_time before state (unknown release, duplicate release); a scan may lag up to 14 days (stage 4)
    expect(scan("d1", [("nolib", "1.0.0")], 2), 409, "stale_time")
    expect(release("a", "1.0.0", 2), 409, "stale_time")
    expect(scan("d1", [("nolib", "1.0.0")], 40), 409, "unknown_release")
    expect(release("a", "1.0.0", 40), 409, "already_released")


# ---------------------------------------------------------------- days

def test_stale_time_rules(env):
    """A request whose day is lower than the highest day the service has accepted is refused with 409 stale_time, changing nothing."""
    expect(release("a", "1.0.0", 40), 201)
    expect(release("a", "1.1.0", 39), 409, "stale_time")
    expect(release("a", "1.1.0", 40), 201)  # equal is not lower
    expect(release("a", "1.2.0", 0), 409, "stale_time")
    expect(advisory("A1", "a", [rng()], 1, 1, 3), 409, "stale_time")
    expect(call("GET", "/advisories/A1", OPS), 404, "not_found")
    expect(plan(4, 1), 409, "stale_time")
    expect(change("d1", 4, criticality=5), 409, "stale_time")
    assert dep("d1")["criticality"] == 3
    expect(scan("d1", [("a", "1.0.0")], 4), 409, "stale_time")
    assert dep("d1")["packages"] == []


def test_highest_day_rises_only_on_success(env):
    """The highest accepted day rises only with a 200 or 201 response."""
    expect(release("a", "1.0.0", 5), 201)
    expect(release("a", "1.0.0", 50), 409, "already_released")
    assert summary()["day"] == 5
    expect(call("POST", "/releases", FEED, {"package": "a", "version": "bad", "day": 60}), 422, "validation_failed")
    expect(scan("d1", [("zz", "1.0.0")], 70), 409, "unknown_release")
    expect(call("POST", "/deployments/nope/scans", SCAN, {"day": 80, "packages": []}), 404, "not_found")
    expect(call("POST", "/plans", FEED, {"day": 90, "slots": 1}), 403, "forbidden")
    assert summary()["day"] == 5
    expect(release("a", "1.1.0", 6), 201)  # not stale: nothing above raised the day
    expect(exploited("nope", 7), 404, "not_found")
    expect(plan(8, 0), 201)
    assert summary()["day"] == 8
    expect(release("b", "1.0.0", 7), 409, "stale_time")
    expect(advisory("A1", "a", [rng()], 1, 1, 9), 201)
    assert summary()["day"] == 9
    expect(exploited("A1", 10), 200)
    assert summary()["day"] == 10
    expect(exploited("A1", 20), 409, "already_exploited")
    assert summary()["day"] == 10
    expect(change("d1", 11, criticality=4), 200)
    assert summary()["day"] == 11


def test_summary_fresh_shape(env):
    """GET /summary (ops) returns {"day","open_exposures","overdue","exploited_open","risk"}."""
    assert summary() == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


# ---------------------------------------------------------------- versions, names, ranges

GOOD_VERSIONS = ["0.0.0", "1.2.3", "999999999.999999999.999999999", "10.20.30", "0.10.0"]
BAD_VERSIONS = ["01.0.0", "1.00.0", "1.0.00", "1.0", "1", "1.0.0.0", "1.0.0-beta", "v1.0.0", "1000000000.0.0",
                "1.1000000000.0", "1.0.1000000000", "a.b.c", "", " 1.0.0", "1.0.0 ", "-1.0.0", "1.-1.0", "+1.0.0",
                "1..0", ".1.0", "1.0.", "1.0.0\n", "٣.0.0", "1.0.0+build", "1,0,0", 1, 1.0, None, True, ["1.0.0"]]


def test_release_versions_strict(env):
    """A version is MAJOR.MINOR.PATCH: three non-negative integers of at most 9 digits each, no leading zero, nothing else. Any other text is 422."""
    for i, v in enumerate(GOOD_VERSIONS):
        expect(release("vp", v, 0), 201)
    for v in BAD_VERSIONS:
        expect(call("POST", "/releases", FEED, {"package": "vq", "version": v, "day": 0}), 422, "validation_failed")
    expect(call("GET", "/deployments/d1", OPS), 200)
    # none of the bad ones was recorded
    expect(scan("d1", [("vq", "1.0.0")], 0), 409, "unknown_release")


def test_versions_in_other_places(env):
    """Any other text where a version is expected is 422 validation_failed (scan versions, range bounds)."""
    expect(release("libz", "1.0.0", 0), 201)
    for v in ("1.0", "01.0.0", 5, None, ""):
        expect(call("POST", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "libz", "version": v}]}), 422, "validation_failed")
    for v in ("1.0", "01.0.0", 5, "x", ""):
        expect(advisory("A1", "libz", [rng(v, None)], 1, 1), 422, "validation_failed")
        expect(advisory("A1", "libz", [rng(None, v)], 1, 1), 422, "validation_failed")
    expect(call("GET", "/advisories/A1", OPS), 404, "not_found")


def test_numeric_version_compare(env):
    """Versions compare component by component, as numbers: 1.10.0 is newer than 1.9.0."""
    for v in ("1.9.0", "1.10.0", "1.2.0", "2.0.0", "0.99.0"):
        expect(release("p", v, 0), 201)
    expect(advisory("A1", "p", [rng("1.2.0", "1.10.0")], 50, 1), 201)
    for v, exposed in (("1.9.0", True), ("1.10.0", False), ("1.2.0", True), ("0.99.0", False), ("2.0.0", False)):
        expect(scan("d1", [("p", v)], 1), 200)
        assert (len(all_exposures()) == 1) == exposed, v
    expect(scan("d1", [("p", "1.9.0")], 2), 200)
    expect(scan("d1", [("p", "1.10.0")], 3), 200)
    assert all_exposures() == []


def test_range_semantics(env):
    """A version v is inside [range] when introduced is null or v >= introduced, and fixed is null or v < fixed."""
    for v in ("0.5.0", "1.0.0", "1.4.9", "1.5.0", "2.0.0", "3.0.0"):
        expect(release("p", v, 0), 201)
    expect(advisory("Aint", "p", [rng("1.0.0", "1.5.0")], 50, 1), 201)
    expect(advisory("Anull_i", "p", [rng(None, "1.0.0")], 50, 1), 201)
    expect(advisory("Anull_f", "p", [rng("2.0.0", None)], 50, 1), 201)
    expect(advisory("Aboth", "p", [rng(None, None)], 50, 1), 201)
    expect(advisory("Amulti", "p", [rng("0.5.0", "1.0.0"), rng("3.0.0", None)], 50, 1), 201)

    def ids(v, day):
        expect(scan("d1", [("p", v)], day), 200)
        return sorted(e["advisory_id"] for e in all_exposures())
    assert ids("0.5.0", 1) == ["Aboth", "Amulti", "Anull_i"]
    assert ids("1.0.0", 2) == ["Aboth", "Aint"]
    assert ids("1.4.9", 3) == ["Aboth", "Aint"]
    assert ids("1.5.0", 4) == ["Aboth"]
    assert ids("2.0.0", 5) == ["Aboth", "Anull_f"]
    assert ids("3.0.0", 6) == ["Aboth", "Amulti", "Anull_f"]


def test_range_validation(env):
    """When both are versions, introduced is older than fixed. ranges holds 1 to 10 ranges."""
    ok = lambda i, r: advisory(i, "libz", r, 1, 1)
    expect(ok("B1", [rng("1.0.0", "1.0.0")]), 422, "validation_failed")
    expect(ok("B2", [rng("2.0.0", "1.0.0")]), 422, "validation_failed")
    expect(ok("B3", [rng("1.10.0", "1.9.0")]), 422, "validation_failed")
    expect(ok("B4", []), 422, "validation_failed")
    expect(ok("B5", [rng("1.0.%d" % i, "2.0.0") for i in range(11)]), 422, "validation_failed")
    expect(ok("B6", "x"), 422, "validation_failed")
    expect(ok("B7", [None]), 422, "validation_failed")
    expect(ok("B8", [[]]), 422, "validation_failed")
    expect(ok("G1", [rng("1.0.%d" % i, "2.0.0") for i in range(10)]), 201)
    expect(ok("G2", [rng(None, None)]), 201)
    expect(ok("G3", [rng("0.0.0", "0.0.1")]), 201)
    for i in ("B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8"):
        expect(call("GET", "/advisories/" + i, OPS), 404, "not_found")


def test_names_and_ids(env):
    """A package name matches ^[a-z0-9][a-z0-9-]{0,63}$. Ids match ^[A-Za-z0-9_.:-]{1,64}$."""
    for p in ("a", "0", "a-b", "9" + "z" * 63, "a" + "-" * 63):
        expect(release(p, "1.0.0", 0), 201)
    for p in ("", "A", "-a", "a_b", "a.b", "a b", "z" * 65, "é", "a\n", 5, None):
        expect(call("POST", "/releases", FEED, {"package": p, "version": "1.0.0", "day": 0}), 422, "validation_failed")
    for i in ("A", "a.b:c_d-e", "x" * 64, "0"):
        expect(advisory(i, "libz", [rng()], 1, 1), 201)
    for i in ("", "a b", "x" * 65, "a/b", "a\n", "é", 1, None):
        expect(advisory(i, "libz", [rng()], 1, 1), 422, "validation_failed")
    expect(advisory("okid", "Bad", [rng()], 1, 1), 422, "validation_failed")
    expect(advisory("okid2", "x" * 65, [rng()], 1, 1), 422, "validation_failed")


@pytest.mark.parametrize("field,good,bad", [
    ("severity", [0, 1, 100], [-1, 101, "5", 5.5, True, None]),
    ("likelihood", [0, 1000], [-1, 1001, "5", 5.5, False, None]),
])
def test_advisory_numeric_ranges(env, field, good, bad):
    """severity is an integer from 0 to 100 and likelihood an integer from 0 to 1,000."""
    for i, g in enumerate(good):
        b = {"advisory_id": "G%d" % i, "package": "libz", "ranges": [rng()], "severity": 10, "likelihood": 10, "day": 0}
        b[field] = g
        expect(call("POST", "/advisories", FEED, b), 201)
    for i, g in enumerate(bad):
        b = {"advisory_id": "X%d" % i, "package": "libz", "ranges": [rng()], "severity": 10, "likelihood": 10, "day": 0}
        b[field] = g
        expect(call("POST", "/advisories", FEED, b), 422, "validation_failed")
    b = {"advisory_id": "M1", "package": "libz", "ranges": [rng()], "severity": 10, "likelihood": 10, "day": 0}
    b.pop(field)
    expect(call("POST", "/advisories", FEED, b), 422, "validation_failed")


# ---------------------------------------------------------------- releases and advisories

def test_releases(env):
    """A package exists once it has a release. Releasing a package and version that are already released is 409 already_released."""
    j = expect(release("libz", "1.2.0", 0), 201)
    assert j == {"release": {"package": "libz", "version": "1.2.0", "day": 0}}
    expect(release("libz", "1.2.0", 0), 409, "already_released")
    expect(release("libz", "1.2.0", 4), 409, "already_released")
    expect(release("libz", "1.3.0", 4), 201)
    expect(release("libq", "1.2.0", 4), 201)


def test_advisories_and_exploited(env):
    """POST /advisories ... 201 with {advisory}; known id 409 already_exists; /exploited 200, 409 already_exploited; GET /advisories/{id} (ops)."""
    r = [rng("1.0.0", "1.2.0")]
    j = expect(advisory("A1", "libz", r, 75, 120, 3), 201)  # package need not have a release
    exp = {"advisory_id": "A1", "package": "libz", "ranges": r, "severity": 75, "likelihood": 120,
           "published_day": 3, "exploited_day": None}
    assert j == {"advisory": exp}
    expect(advisory("A1", "libz", r, 75, 120, 3), 409, "already_exists")
    expect(advisory("A1", "other", [rng()], 1, 1, 4), 409, "already_exists")
    assert expect(call("GET", "/advisories/A1", OPS), 200) == {"advisory": exp}
    j = expect(exploited("A1", 9), 200)
    assert j == {"advisory": dict(exp, exploited_day=9)}
    expect(exploited("A1", 10), 409, "already_exploited")
    assert expect(call("GET", "/advisories/A1", OPS), 200)["advisory"]["exploited_day"] == 9
    expect(exploited("A2", 11), 404, "not_found")
    expect(advisory("A3", "libz", r, 1, 1, 12), 201)
    expect(call("POST", "/advisories/A3/exploited", FEED, {}), 422, "validation_failed")
    expect(call("POST", "/advisories/A3/exploited", FEED, {"day": -1}), 422, "validation_failed")


# ---------------------------------------------------------------- scans and deployments

def test_scan_replaces_and_sorted(env):
    """The list replaces everything the deployment runs; an empty list means it runs nothing. packages is in package order; last_scan_day null before first scan."""
    d0 = dep("d1")
    assert d0 == {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": [], "last_scan_day": None}
    for p in ("zeta", "alpha", "a-b", "a1", "ab", "9x", "m"):
        expect(release(p, "1.0.0", 0), 201)
        expect(release(p, "1.10.0", 0), 201)
    j = expect(scan("d1", [("zeta", "1.0.0"), ("m", "1.10.0"), ("ab", "1.0.0"), ("a1", "1.0.0"), ("a-b", "1.0.0"), ("9x", "1.0.0"), ("alpha", "1.10.0")], 4), 200)
    want = [{"package": p, "version": v} for p, v in (("9x", "1.0.0"), ("a-b", "1.0.0"), ("a1", "1.0.0"), ("ab", "1.0.0"), ("alpha", "1.10.0"), ("m", "1.10.0"), ("zeta", "1.0.0"))]
    assert j == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": want, "last_scan_day": 4}}
    assert dep("d1", T1) == j["deployment"]
    expect(scan("d1", [("m", "1.0.0")], 5), 200)
    assert dep("d1")["packages"] == [{"package": "m", "version": "1.0.0"}] and dep("d1")["last_scan_day"] == 5
    expect(scan("d1", [], 6), 200)
    assert dep("d1")["packages"] == [] and dep("d1")["last_scan_day"] == 6
    assert dep("d2")["last_scan_day"] is None


def test_scan_refusals_change_nothing(env):
    """A package listed twice is 422 validation_failed. A package and version that have not been released is 409 unknown_release."""
    expect(release("a", "1.0.0", 0), 201)
    expect(release("b", "1.0.0", 0), 201)
    expect(scan("d1", [("a", "1.0.0")], 1), 200)
    expect(scan("d1", [("a", "1.0.0"), ("a", "1.0.0")], 2), 422, "validation_failed")
    expect(scan("d1", [("a", "1.0.0"), ("a", "1.1.0")], 2), 422, "validation_failed")
    expect(scan("d1", [("b", "1.0.0"), ("b", "9.9.9")], 2), 422, "validation_failed")
    expect(scan("d1", [("b", "1.0.0"), ("a", "9.9.9")], 2), 409, "unknown_release")
    expect(scan("d1", [("nope", "1.0.0")], 2), 409, "unknown_release")
    d = dep("d1")
    assert d["packages"] == [{"package": "a", "version": "1.0.0"}] and d["last_scan_day"] == 1
    expect(call("POST", "/deployments/d1/scans", SCAN, {"day": 2}), 422, "validation_failed")
    expect(call("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": "x"}), 422, "validation_failed")
    expect(call("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"package": "a"}]}), 422, "validation_failed")
    expect(call("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"package": "A", "version": "1.0.0"}]}), 422, "validation_failed")
    assert dep("d1")["last_scan_day"] == 1


def test_scan_max_packages(env):
    """30 packages per deployment."""
    pk = ["p%02d" % i for i in range(30)]
    for p in pk:
        expect(release(p, "1.0.0", 0), 201)
    expect(scan("d1", [(p, "1.0.0") for p in pk], 1), 200)
    assert [x["package"] for x in dep("d1")["packages"]] == sorted(pk)


def test_changes(env):
    """A change carries day and at least one of criticality and windows, each as in §4. From the change's day on, the deployment has the new values."""
    j = expect(change("d1", 20, criticality=5, windows=[1, 4]), 200)
    assert j == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [1, 4], "packages": [], "last_scan_day": None}}
    expect(change("d1", 21, criticality=1), 200)
    assert dep("d1")["criticality"] == 1 and dep("d1")["windows"] == [1, 4]
    expect(change("d1", 22, windows=[6]), 200)
    assert dep("d1")["criticality"] == 1 and dep("d1")["windows"] == [6]
    for f in ({}, {"criticality": 0}, {"criticality": 6}, {"criticality": "3"}, {"criticality": True}, {"windows": []},
              {"windows": [7]}, {"windows": [1, 1]}, {"windows": [-1]}, {"windows": "0"}, {"criticality": 2, "windows": [2, 2]},
              {"criticality": 2, "extra": 1}, {"criticality": None}):
        expect(change("d1", 23, **f), 422, "validation_failed")
    assert dep("d1")["criticality"] == 1 and dep("d1")["windows"] == [6]
    expect(change("nope", 23, criticality=2), 404, "not_found")
    expect(change("d1", 5, criticality=2), 409, "stale_time")
    assert dep("d1", T1)["criticality"] == 1  # team sees the new values too
    assert dep("d3")["criticality"] == 4
