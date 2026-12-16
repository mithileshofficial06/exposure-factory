import io, json, os, random, subprocess, tarfile, tempfile
import httpx
import pytest
import helpers
from conftest import CFG, T1, T2, FEED, SCAN, OPS, Server
from helpers import fixby_off, weight
from helpers2 import *
import vers
import model3
import model4
from model3 import World
from test_8_stage3 import relr, req, classes, POOL3, PK3, check_plan3, summ_as, dep_as

S3_COMMIT = os.environ.get("EXAM_S3_COMMIT", "60f49f9")
S3_REPO = os.environ.get("EXAM_S3_REPO", r"D:\Projects\2-In-Progress\exposure-factory")


@pytest.fixture(autouse=True)
def raw_stage4_views():
    """stage-4 tests see every field the service sends"""
    a, b = helpers.STRIP3, helpers.STRIP4
    helpers.STRIP3 = False
    helpers.STRIP4 = False
    yield
    helpers.STRIP3, helpers.STRIP4 = a, b


def amend(aid, day, ranges=None, severity=None, tok=FEED, key=AUTO, extra=None):
    b = {"day": day}
    if ranges is not None:
        b["ranges"] = ranges
    if severity is not None:
        b["severity"] = severity
    if extra:
        b.update(extra)
    return rawcall("POST", "/advisories/%s/amendments" % aid, tok, b, key=key)


def withdraw(aid, day, tok=FEED, key=AUTO):
    return rawcall("POST", "/advisories/%s/withdrawal" % aid, tok, {"day": day}, key=key)


def flag(aid, day, since=None, tok=FEED, key=AUTO):
    b = {"day": day}
    if since is not None:
        b["since"] = since
    return rawcall("POST", "/advisories/%s/exploited" % aid, tok, b, key=key)


def accept(dep, aid, until, day, tok=OPS, key=AUTO):
    return rawcall("POST", "/acceptances", tok, {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, key=key)


def ex4(as_of=None, known=None, tok=OPS, **kw):
    p = dict(kw)
    if as_of is not None:
        p["as_of"] = as_of
    if known is not None:
        p["known"] = known
    return all_expos(tok, **p)


def sm4(as_of=None, known=None):
    q = []
    if as_of is not None:
        q.append("as_of=%s" % as_of)
    if known is not None:
        q.append("known=%s" % known)
    return rawcall("GET", "/summary" + ("?" + "&".join(q) if q else ""), OPS)


def get_adv(aid):
    return expect(rawcall("GET", "/advisories/" + aid, OPS), 200)["advisory"]


def base_world(extra_versions=()):
    d = Day()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0") + tuple(extra_versions):
        expect(relr("plain", "libz", v, 0), 201)
    return d


# ------------------------------------------------------------------ amendments and withdrawals

def test_amendment_record_and_validation(env):
    """An amendment carries day and at least one of ranges and severity, each as in 7. The advisory record always carries amended_day and withdrawn_day."""
    base_world()
    r0 = [rng("1.0.0", "1.1.0")]
    j = expect(adv("A1", "plain", "libz", r0, 75, 120, 1), 201)
    assert j["advisory"]["amended_day"] is None and j["advisory"]["withdrawn_day"] is None
    r1 = [rng("1.0.0", "1.3.0")]
    j = expect(amend("A1", 4, ranges=r1, severity=85), 200)
    want = {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": r1, "severity": 85, "likelihood": 120,
            "published_day": 1, "exploited_day": None, "amended_day": 4, "withdrawn_day": None}
    assert j == {"advisory": want}
    assert get_adv("A1") == want
    j = expect(amend("A1", 6, severity=10), 200)["advisory"]
    assert j["ranges"] == r1 and j["severity"] == 10 and j["amended_day"] == 6
    r2 = [rng(None, "1.2.0"), rng("1.3.0", None)]
    j = expect(amend("A1", 6, ranges=r2), 200)["advisory"]
    assert j["ranges"] == r2 and j["severity"] == 10 and j["amended_day"] == 6
    # refusals change nothing
    for body in ({"day": 7}, {"day": 7, "ranges": []}, {"day": 7, "ranges": [rng("1.2.0", "1.0.0")]}, {"day": 7, "ranges": [rng("1.0.0", "1.0.0")]},
                 {"day": 7, "ranges": [rng("1.0", None)]}, {"day": 7, "ranges": [rng(None, None)] * 11}, {"day": 7, "severity": 101}, {"day": 7, "severity": -1},
                 {"day": 7, "severity": "5"}, {"day": 7, "severity": 5.5}, {"day": 7, "severity": True}, {"day": 7, "severity": None},
                 {"day": 7, "ranges": None}, {"day": 7, "severity": 5, "x": 1}, {"day": 7, "severity": 5, "likelihood": 5}, {"severity": 5},
                 {"day": -1, "severity": 5}, {"day": "7", "severity": 5}, {"day": 7, "ranges": [{"introduced": None, "fixed": None, "x": 1}]}):
        expect(rawcall("POST", "/advisories/A1/amendments", FEED, body), 422, "validation_failed")
    assert get_adv("A1")["ranges"] == r2 and get_adv("A1")["severity"] == 10
    expect(rawcall("POST", "/advisories/A1/amendments", FEED, raw="{"), 422, "validation_failed")
    # ranges and severity as given at the start: 0 and 100 are valid severities, ten ranges are valid
    expect(amend("A1", 8, severity=0), 200)
    expect(amend("A1", 8, severity=100), 200)
    expect(amend("A1", 8, ranges=[rng("1.0.%d" % i, "2.0.0") for i in range(10)]), 200)
    assert get_adv("A1")["amended_day"] == 8


def test_amendment_checks_and_idempotency(env):
    """Both take an Idempotency-Key as in 12. Checks: token, role, path ids, body, repeated key, stale_time, state."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 50, 5, 3), 201)
    expect(amend("A1", 4, severity=60, tok="nope"), 401, "unauthenticated")
    for t in (SCAN, T1, OPS):
        expect(amend("A1", 4, severity=60, tok=t), 403, "forbidden")
        expect(withdraw("A1", 4, tok=t), 403, "forbidden")
    expect(amend("nope", 4, severity=60), 404, "not_found")
    expect(withdraw("nope", 4), 404, "not_found")
    expect(rawcall("POST", "/advisories/nope/amendments", FEED, {"bogus": 1}), 404, "not_found")
    expect(amend("A1", 2, severity=60), 409, "stale_time")
    expect(withdraw("A1", 2), 409, "stale_time")
    expect(amend("A1", 4, severity=60, key=None), 422, "validation_failed")
    expect(withdraw("A1", 4, key=None), 422, "validation_failed")
    expect(amend("A1", 4, severity=60, key=""), 422, "validation_failed")
    expect(withdraw("A1", 4, key="k" * 201), 422, "validation_failed")
    expect(rawcall("POST", "/advisories/A1/withdrawal", FEED, {"day": 4, "x": 1}), 422, "validation_failed")
    expect(rawcall("POST", "/advisories/A1/withdrawal", FEED, {}), 422, "validation_failed")
    expect(rawcall("POST", "/advisories/A1/withdrawal", FEED, {"day": 4, "severity": 5}), 422, "validation_failed")
    assert get_adv("A1")["amended_day"] is None
    a1 = amend("A1", 5, severity=60, key="am")
    assert a1[0] == 200 and amend("A1", 5, severity=60, key="am") == a1
    expect(amend("A1", 5, severity=61, key="am"), 409, "idempotency_key_reuse")
    expect(withdraw("A1", 5, key="am"), 409, "idempotency_key_reuse")
    assert summary()["day"] == 5
    assert amend("A1", 5, severity=60, key="am") == a1            # replay is recognised before stale_time
    expect(release("zz", "1.0.0", 9), 201)
    assert amend("A1", 5, severity=60, key="am") == a1
    w1 = withdraw("A1", 10, key="wd")
    assert w1[0] == 200 and withdraw("A1", 10, key="wd") == w1
    assert w1[1]["advisory"]["withdrawn_day"] == 10 and w1[1]["advisory"]["amended_day"] == 5
    assert get_adv("A1")["withdrawn_day"] == 10
    # refused after withdrawal: the answer is stored and replayed too
    r = amend("A1", 11, severity=70, key="late")
    assert r[0] == 409 and r[1]["error"]["code"] == "withdrawn" and amend("A1", 11, severity=70, key="late") == r


def test_withdrawn_blocks_everything(env):
    """A withdrawal carries day only. Amending, withdrawing or flagging a withdrawn advisory is 409 withdrawn."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 50, 5, 1), 201)
    expect(adv("A2", "plain", "libz", [rng()], 50, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 2), 200)
    assert len(all_expos()) == 2
    j = expect(withdraw("A1", 5), 200)["advisory"]
    assert j["withdrawn_day"] == 5 and j["amended_day"] is None
    expect(amend("A1", 6, severity=5), 409, "withdrawn")
    expect(withdraw("A1", 6), 409, "withdrawn")
    expect(flag("A1", 6), 409, "withdrawn")
    expect(flag("A1", 6, since=3), 409, "withdrawn")
    expect(accept("d1", "A1", 20, 6), 409, "not_exposed")
    assert [e["advisory_id"] for e in all_expos()] == ["A2"]
    assert summ()["open_exposures"] == 1
    # a withdrawn advisory exposes nothing, now or later
    expect(scn("d1", [], 7), 200)
    expect(scn("d1", [("plain", "libz", "1.1.0")], 8), 200)
    assert [e["advisory_id"] for e in all_expos()] == ["A2"]
    expect(adv("A1", "plain", "libz", [rng()], 1, 1, 9), 409, "already_exists")
    assert get_adv("A1")["ranges"] == [rng()]
    # the past is as it was before the withdrawal
    assert sorted(e["advisory_id"] for e in ex4(as_of=4)) == ["A1", "A2"]
    assert sorted(e["advisory_id"] for e in ex4(as_of=5)) == ["A2"]
    # the check order: withdrawn is a state check, after stale_time and after the body
    expect(amend("A1", 3, severity=5), 409, "stale_time")
    expect(rawcall("POST", "/advisories/A1/amendments", FEED, {"day": 9}), 422, "validation_failed")


def test_amendment_changes_exposures_by_moment(env):
    """An advisory has, at a moment, the ranges and severity of its last amendment up to that moment. An exposure runs from the moment rule 2 starts to hold until the moment it stops; opened_day is the day of its first moment."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng("1.0.0", "1.1.0")], 95, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 2), 200)          # exposed from day 2
    expect(scn("d2", [("plain", "libz", "1.1.0")], 2), 200)          # not (1.1.0 is fixed)
    e = all_expos()
    assert [(x["deployment_id"], x["opened_day"], x["fix_by"]) for x in e] == [("d1", 2, 9)]
    expect(amend("A1", 5, ranges=[rng("1.0.0", "1.3.0")]), 200)       # d2 is now covered, from day 5
    e = {x["deployment_id"]: x for x in all_expos()}
    assert e["d1"]["opened_day"] == 2 and e["d2"]["opened_day"] == 5 and e["d2"]["fix_by"] == 12
    expect(amend("A1", 7, ranges=[rng("1.0.0", "1.0.5")]), 200)       # d2 no longer covered, d1 still
    assert [x["deployment_id"] for x in all_expos()] == ["d1"]
    expect(amend("A1", 9, ranges=[rng("1.0.0", "1.3.0")]), 200)       # d2 again: a new exposure
    e = {x["deployment_id"]: x for x in all_expos()}
    assert e["d1"]["opened_day"] == 2 and e["d2"]["opened_day"] == 9 and e["d2"]["fix_by"] == 16
    # the past, day by day
    assert [x["deployment_id"] for x in ex4(as_of=4)] == ["d1"]
    assert [(x["deployment_id"], x["opened_day"]) for x in ex4(as_of=5)] == [("d1", 2), ("d2", 5)]
    assert [x["deployment_id"] for x in ex4(as_of=6)] == ["d1", "d2"]
    assert [x["deployment_id"] for x in ex4(as_of=7)] == ["d1"]
    assert [x["deployment_id"] for x in ex4(as_of=8)] == ["d1"]
    assert [(x["deployment_id"], x["opened_day"]) for x in ex4(as_of=9)] == [("d1", 2), ("d2", 9)]
    # the amendment opens exposures even for a package that nobody scans afterwards
    expect(adv("A2", "plain", "libz", [rng("9.0.0", None)], 10, 5, 10), 201)
    assert len(all_expos()) == 2
    expect(amend("A2", 11, ranges=[rng(None, None)]), 200)
    assert sorted((x["advisory_id"], x["deployment_id"], x["opened_day"]) for x in all_expos() if x["advisory_id"] == "A2") == [("A2", "d1", 11), ("A2", "d2", 11)]


def test_severity_amendment_moves_fix_by(env):
    """Rule 5 becomes: an exposure's fix_by is its opened_day plus the days 9 gives for the advisory's severity on the day read."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 95, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 2), 200)
    assert all_expos()[0]["fix_by"] == 9
    expect(amend("A1", 10, severity=20), 200)             # day 10 is past the old fix-by of 9
    e = all_expos()[0]
    assert (e["opened_day"], e["fix_by"], e["overdue"]) == (2, 182, False)
    s = summ()
    assert s == {"day": 10, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 20}
    expect(amend("A1", 12, severity=95), 200)
    e = all_expos()[0]
    assert (e["fix_by"], e["overdue"]) == (9, True)
    assert summ()["risk"] == 3 * 95 * 5 and summ()["overdue"] == 1
    # each day read uses the severity of that day
    for as_of, fb, od in ((2, 9, False), (9, 9, False), (10, 182, False), (11, 182, False), (12, 9, True)):
        e = ex4(as_of=as_of)[0]
        assert (e["fix_by"], e["overdue"]) == (fb, od), (as_of, e)
    assert sm4(9).__getitem__(1)["risk"] == 3 * 95
    assert sm4(10)[1]["risk"] == 3 * 20 and sm4(12)[1]["risk"] == 3 * 95 * 5
    # a change of criticality does not move fix-by
    expect(rawcall("POST", "/deployments/d1/changes", OPS, {"day": 13, "criticality": 5}), 200)
    assert all_expos()[0]["fix_by"] == 9


# ------------------------------------------------------------------ exploits found late

def test_flag_with_since(env):
    """A flag may carry since: an integer from 0 to the flag's day. A since earlier than published_day is 409 before_publication. exploited_day becomes since."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 50, 5, 5), 201)
    expect(adv("A2", "plain", "libz", [rng()], 50, 5, 5), 201)
    expect(adv("A3", "plain", "libz", [rng()], 50, 5, 5), 201)
    for since in (-1, 31, "20", 20.5, True, None):
        b = {"day": 30, "since": since}
        expect(rawcall("POST", "/advisories/A1/exploited", FEED, b), 422, "validation_failed")
    expect(rawcall("POST", "/advisories/A1/exploited", FEED, {"day": 30, "since": 20, "x": 1}), 422, "validation_failed")
    expect(flag("A1", 30, since=4), 409, "before_publication")
    expect(flag("A1", 30, since=0), 409, "before_publication")
    assert get_adv("A1")["exploited_day"] is None and summary()["day"] == 5
    j = expect(flag("A1", 30, since=5), 200)["advisory"]            # since == published_day is allowed
    assert j["exploited_day"] == 5 and summary()["day"] == 30
    j = expect(flag("A2", 31, since=31), 200)["advisory"]
    assert j["exploited_day"] == 31
    j = expect(flag("A3", 32), 200)["advisory"]
    assert j["exploited_day"] == 32
    expect(flag("A1", 33, since=6), 409, "already_exploited")
    expect(flag("A3", 33), 409, "already_exploited")
    expect(flag("A1", 29, since=6), 409, "stale_time")
    expect(flag("nope", 33, since=6), 404, "not_found")
    # replay of a flag with since
    f = flag("A2", 31, since=31, key="fl")
    assert f[0] == 409                            # already flagged under another key
    expect(adv("A4", "plain", "libz", [rng()], 50, 5, 33), 201)
    f1 = flag("A4", 35, since=34, key="fk")
    assert f1[0] == 200 and flag("A4", 35, since=34, key="fk") == f1
    expect(flag("A4", 35, since=35, key="fk"), 409, "idempotency_key_reuse")


def test_late_flag_weights_by_since(env):
    """exploited is whether the advisory's exploited_day is at most as_of (as known now): a flag sent late applies from since."""
    base_world()
    expect(adv("A1", "plain", "libz", [rng()], 50, 5, 1), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], 2), 200)
    expect(rel("plain", "bump", "1.0.0", 10), 201)
    expect(flag("A1", 10, since=6), 200)
    for as_of, exp_ in ((5, False), (6, True), (7, True), (10, True)):
        e = ex4(as_of=as_of)[0]
        assert e["exploited"] is exp_, as_of
        assert sm4(as_of)[1]["risk"] == 3 * 50 * (10 if exp_ else 1), as_of
        assert sm4(as_of)[1]["exploited_open"] == (1 if exp_ else 0)
    # as it was known: before the flag was accepted, day 6 was not exploited
    assert ex4(as_of=6, known=9)[0]["exploited"] is False
    assert ex4(as_of=6, known=10)[0]["exploited"] is True
    assert sm4(6, 9)[1]["risk"] == 150 and sm4(6, 10)[1]["risk"] == 1500


# ------------------------------------------------------------------ late scans
