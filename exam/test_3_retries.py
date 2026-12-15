import threading, time
import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS
from helpers import *

SEVEN = ["release", "advisory", "exploited", "scan", "change", "token", "plan"]


def mk(kind, key, day=1):
    """a valid request of each of the seven kinds, with the given key (None = no header)"""
    if kind == "release":
        return ("POST", "/releases", FEED, {"package": "kx", "version": "1.0.0", "day": day})
    if kind == "advisory":
        return ("POST", "/advisories", FEED, {"advisory_id": "Kx", "package": "libz", "ranges": [rng()], "severity": 1, "likelihood": 1, "day": day})
    if kind == "exploited":
        return ("POST", "/advisories/AE/exploited", FEED, {"day": day})
    if kind == "scan":
        return ("POST", "/deployments/d1/scans", SCAN, {"day": day, "packages": []})
    if kind == "change":
        return ("POST", "/deployments/d1/changes", OPS, {"day": day, "criticality": 2})
    if kind == "plan":
        return ("POST", "/plans", OPS, {"day": day, "slots": 1})
    if kind == "token":
        return ("POST", "/tokens", OPS, None)


def send(kind, key, day=1):
    m, p, t, b = mk(kind, key, day)
    if kind == "token":
        st, j, _ = issue_token("feed", "t1", "tk-" + (key or "none") + str(day), day)
        return st, j
    return call(m, p, t, b, key=key)


def test_key_required_on_seven_posts(env):
    """These POSTs require an Idempotency-Key header of 1 to 200 characters; a missing or invalid one is 422 validation_failed."""
    expect(advisory("AE", "libz", [rng()], 1, 1, 0), 201)
    for kind in SEVEN:
        if kind == "token":
            for sel in ({"role": True}, {"role": "team"}, {"feed": True}):
                b = {"team_id": "t1", "token": "newtok-nokey", "day": 1}
                b.update(sel)
                st, j = call("POST", "/tokens", OPS, b, key=None)
                assert st == 422, (kind, st, j)
            continue
        expect(send(kind, None), 422, "validation_failed")
        expect(send(kind, ""), 422, "validation_failed")
        expect(send(kind, "k" * 201), 422, "validation_failed")
    assert summary()["day"] == 0
    # nothing happened above, so the same requests now succeed with a valid key
    for kind in ("release", "advisory", "scan", "change", "plan"):
        st, j = send(kind, "k" * 200, 1)
        assert st in (200, 201), (kind, st, j)
    expect(send("exploited", "a"), 200)


def test_replay_same_key_same_body(env):
    """Repeating a request with the same key and the same body returns the first response again, status and body, and changes nothing."""
    j1 = expect(release("libz", "1.0.0", 3, key="r1"), 201)
    expect(release("libz", "1.0.0", 3, key="r1"), 201)
    assert call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, key="r1") == (201, j1)
    expect(release("libz", "1.0.0", 3, key="r2"), 409, "already_released")
    a1 = call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng()], "severity": 5, "likelihood": 5, "day": 4}, key="a1")
    assert a1[0] == 201
    assert call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng()], "severity": 5, "likelihood": 5, "day": 4}, key="a1") == a1
    e1 = exploited("A1", 5, key="e1")
    assert e1[0] == 200
    assert exploited("A1", 5, key="e1") == e1
    s1 = scan("d1", [("libz", "1.0.0")], 6, key="s1")
    assert s1[0] == 200
    assert scan("d1", [("libz", "1.0.0")], 6, key="s1") == s1
    c1 = change("d1", 7, criticality=4)
    p1 = plan(8, 3, key="p1")
    assert p1[0] == 201
    assert plan(8, 3, key="p1") == p1
    assert summary()["day"] == 8
    # replays after other changes keep returning the first response, even for a request that would now differ
    expect(scan("d1", [], 9), 200)
    assert scan("d1", [("libz", "1.0.0")], 6, key="s1") == s1
    assert dep("d1")["packages"] == []
    t1 = issue_token("feed", "t1", "feed-new", 10)
    assert t1[0] == 200


def test_replay_of_refusals(env):
    """That includes a first response that was a refusal."""
    r = scan("d1", [("late", "1.0.0")], 1, key="s9")
    assert r[0] == 409 and r[1]["error"]["code"] == "unknown_release"
    expect(release("late", "1.0.0", 1), 201)
    assert scan("d1", [("late", "1.0.0")], 1, key="s9") == r      # still the refusal
    assert dep("d1")["packages"] == []
    expect(scan("d1", [("late", "1.0.0")], 1), 200)
    rv = release("late", "1.0.0", 2, key="dup")
    assert rv[0] == 409
    assert release("late", "1.0.0", 2, key="dup") == rv
    ru = plan(5, 1000000, key="bad")
    assert ru[0] == 422


def test_key_reuse_conflicts(env):
    """The same key with a different body or on a different path is 409 idempotency_key_reuse."""
    expect(release("a", "1.0.0", 0, key="K"), 201)
    expect(release("a", "1.1.0", 0, key="K"), 409, "idempotency_key_reuse")
    expect(release("b", "1.0.0", 0, key="K"), 409, "idempotency_key_reuse")
    expect(release("a", "1.0.0", 1, key="K"), 409, "idempotency_key_reuse")
    expect(advisory("X", "a", [rng()], 1, 1, 0, key="K"), 409, "idempotency_key_reuse")
    expect(call("POST", "/advisories/X/exploited", FEED, {"day": 0}, key="K"), 404, "not_found")
    expect(release("b", "1.0.0", 0), 201)  # the refused ones changed nothing
    expect(scan("d1", [], 0, key="S"), 200)
    expect(scan("d2", [], 0, key="S"), 409, "idempotency_key_reuse")
    assert dep("d2")["last_scan_day"] is None
    # refused-first key reused with another body
    expect(release("a", "1.0.0", 0, key="R"), 409, "already_released")
    expect(release("zz", "1.0.0", 0, key="R"), 409, "idempotency_key_reuse")


def test_keys_scoped_to_caller_and_checked_after_body(env):
    """Keys are scoped to the caller. A repeat is recognised after the body is validated; before stale_time."""
    expect(release("a", "1.0.0", 5, key="shared"), 201)
    expect(plan(5, 1, key="shared"), 201)                   # ops and feed are different callers
    expect(scan("d1", [], 5, key="shared"), 200)            # the scanner too
    # body validation comes before the repeated key
    expect(call("POST", "/releases", FEED, {"package": "a", "version": "bad", "day": 5}, key="shared"), 422, "validation_failed")
    # a repeat is recognised before stale_time
    expect(release("zz", "1.0.0", 20), 201)
    assert release("a", "1.0.0", 5, key="shared") [0] == 201
    assert plan(5, 1, key="shared")[0] == 201
    # but a new request with that stale day is refused
    expect(release("a", "2.0.0", 5), 409, "stale_time")
    # same key, same body, but different day => different body => reuse conflict (not stale)
    expect(release("a", "1.0.0", 4, key="shared"), 409, "idempotency_key_reuse")


def test_stale_refusal_replayed_and_not_stored_as_success(env):
    """A repeat ... so a retry of an earlier request still returns its response (including a stale_time refusal)."""
    expect(release("a", "1.0.0", 10), 201)
    r = release("a", "1.1.0", 5, key="st")
    assert r[0] == 409 and r[1]["error"]["code"] == "stale_time"
    assert release("a", "1.1.0", 5, key="st") == r


def test_keys_survive_token_change(env):
    """Keys are scoped to the caller, not to its token: a caller keeps its keys when it gets a new token."""
    first = release("libz", "1.0.0", 1, key="kk")
    assert first[0] == 201
    st, j, body = issue_token("feed", "t1", "feed-2", 2)
    assert st == 200, (st, j, body)
    expect(release("x", "1.0.0", 3), 401, "unauthenticated")  # old token unknown
    assert release("libz", "1.0.0", 1, tok="feed-2", key="kk") == first   # replay, even though stale now
    expect(release("libz", "1.0.0", 3, tok="feed-2"), 409, "already_released")
    expect(release("libz", "1.1.0", 3, tok="feed-2", key="kk"), 409, "idempotency_key_reuse")


# ---------------------------------------------------------------- tokens

def test_tokens_rotate(env):
    """From then on the caller's old token is unknown and the new one acts as that caller. The answer does not repeat the token."""
    st, j, b = issue_token("feed", "t1", "feed-2", 12)
    assert st == 200, (st, j, b)
    assert j == {"token": {"team_id": "t1", "day": 12}}
    expect(release("a", "1.0.0", 12), 401, "unauthenticated")
    expect(release("a", "1.0.0", 12, tok="feed-2"), 201)
    assert summary()["day"] == 12
    st, j, b = issue_token("scanner", "t1", "scan-2", 13)
    assert st == 200 and j == {"token": {"team_id": "t1", "day": 13}}
    expect(scan("d1", [], 13), 401, "unauthenticated")
    expect(scan("d1", [], 13, tok="scan-2"), 200)
    st, j, b = issue_token("team", "t1", "team-1b", 14)
    assert st == 200 and j == {"token": {"team_id": "t1", "day": 14}}
    expect(call("GET", "/deployments/d1", T1), 401, "unauthenticated")
    assert dep("d1", "team-1b")["deployment_id"] == "d1"
    expect(call("GET", "/deployments/d3", "team-1b"), 404, "not_found")
    assert dep("d3", T2)["team_id"] == "t2"                  # the other team is untouched


def test_tokens_taken_and_validation(env):
    """A token that any caller holds or has held is 409 token_taken. An unknown team is 404. Anything else is 422."""
    for t in (T1, T2, FEED, SCAN, OPS):
        st, j, b = issue_token("feed", "t1", t, 1)
        assert st == 409 and j["error"]["code"] == "token_taken", (t, st, j)
    st, j, b = issue_token("feed", "t1", "fresh", 1)
    assert st == 200
    st, j, b = issue_token("feed", "t1", FEED, 2)               # the old one, once held
    assert st == 409 and j["error"]["code"] == "token_taken"
    st, j, b = issue_token("scanner", "t2", "fresh", 2)         # now held by feed
    assert st == 409 and j["error"]["code"] == "token_taken"
    st, j, b = issue_token("feed", "nope", "zz", 2)
    assert st == 404 and j["error"]["code"] == "not_found"
    # refused requests change nothing: the old token still unknown only because of the one success
    expect(release("a", "1.0.0", 2, tok="fresh"), 201)
    # 422s
    good = {"team_id": "t1", "token": "zz1", "day": 3, "feed": True}
    st, j, b = issue_token("feed", "t1", "probe", 3)
    sel = {k: v for k, v in b.items() if k not in ("team_id", "token", "day")}
    base = {"team_id": "t1", "token": "zz2", "day": 4}
    base.update(sel)
    for name, f in (("no team", lambda x: x.pop("team_id")), ("no token", lambda x: x.pop("token")), ("no day", lambda x: x.pop("day")),
                    ("empty token", lambda x: x.update(token="")), ("int token", lambda x: x.update(token=5)),
                    ("extra", lambda x: x.update(bogus=1)), ("bad day", lambda x: x.update(day=-1)),
                    ("two selectors", lambda x: x.update(role=True, feed=True, scanner=True)),
                    ("two selectors b", lambda x: x.update(feed=True, scanner=True))):
        b2 = dict(base); f(b2)
        expect(call("POST", "/tokens", OPS, b2), 422, "validation_failed")
    expect(call("POST", "/tokens", OPS, dict(base, team_id=5)), 422, "validation_failed")
    assert summary()["day"] == 3
    # after all that, zz2 was never given: still unknown
    expect(call("GET", "/summary", "zz2"), 401, "unauthenticated")


# ---------------------------------------------------------------- concurrency

def test_concurrent_distinct_and_duplicates(env):
    """The following apply to all operations, including concurrent requests and retries."""
    res = par(lambda i: release("pk%02d" % (i % 25), "1.%d.0" % (i // 25), 0), range(50))
    assert all(s == 201 for s, _ in res), res
    res = par(lambda i: release("dup", "1.0.0", 0), range(40))
    assert sorted(s for s, _ in res) == [201] + [409] * 39
    res = par(lambda i: advisory("ADUP", "libz", [rng()], 5, 5, 0), range(30))
    assert sorted(s for s, _ in res) == [201] + [409] * 29
    res = par(lambda i: exploited("ADUP", 1), range(30))
    assert sorted(s for s, _ in res) == [200] + [409] * 29
    res = par(lambda i: plan(3, 5), range(30))
    assert sorted(s for s, _ in res) == [201] + [409] * 29
    assert all(j["error"]["code"] == "already_planned" for s, j in res if s == 409)


def test_concurrent_same_key(env):
    """Repeating a request with the same key and the same body returns the first response again, and changes nothing: no second release, advisory, scan, change or plan."""
    res = par(lambda i: release("same", "1.0.0", 2, key="one-key"), range(40))
    assert all(r == res[0] for r in res) and res[0][0] == 201, res[:3]
    expect(release("same", "1.0.0", 2), 409, "already_released")
    res = par(lambda i: plan(4, 2, key="plan-key"), range(40))
    assert all(r == res[0] for r in res) and res[0][0] == 201
    res = par(lambda i: plan(4, 2), range(5))
    assert all(s == 409 for s, _ in res)


def test_concurrent_day_is_max_of_accepted(env):
    """The highest accepted day rises only with a 200 or 201 response; no accepted request may be lower than one accepted before it."""
    days = [(i * 37) % 60 for i in range(100)]
    res = par(lambda p: (p[1], release("dd%03d" % p[0], "1.0.0", p[1])), list(enumerate(days)))
    ok = [d for d, (s, _) in res if s == 201]
    bad = [d for d, (s, j) in res if s != 201]
    assert all(r[0] in (201, 409) for _, r in res)
    assert all(j["error"]["code"] == "stale_time" for _, (s, j) in res if s == 409)
    assert summary()["day"] == max(ok)
    # a refused request was refused because something higher had already been accepted
    assert all(d < max(ok) for d in bad)


def test_concurrent_scans_atomic(env):
    """What a deployment runs is what its latest scan reported; reads never see a mix."""
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        for p in ("pa", "pb", "pc"):
            expect(release(p, v, 0), 201)
    lists = [[("pa", "1.0.0"), ("pb", "1.0.0"), ("pc", "1.0.0")], [("pa", "1.1.0"), ("pb", "1.1.0")], [("pa", "1.2.0"), ("pb", "1.2.0"), ("pc", "1.2.0")]]
    wanted = [[{"package": p, "version": v} for p, v in l] for l in lists]
    stop = threading.Event()
    seen = []

    def reader(_):
        while not stop.is_set():
            seen.append(call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"])

    def writer(i):
        return scan("d1", lists[i % 3], 1)[0]
    rt = [threading.Thread(target=reader, args=(i,)) for i in range(5)]
    [t.start() for t in rt]
    res = par(writer, range(60), 20)
    stop.set(); [t.join() for t in rt]
    assert all(s == 200 for s in res)
    assert all(p == [] or p in wanted for p in seen), [p for p in seen if p not in wanted + [[]]][:2]
    assert dep("d1")["packages"] in wanted
    # exposures agree with what runs
    last = dep("d1")["packages"]
    expect(advisory("AX", "pa", [rng("1.1.0", "1.2.0")], 50, 5, 1), 201)
    assert len(all_exposures()) == (1 if {"package": "pa", "version": "1.1.0"} in last else 0)


def test_50_in_flight_mixed_reads(env):
    """Concurrent requests: up to 50 in flight, each answered within 1 s."""
    expect(release("libz", "1.0.0", 0), 201)
    expect(advisory("A1", "libz", [rng()], 50, 5, 0), 201)
    expect(scan("d1", [("libz", "1.0.0")], 1), 200)

    def one(i):
        t = time.time()
        m = i % 4
        r = (call("GET", "/health") if m == 0 else call("GET", "/exposures", OPS) if m == 1 else
             call("GET", "/summary", OPS) if m == 2 else call("GET", "/deployments/d1", T1))
        return r[0], time.time() - t
    res = par(one, range(400), 50)
    assert all(s == 200 for s, _ in res)
    assert max(t for _, t in res) < 1.0, max(t for _, t in res)


# ---------------------------------------------------------------- transfer

def build_story():
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        expect(release("libz", v, 0), 201)
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 95, 5, 1, key="adv-key"), 201)
    expect(advisory("A2", "libz", [rng("1.0.0", "1.1.0")], 50, 5, 1), 201)
    expect(scan("d1", [("libz", "1.0.0")], 2, key="scan-key"), 200)
    expect(scan("d3", [("libz", "1.1.0")], 2), 200)
    expect(exploited("A2", 3), 200)
    expect(change("d2", 4, criticality=5, windows=[2, 5]), 200)
    st, j, b = issue_token("feed", "t1", "feed-b", 5)
    assert st == 200
    p = expect(plan(7, 4, tok=OPS, key="plan-key"), 201)
    return p


def snapshot(feed="feed-b"):
    return {"summary": summary(), "exp": all_exposures(), "d": [dep(d) for d in ("d1", "d2", "d3")],
            "a": [expect(call("GET", "/advisories/" + a, OPS), 200) for a in ("A1", "A2")]}


def test_export_import_roundtrip(env):
    """GET /_test/export returns a document from which POST /_test/import restores the service ... the service behaves as the exporting one would have."""
    p = build_story()
    before = snapshot()
    s, doc = call("GET", "/_test/export")
    assert s == 200 and doc is not None
    reset(CFG)
    assert summary()["day"] == 0
    # import into a different configuration: state is replaced
    reset(bigcfg(2))
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert snapshot() == before
    # tokens: the rotated one is valid, the old is not
    expect(release("x", "1.0.0", 8, tok="feed-b"), 201)
    expect(release("x", "1.0.0", 8), 401, "unauthenticated")
    # completed responses survive: idempotent replay and conflicts
    r = call("POST", "/plans", OPS, {"day": 7, "slots": 4}, key="plan-key")
    assert r == (201, p)
    expect(plan(7, 4), 409, "already_planned")
    expect(call("POST", "/advisories", FEED + "x", {}, key="adv-key"), 401, "unauthenticated")
    expect(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 95, 5, 1, tok="feed-b", key="adv-key"), 201)
    expect(advisory("A1", "libz", [rng()], 5, 5, 8, tok="feed-b"), 409, "already_exists")
    # highest accepted day is restored
    expect(release("y", "1.0.0", 7, tok="feed-b"), 409, "stale_time")
    # exposures keep their open days and fix_by across the import, then close normally
    expect(scan("d1", [("libz", "1.2.0")], 9), 200)
    assert all(e["deployment_id"] != "d1" for e in all_exposures())
    expect(scan("d1", [("libz", "1.0.0")], 10), 200)
    e = [e for e in all_exposures() if e["deployment_id"] == "d1" and e["advisory_id"] == "A1"][0]
    assert e["opened_day"] == 10 and e["fix_by"] == 17


def test_export_is_read_only_and_repeatable(env):
    """After an import, the service behaves as the exporting one would have."""
    build_story()
    s1, d1 = call("GET", "/_test/export")
    s2, d2 = call("GET", "/_test/export")
    assert (s1, s2) == (200, 200)
    before = snapshot()
    assert call("POST", "/_test/import", body=d1)[0] == 204
    assert snapshot() == before
    assert call("GET", "/_test/export")[0] == 200


def test_import_rejects_foreign_documents(env):
    """An import of a document the service did not produce is 422 validation_failed and changes nothing."""
    build_story()
    before = snapshot()
    for raw in ("{", "[]", "null", "5", '"x"', "{}", '{"foo": 1}', '{"teams": 5}', "[1,2,3]", '{"teams": [], "deployments": []}'):
        expect(call("POST", "/_test/import", raw=raw), 422, "validation_failed")
    expect(call("POST", "/_test/import", body=CFG), 422, "validation_failed")  # a reset body is not an export
    assert snapshot() == before
    expect(release("zz", "1.0.0", 8, tok="feed-b"), 201)
