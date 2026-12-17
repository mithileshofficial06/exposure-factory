import json, uuid, random, time
from concurrent.futures import ThreadPoolExecutor
import httpx
from conftest import CFG, T1, T2, FEED, SCAN, OPS

C = None
AUTO = object()
NORMALIZE = True   # stage-1 regression tests ignore '"ecosystem": "plain"' (stage 2 adds it to every record)


STRIP4 = True      # stage-1..3 tests ignore stage-4 additions: null amended_day, withdrawn_day, accepted_until
STRIP3 = True      # stage-1/2 regression tests ignore stage-3 additions: "via" on exposures and an empty "requires"


def _strip_plain(x):
    if isinstance(x, dict):
        return {k: _strip_plain(v) for k, v in x.items() if not (k == "ecosystem" and v == "plain")}
    if isinstance(x, list):
        return [_strip_plain(v) for v in x]
    return x


def _strip4(x):
    if isinstance(x, dict):
        return {k: _strip4(v) for k, v in x.items() if not (k in ("amended_day", "withdrawn_day", "accepted_until") and v is None)}
    if isinstance(x, list):
        return [_strip4(v) for v in x]
    return x


def _strip3(x):
    if isinstance(x, dict):
        return {k: _strip3(v) for k, v in x.items() if k != "via" and not (k == "requires" and v == [])}
    if isinstance(x, list):
        return [_strip3(v) for v in x]
    return x


def rawcall(method, path, tok=None, body=None, key=AUTO, raw=None, headers=None):
    global NORMALIZE
    old, NORMALIZE = NORMALIZE, False
    try:
        return call(method, path, tok, body, key, raw, headers)
    finally:
        NORMALIZE = old


def bind(url):
    global C
    if C is None or str(C.base_url).rstrip("/") != url.rstrip("/"):
        C = httpx.Client(base_url=url, timeout=30, trust_env=False,
                         limits=httpx.Limits(max_connections=120, max_keepalive_connections=120))


def call(method, path, tok=None, body=None, key=AUTO, raw=None, headers=None):
    h = {}
    if tok:
        h["Authorization"] = "Bearer " + tok
    if key is AUTO:
        key = uuid.uuid4().hex if (method == "POST" and not path.startswith("/_test")) else None
    if key is not None:
        h["Idempotency-Key"] = key
    content = None
    if raw is not None:
        content = raw
    elif body is not None:
        content = json.dumps(body)
    if content is not None:
        h["Content-Type"] = "application/json"
    if headers:
        h.update(headers)
    r = C.request(method, path, headers=h, content=content)
    try:
        j = r.json()
    except Exception:
        j = None
    if not path.startswith("/_test") and j is not None:
        if NORMALIZE:
            j = _strip_plain(j)
        if STRIP3:
            j = _strip3(j)
        if STRIP4:
            j = _strip4(j)
    call.last_elapsed = r.elapsed.total_seconds()
    return r.status_code, j


def timed(method, path, tok=None, body=None, **kw):
    t = time.time()
    r = call(method, path, tok, body, **kw)
    return r, time.time() - t


def reset(cfg=CFG):
    s, j = call("POST", "/_test/reset", body=cfg)
    assert s == 204, (s, j)


def expect(r, status, code=None):
    s, j = r
    assert s == status, "expected %s got %s %s" % (status, s, j)
    if code is not None:
        assert isinstance(j, dict) and isinstance(j.get("error"), dict), j
        assert j["error"].get("code") == code, j
        assert isinstance(j["error"].get("message"), str), j
    return j


def release(pkg, ver, day=0, tok=FEED, **kw):
    return call("POST", "/releases", tok, {"package": pkg, "version": ver, "day": day}, **kw)


def advisory(aid, pkg, ranges, sev=50, lik=100, day=0, tok=FEED, **kw):
    return call("POST", "/advisories", tok, {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                              "severity": sev, "likelihood": lik, "day": day}, **kw)


def exploited(aid, day, tok=FEED, **kw):
    return call("POST", "/advisories/%s/exploited" % aid, tok, {"day": day}, **kw)


def scan(dep, pkgs, day, tok=SCAN, **kw):
    return call("POST", "/deployments/%s/scans" % dep, tok,
                {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}, **kw)


def change(dep, day, tok=OPS, **fields):
    b = {"day": day}
    b.update(fields)
    return call("POST", "/deployments/%s/changes" % dep, tok, b)


def plan(day, slots, tok=OPS, **kw):
    return call("POST", "/plans", tok, {"day": day, "slots": slots}, **kw)


def rng(i=None, f=None):
    return {"introduced": i, "fixed": f}


def summary():
    return expect(call("GET", "/summary", OPS), 200)


def exposures(tok=OPS, **params):
    q = "&".join("%s=%s" % (k, v) for k, v in params.items())
    return call("GET", "/exposures" + ("?" + q if q else ""), tok)


def all_exposures(tok=OPS, limit=500, **params):
    out, after = [], None
    while True:
        p = dict(params, limit=limit)
        if after:
            p["after"] = after
        j = expect(exposures(tok, **p), 200)
        out += j["exposures"]
        if not j["has_more"]:
            return out
        last = j["exposures"][-1]
        after = "%s/%s" % (last["deployment_id"], last["advisory_id"])


def dep(d, tok=OPS):
    return expect(call("GET", "/deployments/" + d, tok), 200)["deployment"]


def bump(day):
    """advance the highest accepted day without touching anything else"""
    expect(release("bump-%d-%s" % (day, uuid.uuid4().hex[:6]), "1.0.0", day), 201)


def par(fn, items, n=50):
    with ThreadPoolExecutor(n) as ex:
        return list(ex.map(fn, items))


def bigcfg(n, windows=None, teams=1):
    ts = [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(1, teams + 1)]
    deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (1 + i % teams), "criticality": 1 + i % 5,
             "windows": list(windows if windows is not None else range(7))} for i in range(n)]
    return {"teams": ts, "deployments": deps, "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}


def vt(v):
    return tuple(int(x) for x in v.split("."))


def inside(v, ranges):
    t = vt(v)
    for r in ranges:
        if (r["introduced"] is None or t >= vt(r["introduced"])) and (r["fixed"] is None or t < vt(r["fixed"])):
            return True
    return False


def fixby_off(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


def weight(crit, sev, expl_day, fix_by, d):
    w = crit * sev
    if expl_day is not None and expl_day <= d:
        w *= 10
    if d > fix_by:
        w *= 5
    return w


def issue_token(kind, team, token, day, tok=OPS):
    """kind: team|feed|scanner.  The job text leaves the exact selector spelling open, so try the
    plausible spellings; a 422 changes nothing, so retrying is safe. Returns (status, json, body)."""
    base = {"team_id": team, "token": token, "day": day}
    sels = {"team": [{"role": True}, {"role": "team"}, {"role": team}, {}],
            "feed": [{"feed": True}, {"role": "feed"}, {"feed": team}],
            "scanner": [{"scanner": True}, {"role": "scanner"}, {"scanner": team}]}[kind]
    last = None
    for s in sels:
        b = dict(base, **s)
        st, j = call("POST", "/tokens", tok, b)
        if st != 422:
            return st, j, b
        last = (st, j, b)
    return last
