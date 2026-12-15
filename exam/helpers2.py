"""Stage 2 helpers: raw calls that keep the "ecosystem" key."""
import uuid
from conftest import CFG, T1, T2, FEED, SCAN, OPS
import helpers
from helpers import rawcall, expect, par, bigcfg, reset, rng, AUTO
import vers

ECOS = ["plain", "wren", "heron", "crane"]


def rel(eco, pkg, ver, day=0, tok=FEED, key=AUTO):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return rawcall("POST", "/releases", tok, b, key=key)


def adv(aid, eco, pkg, ranges, sev=50, lik=100, day=0, tok=FEED, key=AUTO):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return rawcall("POST", "/advisories", tok, b, key=key)


def scn(dep, pkgs, day, tok=SCAN, key=AUTO):
    """pkgs: list of (eco, pkg, ver); eco None = omit"""
    ent = []
    for e, p, v in pkgs:
        d = {"package": p, "version": v}
        if e is not None:
            d["ecosystem"] = e
        ent.append(d)
    return rawcall("POST", "/deployments/%s/scans" % dep, tok, {"day": day, "packages": ent}, key=key)


def plan2(day, slots, tok=OPS, key=AUTO):
    return rawcall("POST", "/plans", tok, {"day": day, "slots": slots}, key=key)


def yank(eco, pkg, ver, day, tok=FEED, key=AUTO):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return rawcall("POST", "/yanks", tok, b, key=key)


def freeze(dep, frm, until, day, tok=OPS, key=AUTO):
    return rawcall("POST", "/freezes", tok, {"deployment_id": dep, "from": frm, "until": until, "day": day}, key=key)


def expos(tok=OPS, **params):
    q = "&".join("%s=%s" % (k, v) for k, v in params.items())
    return rawcall("GET", "/exposures" + ("?" + q if q else ""), tok)


def all_expos(tok=OPS, **params):
    out, after = [], None
    while True:
        p = dict(params, limit=500)
        if after:
            p["after"] = after
        j = expect(expos(tok, **p), 200)
        out += j["exposures"]
        if not j["has_more"]:
            return out
        after = "%s/%s" % (j["exposures"][-1]["deployment_id"], j["exposures"][-1]["advisory_id"])


def dep2(d, tok=OPS):
    return expect(rawcall("GET", "/deployments/" + d, tok), 200)["deployment"]


def summ():
    return expect(rawcall("GET", "/summary", OPS), 200)


def keyset(es):
    return sorted((e["deployment_id"], e["advisory_id"]) for e in es)


class Day:
    """monotone day counter so tests never go stale"""
    def __init__(self, d=0):
        self.d = d

    def __call__(self, step=1):
        self.d += step
        return self.d


def order_check(eco, groups, pkg, d, dep="d3"):
    """groups: ascending list of lists of equivalent version texts. Releases everything, then checks the order
    through boundary advisories: advisory i is exposed to v iff v >= groups[i][0]."""
    flat = [v for g in groups for v in g]
    for g in groups:
        expect(rel(eco, pkg, g[0], d()), 201)
    for i, g in enumerate(groups):
        expect(adv("%s-%s-%d" % (eco, pkg, i), eco, pkg, [rng(g[0], None)], 10, 1, d()), 201)
    for j, g in enumerate(groups):
        for v in g:
            expect(scn(dep, [(eco, pkg, v)], d()), 200)
            got = sorted(e["advisory_id"] for e in all_expos(deployment_id=dep))
            want = sorted("%s-%s-%d" % (eco, pkg, i) for i in range(j + 1))
            assert got == want, (eco, v, got, want)
    expect(scn(dep, [], d()), 200)
