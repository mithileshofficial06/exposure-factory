import random
import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS
from helpers2 import *
from helpers import fixby_off, weight
import vers


# ------------------------------------------------------------------ plan checker (rules 3 and 4 with slots)

def cls(eco, ver, reps):
    for r in reps:
        if vers.same(eco, ver, r):
            return r
    reps.append(ver)
    return ver


def check_plan2(p, day, slots, running, windows, releases, yanked, frozen, openx):
    """running: dep -> {(eco,pkg): text}; releases: (eco,pkg) -> [text]; yanked: set of (eco,pkg,text) (any spelling);
    frozen: set of deps frozen on `day`; openx: list of (dep, eco, pkg, ranges) open exposures."""
    ups = p["upgrades"]
    assert p["day"] == day and p["slots"] == slots
    seen, used, reps = set(), set(), {}
    for u in ups:
        assert set(u) == {"deployment_id", "ecosystem", "package", "version"}, u
        eco, pkg, d, v = u["ecosystem"], u["package"], u["deployment_id"], u["version"]
        k = (d, eco, pkg)
        assert k not in seen, "two upgrades for %s" % (k,)
        seen.add(k)
        assert day % 7 in windows[d], "outside windows %s" % (u,)
        assert d not in frozen, "frozen %s" % (u,)
        cur = running[d].get((eco, pkg))
        assert cur is not None, "not run %s" % (u,)
        assert v in releases[(eco, pkg)], "not a release as released: %s" % (u,)
        assert vers.cmp(eco, v, cur) > 0, "not newer %s" % (u,)
        assert not any(y[:2] == (eco, pkg) and vers.same(eco, v, y[2]) for y in yanked), "yanked %s" % (u,)
        if eco == "plain":
            used.add(("plain", d, pkg, v))
        else:
            used.add((eco, pkg, cls(eco, v, reps.setdefault((eco, pkg), []))))
    assert len(used) <= slots, "%d slots used of %d" % (len(used), slots)
    if len(used) < slots:
        for d, eco, pkg, ranges in openx:
            if (d, eco, pkg) in seen or day % 7 not in windows[d] or d in frozen:
                continue
            cur = running[d][(eco, pkg)]
            closing = [v for v in releases[(eco, pkg)] if vers.cmp(eco, v, cur) > 0 and not vers.inside(eco, v, ranges)
                       and not any(y[:2] == (eco, pkg) and vers.same(eco, v, y[2]) for y in yanked)]
            assert not closing, "plan used %d of %d slots though %s %s %s could still be closed (%s)" % (len(used), slots, d, eco, pkg, closing)
    return len(used)


# ------------------------------------------------------------------ slots

def fleet(n=4, windows=None):
    reset(bigcfg(n, windows))


def test_one_slot_shared_across_deployments(env):
    """In a plan, the upgrades of one wren, heron or crane package to the same version take one slot together, on however many deployments."""
    for eco in ("wren", "heron", "crane"):
        fleet(4)
        d = Day()
        vs = {"wren": ["1.0.0", "2.0.0", "2.1.0"], "heron": ["1.0", "2.0", "2.1"], "crane": ["1.0", "2.0", "2.1"]}[eco]
        for v in vs:
            expect(rel(eco, "libz", v, d()), 201)
        expect(adv("A1", eco, "libz", [rng(None, vs[1])], 50, 5, d()), 201)
        for i in range(4):
            expect(scn("d%03d" % i, [(eco, "libz", vs[0])], d()), 200)
        assert len(all_expos()) == 4
        p = expect(plan2(d(), 1), 201)["plan"]
        ups = p["upgrades"]
        assert ups, eco
        assert len({u["version"] for u in ups}) == 1, (eco, ups)      # one slot: one version
        assert len({u["deployment_id"] for u in ups}) == len(ups)
        assert all(vers.cmp(eco, u["version"], vs[1]) >= 0 for u in ups)


def test_plain_upgrades_each_take_a_slot(env):
    """Each upgrade of a plain package takes a slot of its own."""
    fleet(4)
    d = Day()
    for v in ("1.0.0", "2.0.0"):
        expect(rel("plain", "libz", v, d()), 201)
    expect(adv("A1", "plain", "libz", [rng(None, "2.0.0")], 50, 5, d()), 201)
    for i in range(4):
        expect(scn("d%03d" % i, [("plain", "libz", "1.0.0")], d()), 200)
    for slots, day in ((0, 0), (1, 1), (2, 2), (3, 3), (4, 4), (9, 5)):
        p = expect(plan2(d.d + 1 + day, slots), 201)["plan"]
        assert len(p["upgrades"]) == min(slots, 4), (slots, p)
    # none carried out: the same exposures are all still open
    assert len(all_expos()) == 4


def test_mixed_slot_counting(env):
    """The plan's upgrades take at most slots slots, and fewer only when no further allowed upgrade would close an open exposure."""
    fleet(4)
    d = Day()
    rels = {"plain": ["1.0.0", "2.0.0"], "wren": ["1.0.0", "2.0.0"], "heron": ["1.0", "2.0"], "crane": ["1.0", "2.0"]}
    for eco, vs in rels.items():
        for v in vs:
            expect(rel(eco, "libz", v, d()), 201)
        expect(adv("A-" + eco, eco, "libz", [rng(None, vs[1])], 50, 5, d()), 201)
    for i in range(4):
        expect(scn("d%03d" % i, [(e, "libz", rels[e][0]) for e in ECOS], d()), 200)
    assert len(all_expos()) == 16
    running = {"d%03d" % i: {(e, "libz"): rels[e][0] for e in ECOS} for i in range(4)}
    win = {k: list(range(7)) for k in running}
    releases = {(e, "libz"): rels[e] for e in ECOS}
    openx = [("d%03d" % i, e, "libz", [rng(None, rels[e][1])]) for i in range(4) for e in ECOS]
    for slots in (1, 2, 3, 4, 5, 6, 7):
        day = d()
        p = expect(plan2(day, slots), 201)["plan"]
        used = check_plan2(p, day, slots, running, win, releases, set(), set(), openx)
        assert used == slots, (slots, used)      # 4 plain upgrades + 3 shareable ecosystems: closable work remains up to 7 slots
    day = d()
    p = expect(plan2(day, 20), 201)["plan"]
    used = check_plan2(p, day, 20, running, win, releases, set(), set(), openx)
    assert used == 7 and len(p["upgrades"]) == 16


def test_slots_zero_and_max(env):
    """slots is an integer from 0 to 1,000."""
    fleet(2)
    expect(rel("heron", "libz", "1.0", 0), 201)
    expect(rel("heron", "libz", "2.0", 0), 201)
    expect(adv("A", "heron", "libz", [rng(None, "2.0")], 5, 5, 0), 201)
    expect(scn("d000", [("heron", "libz", "1.0")], 1), 200)
    assert expect(plan2(2, 0), 201)["plan"]["upgrades"] == []
    assert len(expect(plan2(3, 1000), 201)["plan"]["upgrades"]) == 1


# ------------------------------------------------------------------ yanks

def test_yank_basics(env):
    """The feed yanks a release; the answer names that release as it was released; unknown_release; already_yanked; Idempotency-Key."""
    d = Day()
    expect(rel("heron", "libz", "2.0", d()), 201)
    expect(rel("plain", "libz", "1.0.0", d()), 201)
    j = expect(yank("heron", "libz", "2.0.0", d()), 200)
    assert j == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": d.d}}
    expect(yank("heron", "libz", "2.0", d()), 409, "already_yanked")
    expect(yank("heron", "libz", "2.0.0.0", d()), 409, "already_yanked")
    expect(yank("heron", "libz", "2.1", d()), 409, "unknown_release")
    expect(yank("crane", "libz", "2.0", d()), 409, "unknown_release")
    expect(yank("wren", "nolib", "2.0.0", d()), 409, "unknown_release")
    j = expect(yank(None, "libz", "1.0.0", d()), 200)
    assert j == {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": d.d}}
    expect(yank("plain", "libz", "1.0.0", d()), 409, "already_yanked")


def test_yank_validation_roles_and_order(env):
    """Same checking order as every request; yanks are the feed's; a yank takes an Idempotency-Key."""
    expect(rel("wren", "w", "1.0.0-rc.1+a", 5), 201)
    for t in (SCAN, T1, OPS):
        expect(yank("wren", "w", "1.0.0-rc.1", 6, tok=t), 403, "forbidden")
    expect(yank("wren", "w", "1.0.0-rc.1", 6, tok="nope"), 401, "unauthenticated")
    expect(rawcall("POST", "/yanks", FEED, {"package": "w", "ecosystem": "wren", "version": "1.0.0-rc.1", "day": 6, "x": 1}), 422, "validation_failed")
    expect(rawcall("POST", "/yanks", FEED, {"package": "w", "ecosystem": "wren", "version": "1.0.0-rc.1"}), 422, "validation_failed")
    expect(rawcall("POST", "/yanks", FEED, {"ecosystem": "wren", "version": "1.0.0-rc.1", "day": 6}), 422, "validation_failed")
    expect(yank("npm", "w", "1.0.0-rc.1", 6), 422, "validation_failed")
    expect(yank("wren", "w", "1.0", 6), 422, "validation_failed")
    expect(yank("wren", "W", "1.0.0-rc.1", 6), 422, "validation_failed")
    expect(yank("wren", "w", "1.0.0-rc.1", -1), 422, "validation_failed")
    expect(yank("wren", "w", "1.0.0-rc.1", 6, key=None), 422, "validation_failed")
    expect(yank("wren", "w", "1.0.0-rc.1", 6, key=""), 422, "validation_failed")
    expect(yank("wren", "w", "1.0.0-rc.1", 4), 409, "stale_time")
    assert summ()["day"] == 5
    j = expect(yank("wren", "w", "1.0.0-rc.1+zzz", 6, key="yk"), 200)
    assert j["yank"]["version"] == "1.0.0-rc.1+a"          # as released
    assert summ()["day"] == 6
    assert yank("wren", "w", "1.0.0-rc.1+zzz", 6, key="yk") == (200, j)
    expect(yank("wren", "w", "1.0.0-rc.1", 6, key="yk"), 409, "idempotency_key_reuse")
    r = yank("wren", "w", "1.0.0-rc.1", 7, key="again")
    assert r[0] == 409 and r[1]["error"]["code"] == "already_yanked"
    assert yank("wren", "w", "1.0.0-rc.1", 7, key="again") == r
    expect(yank("wren", "w", "1.0.0-rc.1", 7, key="yk"), 409, "idempotency_key_reuse")
    assert summ()["day"] == 6                     # a refusal does not raise the day


def test_plan_never_upgrades_to_yanked(env):
    """From the yank on, no plan upgrades to the yanked release: rule 3 allows only released versions that are not yanked. A scan may still report a yanked release."""
    fleet(3)
    d = Day()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        expect(rel("plain", "libz", v, d()), 201)
    for v in ("1.0", "2.0", "2.1", "3"):
        expect(rel("heron", "libz", v, d()), 201)
    expect(adv("A", "plain", "libz", [rng(None, "1.1.0")], 50, 5, d()), 201)
    expect(adv("H", "heron", "libz", [rng(None, "2.0")], 50, 5, d()), 201)
    for i in range(3):
        expect(scn("d%03d" % i, [("plain", "libz", "1.0.0"), ("heron", "libz", "1.0")], d()), 200)
    expect(yank("plain", "libz", "1.1.0", d()), 200)
    expect(yank("heron", "libz", "2.0.0", d()), 200)
    p = expect(plan2(d(), 50), 201)["plan"]
    pl = [u for u in p["upgrades"] if u["ecosystem"] == "plain"]
    hr = [u for u in p["upgrades"] if u["ecosystem"] == "heron"]
    assert len(pl) == 3 and all(u["version"] == "1.2.0" for u in pl), pl
    assert hr and all(u["version"] in ("2.1", "3") for u in hr), hr
    # a scan may report the yanked release: it exists, and exposure bookkeeping continues
    expect(scn("d000", [("plain", "libz", "1.1.0")], d()), 200)
    # yank the rest: nothing is left to upgrade to
    expect(yank("plain", "libz", "1.2.0", d()), 200)
    expect(yank("heron", "libz", "2.1", d()), 200)
    expect(yank("heron", "libz", "3", d()), 200)
    p = expect(plan2(d(), 50), 201)["plan"]
    assert p["upgrades"] == []


def test_yank_does_not_close_or_open_exposures(env):
    """A yank changes no exposure; only scans and advisories do."""
    d = Day()
    expect(rel("plain", "libz", "1.0.0", d()), 201)
    expect(adv("A", "plain", "libz", [rng()], 50, 5, d()), 201)
    expect(scn("d1", [("plain", "libz", "1.0.0")], d()), 200)
    s0, e0 = summ(), all_expos()
    expect(yank("plain", "libz", "1.0.0", d()), 200)
    assert all_expos() == e0
    s1 = summ()
    assert {k: v for k, v in s1.items() if k != "day"} == {k: v for k, v in s0.items() if k != "day"}


# ------------------------------------------------------------------ freezes

def test_freeze_basics(env):
    """POST /freezes ... 201 {"freeze": {...}}; from is at least day; until is at least from; unknown or another team's deployment is 404."""
    j = expect(freeze("d1", 12, 15, 10), 201)
    assert j == {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}
    assert summ()["day"] == 10
    expect(freeze("d1", 10, 10, 10), 201)           # from == day, until == from
    expect(freeze("d1", 12, 15, 10), 201)            # same body again, new key: another freeze
    for frm, until in ((9, 12), (10, 9), (12, 11), (-1, 3), ("12", 15), (12.5, 15), (None, 15), (True, 15), (12, None), (12, "15")):
        expect(rawcall("POST", "/freezes", OPS, {"deployment_id": "d1", "from": frm, "until": until, "day": 10}), 422, "validation_failed")
    expect(rawcall("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 12, "until": 15}), 422, "validation_failed")
    expect(rawcall("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 12, "day": 10}), 422, "validation_failed")
    expect(rawcall("POST", "/freezes", OPS, {"from": 12, "until": 15, "day": 10}), 422, "validation_failed")
    expect(rawcall("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 12, "until": 15, "day": 10, "x": 1}), 422, "validation_failed")
    expect(rawcall("POST", "/freezes", OPS, {"deployment_id": 5, "from": 12, "until": 15, "day": 10}), 422, "validation_failed")
    expect(freeze("nope", 12, 15, 10), 404, "not_found")
    expect(freeze("d1", 12, 15, 9), 409, "stale_time")
    expect(freeze("d1", 12, 15, 11, key=None), 422, "validation_failed")
    assert summ()["day"] == 10


def test_freeze_roles_and_team_scope(env):
    """Freezes: team (own deployments), ops. Another team's deployment is 404 to a team."""
    expect(freeze("d1", 5, 6, 1, tok=T1), 201)
    expect(freeze("d2", 5, 6, 1, tok=T1), 201)
    expect(freeze("d3", 5, 6, 1, tok=T1), 404, "not_found")
    expect(freeze("nope", 5, 6, 1, tok=T1), 404, "not_found")
    expect(freeze("d3", 5, 6, 1, tok=T2), 201)
    expect(freeze("d1", 5, 6, 1, tok=T2), 404, "not_found")
    expect(freeze("d1", 5, 6, 1, tok=OPS), 201)
    expect(freeze("d3", 5, 6, 1, tok=OPS), 201)
    for t in (FEED, SCAN):
        expect(freeze("d1", 5, 6, 1, tok=t), 403, "forbidden")
    expect(freeze("d1", 5, 6, 1, tok="nope"), 401, "unauthenticated")
    expect(freeze("d1", 5, 6, 1, tok=T1, key="fz"), 201)
    j = freeze("d1", 5, 6, 1, tok=T1, key="fz")
    assert j == (201, {"freeze": {"deployment_id": "d1", "from": 5, "until": 6, "day": 1}})
    expect(freeze("d2", 5, 6, 1, tok=T1, key="fz"), 409, "idempotency_key_reuse")
    # a team token's keys are the team's, not shared with ops
    expect(freeze("d1", 5, 6, 1, tok=OPS, key="fz"), 201)


def test_freeze_blocks_plans_on_frozen_days(env):
    """A deployment is frozen on every day from from to until of each of its freezes. On a day it is frozen, a plan has no upgrade of it, whatever its windows."""
    reset(bigcfg(2, windows=list(range(7))))
    d = Day()
    for v in ("1.0.0", "2.0.0"):
        expect(rel("plain", "libz", v, d()), 201)
    expect(adv("A", "plain", "libz", [rng(None, "2.0.0")], 50, 5, d()), 201)
    expect(scn("d000", [("plain", "libz", "1.0.0")], d()), 200)
    expect(scn("d001", [("plain", "libz", "1.0.0")], d()), 200)
    now = d.d
    expect(freeze("d000", 20, 22, now), 201)
    expect(freeze("d000", 30, 30, now), 201)
    expect(freeze("d000", 25, 26, now, tok="tt1"), 201)     # a team may freeze its own deployment
    expect(freeze("d001", 31, 33, now), 201)
    frozen = {"d000": set(range(20, 23)) | {30} | {25, 26}, "d001": set(range(31, 34))}
    for day in range(19, 35):
        ups = expect(plan2(day, 10), 201)["plan"]["upgrades"]
        want = sorted(x for x in ("d000", "d001") if day not in frozen[x])
        assert sorted(u["deployment_id"] for u in ups) == want, (day, ups)


def test_freeze_beats_windows_and_rule_four(env):
    """Rule 4: a frozen deployment's upgrade is not allowed by rule 3, so the plan may stay below slots."""
    reset(bigcfg(2, windows=[2]))
    d = Day()
    for v in ("1.0.0", "2.0.0"):
        expect(rel("plain", "q", v, d()), 201)
    expect(adv("A", "plain", "q", [rng(None, "2.0.0")], 50, 5, d()), 201)
    expect(scn("d000", [("plain", "q", "1.0.0")], d()), 200)
    expect(scn("d001", [("plain", "q", "1.0.0")], d()), 200)
    expect(freeze("d000", 9, 9, d()), 201)
    assert [u["deployment_id"] for u in expect(plan2(9, 5), 201)["plan"]["upgrades"]] == ["d001"]
    assert sorted(u["deployment_id"] for u in expect(plan2(16, 5), 201)["plan"]["upgrades"]) == ["d000", "d001"]


# ------------------------------------------------------------------ keys for the new posts

def test_new_posts_need_keys(env):
    """A yank / a freeze takes an Idempotency-Key as in 12: missing or invalid is 422; same key and body replays."""
    expect(rel("plain", "libz", "1.0.0", 0), 201)
    for k in (None, "", "k" * 201):
        expect(yank("plain", "libz", "1.0.0", 1, key=k), 422, "validation_failed")
        expect(freeze("d1", 2, 3, 1, key=k), 422, "validation_failed")
    expect(yank("plain", "libz", "1.0.0", 1, key="k" * 200), 200)
    expect(freeze("d1", 2, 3, 1, key="k" * 200), 201)      # keys are scoped to the caller: feed and ops do not share


# ------------------------------------------------------------------ model walk

POOL = {
    "plain": ["1.0.0", "1.1.0", "1.10.0", "2.0.0"],
    "wren": ["1.0.0-rc.1", "1.0.0", "1.0.0+x", "1.2.0", "2.0.0-alpha", "2.0.0"],
    "heron": ["1.0.dev1", "1.0", "1.0.0", "1.0.post1", "1.1", "1!0"],
    "crane": ["1.0~rc1", "1.0", "1.0-0", "1.0-1", "1.1", "1:0.1"],
}
PKGS = [("plain", "lib"), ("wren", "lib"), ("heron", "lib"), ("crane", "lib"), ("heron", "other")]


def test_random_walk_with_ecosystems_yanks_freezes(env):
    """Exposures, summary and plans stay consistent through arbitrary releases, advisories, scans, changes, yanks, freezes and plans (ecosystems, slots, yanks, freezes)."""
    for seed in (7, 11):
        run_walk(seed)


def run_walk(seed):
    rnd = random.Random(seed)
    N = 6
    reset(bigcfg(N))
    names = ["d%03d" % i for i in range(N)]
    crit = {d: 1 + i % 5 for i, d in enumerate(names)}
    win = {d: list(range(7)) for d in names}
    rel_texts = {k: [] for k in PKGS}
    yanked = set()
    advs, running, opened = {}, {d: {} for d in names}, {}
    freezes = {d: [] for d in names}
    day, nadv = 0, 0

    def released(k, v):
        return any(vers.same(k[0], v, w) for w in rel_texts[k])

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

    def expected():
        out, risk, over, expl = [], 0, 0, 0
        for (d, a) in sorted(opened):
            ad = advs[a]
            k = (ad["ecosystem"], ad["package"])
            fb = opened[(d, a)] + fixby_off(ad["severity"])
            e = {"deployment_id": d, "advisory_id": a, "ecosystem": k[0], "package": k[1], "version": running[d][k],
                 "opened_day": opened[(d, a)], "fix_by": fb, "exploited": ad["exploited_day"] is not None, "overdue": day > fb}
            out.append(e)
            over += e["overdue"]; expl += e["exploited"]
            risk += weight(crit[d], ad["severity"], ad["exploited_day"], fb, day)
        return out, {"day": day, "open_exposures": len(out), "overdue": over, "exploited_open": expl, "risk": risk}

    def verify(tag):
        ee, es = expected()
        assert all_expos() == ee, tag
        assert summ() == es, tag
        for eco in ECOS:
            assert all_expos(ecosystem=eco) == [e for e in ee if e["ecosystem"] == eco], (tag, eco)

    for k in PKGS:
        for v in rnd.sample(POOL[k[0]], 3):
            if not released(k, v):
                expect(rel(k[0], k[1], v, 0), 201); rel_texts[k].append(v)
    for step in range(80):
        prev = day
        day += rnd.choice([0, 0, 1, 2, 3])
        x = rnd.random()
        if x < 0.10:
            k = rnd.choice(PKGS); v = rnd.choice(POOL[k[0]])
            if released(k, v):
                expect(rel(k[0], k[1], v, day), 409, "already_released"); day = prev
            else:
                expect(rel(k[0], k[1], v, day), 201); rel_texts[k].append(v)
        elif x < 0.26:
            nadv += 1
            a = "A%02d" % nadv
            k = rnd.choice(PKGS)
            srt = vers.sort_versions(k[0], list(dict.fromkeys(POOL[k[0]])))
            srt = [v for i, v in enumerate(srt) if i == 0 or not vers.same(k[0], v, srt[i - 1])]
            i, j = sorted(rnd.sample(range(len(srt)), 2))
            ranges = [rng(srt[i], srt[j])]
            if rnd.random() < .3:
                ranges.append(rng(srt[-1], None) if rnd.random() < .5 else rng(None, srt[0 if j > 1 else 1]))
            if rnd.random() < .1:
                ranges = [rng(None, None)]
            sev = rnd.choice([0, 20, 39, 40, 69, 70, 89, 90, 100])
            expect(adv(a, k[0], k[1], ranges, sev, 10, day), 201)
            advs[a] = {"ecosystem": k[0], "package": k[1], "ranges": ranges, "severity": sev, "exploited_day": None}
        elif x < 0.32:
            c = [a for a in advs if advs[a]["exploited_day"] is None]
            if c:
                a = rnd.choice(c); expect(rawcall("POST", "/advisories/%s/exploited" % a, FEED, {"day": day}), 200); advs[a]["exploited_day"] = day
            else:
                day = prev
        elif x < 0.40:
            c = [k for k in PKGS if rel_texts[k]]
            k = rnd.choice(c); v = rnd.choice(rel_texts[k])
            alt = [w for w in POOL[k[0]] if vers.same(k[0], v, w)]
            if any(y[:2] == k and vers.same(k[0], v, y[2]) for y in yanked):
                expect(yank(k[0], k[1], rnd.choice(alt), day), 409, "already_yanked"); day = prev
            else:
                j = expect(yank(k[0], k[1], rnd.choice(alt), day), 200)
                assert j == {"yank": {"ecosystem": k[0], "package": k[1], "version": v, "day": day}}
                yanked.add((k[0], k[1], v))
        elif x < 0.47:
            d = rnd.choice(names); frm = day + rnd.randint(0, 6); until = frm + rnd.randint(0, 3)
            expect(freeze(d, frm, until, day), 201); freezes[d].append((frm, until))
        elif x < 0.70:
            d = rnd.choice(names)
            chosen = {}
            for k in rnd.sample(PKGS, rnd.randint(0, 4)):
                if rel_texts[k]:
                    v = rnd.choice(rel_texts[k])
                    chosen[k] = rnd.choice([w for w in POOL[k[0]] if vers.same(k[0], v, w)])   # any spelling
            expect(scn(d, [(k[0], k[1], v) for k, v in chosen.items()], day), 200)
            running[d] = chosen
            exp_pk = [{"ecosystem": k[0], "package": k[1], "version": v} for k, v in sorted(chosen.items())]
            assert dep2(d)["packages"] == exp_pk
        elif x < 0.78:
            d = rnd.choice(names)
            f = {}
            if rnd.random() < .6:
                f["criticality"] = rnd.randint(1, 5)
            if rnd.random() < .6 or not f:
                f["windows"] = sorted(rnd.sample(range(7), rnd.randint(1, 7)))
            expect(rawcall("POST", "/deployments/%s/changes" % d, OPS, dict(f, day=day)), 200)
            crit[d] = f.get("criticality", crit[d]); win[d] = f.get("windows", win[d])
        else:
            slots = rnd.choice([0, 1, 2, 3, 4, 6, 10])
            while True:
                r = plan2(day, slots)
                if r[0] == 201:
                    break
                day += 1
            p = r[1]["plan"]
            refresh()
            frozen = {d for d in names if any(a <= day <= b for a, b in freezes[d])}
            openx = []
            for (d, a) in sorted(opened):
                ad = advs[a]
                openx.append((d, ad["ecosystem"], ad["package"], ad["ranges"]))
            check_plan2(p, day, slots, running, win, {k: rel_texts[k] for k in PKGS}, yanked, frozen, openx)
            per = {}
            for u in p["upgrades"]:
                per.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
            for d, ups in per.items():
                running[d] = {**running[d], **ups}
                expect(scn(d, [(k[0], k[1], v) for k, v in sorted(running[d].items())], day), 200)
        refresh()
        verify("seed %d step %d" % (seed, step))
