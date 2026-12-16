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
from test_9_stage4 import (raw_stage4_views, amend, withdraw, flag, accept, ex4, sm4, get_adv)

S3_COMMIT = os.environ.get("EXAM_S3_COMMIT", "60f49f9")
S3_REPO = os.environ.get("EXAM_S3_REPO", r"D:\Projects\2-In-Progress\exposure-factory")


class Walk:
    def __init__(self, seed, n=4):
        self.rnd = random.Random(seed)
        self.n = n
        reset(bigcfg(n))
        self.names = ["d%03d" % i for i in range(n)]
        self.init = {"crit": {d: 1 + i % 5 for i, d in enumerate(self.names)}, "win": {d: list(range(7)) for d in self.names}}
        self.W = World()
        self.log = []
        self.hi = 0
        self.advs = {}
        self.freezes = {d: [] for d in self.names}
        self.nadv = 0

    def acc(self, k, day, **kw):
        self.log.append(dict(k=k, day=day, **kw))
        self.hi = max(self.hi, day)

    def state(self, D=None, known=None):
        return model4.compute(self.log, self.W, self.names, self.hi if D is None else D, known, self.init)

    def released(self, k, v):
        return model3.find_release(self.W.texts(k), k[0], v) is not None

    def add_release(self, k, v, day):
        rnd = self.rnd
        others = [o for o in PK3 if o[0] == k[0] and o != k]
        rq = []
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
            rq.append((o[1], {"introduced": r[0], "fixed": r[1]}))
        expect(relr(k[0], k[1], v, day, [req(p, r["introduced"], r["fixed"]) for p, r in rq]), 201)
        self.W.releases.setdefault(k, {})[v] = rq
        self.acc("release", day)

    def rand_ranges(self, k):
        cl = classes(k[0])
        i, j = sorted(self.rnd.sample(range(len(cl)), 2))
        if self.rnd.random() < .15:
            return [rng(None, None)]
        r = [rng(cl[i], cl[j])]
        if self.rnd.random() < .25 and j + 1 < len(cl):
            r.append(rng(cl[j + 1], None))
        return r

    def check_dep(self, dname, deps, tag, as_of=None):
        s = deps[dname]
        want = {"deployment_id": dname, "team_id": "t1", "criticality": s["criticality"], "windows": s["windows"],
                "packages": [{"ecosystem": k[0], "package": k[1], "version": v} for k, v in sorted(s["running"].items())],
                "last_scan_day": s["last_scan_day"]}
        got = expect(dep_as(dname, as_of), 200)["deployment"] if as_of is not None else dep2(dname)
        assert got == want, (tag, dname, as_of)

    def verify_now(self, tag):
        ee, es, deps = self.state()
        assert all_expos() == ee, tag
        assert summ() == es, tag
        for dname in self.rnd.sample(self.names, 2):
            self.check_dep(dname, deps, tag)

    def verify_past(self, tag):
        rnd = self.rnd
        for _ in range(3):
            D = rnd.randint(0, self.hi)
            ee, es, deps = self.state(D)
            assert all_expos(as_of=D) == ee, (tag, "as_of", D)
            assert expect(summ_as(D), 200) == es, (tag, "as_of", D)
            self.check_dep(rnd.choice(self.names), deps, tag, as_of=D)
        for _ in range(3):
            D = rnd.randint(0, self.hi)
            K = rnd.randint(D, self.hi)
            ee, es, _ = self.state(D, K)
            assert all_expos(as_of=D, known=K) == ee, (tag, "as_of/known", D, K)
            assert expect(sm4(D, K), 200) == es, (tag, "summary as_of/known", D, K)

    def step(self, tag):
        rnd = self.rnd
        x = rnd.random()
        day = self.hi + rnd.choice([0, 0, 1, 2, 3])
        if x < 0.07:
            k = rnd.choice(PK3); v = rnd.choice(POOL3[k[0]])
            if self.released(k, v):
                expect(relr(k[0], k[1], v, day, []), 409, "already_released")
            else:
                self.add_release(k, v, day)
        elif x < 0.17:
            self.nadv += 1
            a = "A%02d" % self.nadv
            k = rnd.choice(PK3)
            ranges = self.rand_ranges(k)
            sev = rnd.choice([0, 20, 40, 70, 90, 100])
            expect(adv(a, k[0], k[1], ranges, sev, 10, day), 201)
            self.advs[a] = {"k": k, "published": day, "withdrawn": False, "flagged": False}
            self.acc("advisory", day, id=a, eco=k[0], pkg=k[1], ranges=ranges, severity=sev)
        elif x < 0.25 and self.advs:
            a = rnd.choice(sorted(self.advs)); A = self.advs[a]
            body = {}
            if rnd.random() < .6:
                body["severity"] = rnd.choice([0, 15, 40, 69, 70, 95])
            if rnd.random() < .6 or not body:
                body["ranges"] = self.rand_ranges(A["k"])
            r = rawcall("POST", "/advisories/%s/amendments" % a, FEED, dict(body, day=day))
            if A["withdrawn"]:
                expect(r, 409, "withdrawn")
            else:
                expect(r, 200)
                self.acc("amend", day, id=a, **body)
        elif x < 0.28 and self.advs:
            a = rnd.choice(sorted(self.advs)); A = self.advs[a]
            r = withdraw(a, day)
            if A["withdrawn"]:
                expect(r, 409, "withdrawn")
            else:
                expect(r, 200)
                A["withdrawn"] = True
                self.acc("withdraw", day, id=a)
        elif x < 0.35 and self.advs:
            a = rnd.choice(sorted(self.advs)); A = self.advs[a]
            since = rnd.choice([None, None, rnd.randint(0, day)])
            r = flag(a, day, since)
            if A["withdrawn"]:
                expect(r, 409, "withdrawn")
            elif A["flagged"]:
                expect(r, 409, "already_exploited")
            elif since is not None and since < A["published"]:
                expect(r, 409, "before_publication")
            else:
                expect(r, 200)
                assert r[1]["advisory"]["exploited_day"] == (since if since is not None else day)
                A["flagged"] = True
                self.acc("flag", day, id=a, since=since)
        elif x < 0.40:
            k = rnd.choice([k for k in PK3 if self.W.texts(k)]); v = rnd.choice(self.W.texts(k))
            if self.W.is_yanked(k[0], k[1], v):
                expect(yank(k[0], k[1], v, day), 409, "already_yanked")
            else:
                expect(yank(k[0], k[1], v, day), 200); self.W.yanked.add((k[0], k[1], v)); self.acc("yank", day)
        elif x < 0.44:
            d = rnd.choice(self.names); frm = day + rnd.randint(0, 5); until = frm + rnd.randint(0, 2)
            expect(freeze(d, frm, until, day), 201); self.freezes[d].append((frm, until)); self.acc("freeze", day)
        elif x < 0.66:
            self.scan_step(day)
        elif x < 0.71:
            d = rnd.choice(self.names)
            f = {}
            if rnd.random() < .6:
                f["criticality"] = rnd.randint(1, 5)
            if rnd.random() < .6 or not f:
                f["windows"] = sorted(rnd.sample(range(7), rnd.randint(1, 7)))
            expect(rawcall("POST", "/deployments/%s/changes" % d, OPS, dict(f, day=day)), 200)
            self.acc("change", day, dep=d, **f)
        elif x < 0.79:
            self.accept_step(day)
        else:
            self.plan_step(day)
        self.verify_now(tag)

    def scan_step(self, day):
        rnd = self.rnd
        d = rnd.choice(self.names)
        chosen = {}
        for k in rnd.sample(PK3, rnd.randint(0, 5)):
            if self.W.texts(k):
                v = rnd.choice(self.W.texts(k))
                chosen[k] = rnd.choice([w for w in POOL3[k[0]] if vers.same(k[0], v, w)])
        sday = day
        if rnd.random() < .3:
            sday = max(0, self.hi - rnd.randint(1, 14))
        if rnd.random() < .08 and self.hi > 15:
            expect(scn(d, [(k[0], k[1], v) for k, v in chosen.items()], self.hi - rnd.randint(15, min(40, self.hi))), 409, "stale_time")
            return
        expect(scn(d, [(k[0], k[1], v) for k, v in chosen.items()], sday), 200)
        self.acc("scan", sday, dep=d, packages=chosen)

    def accept_step(self, day):
        rnd = self.rnd
        ee, _, _ = self.state()
        pairs = [(e["deployment_id"], e["advisory_id"]) for e in ee]
        if pairs and rnd.random() < .8:
            d, a = rnd.choice(pairs)
            tok = rnd.choice([OPS, "tt1"])
            until = day + rnd.randint(0, 20)
            expect(accept(d, a, until, day, tok=tok), 201)
            self.acc("accept", day, dep=d, adv=a, until=until)
        else:
            d = rnd.choice(self.names)
            a = rnd.choice(sorted(self.advs) + ["nope"]) if self.advs else "nope"
            if (d, a) in pairs:
                return
            expect(accept(d, a, day + 5, day), 409, "not_exposed")

    def plan_step(self, day):
        rnd = self.rnd
        slots = rnd.choice([0, 1, 2, 3, 4, 6, 12])
        while True:
            r = plan2(day, slots)
            if r[0] == 201:
                break
            day += 1
        p = r[1]["plan"]
        self.acc("plan", day)
        ee, _, deps = self.state()
        running = {d: deps[d]["running"] for d in self.names}
        win = {d: deps[d]["windows"] for d in self.names}
        frozen = {d for d in self.names if any(a <= day <= b for a, b in self.freezes[d])}
        accepted_on_day = {(e["dep"], e["adv"]) for e in self.log if e["k"] == "accept" and e["day"] <= day <= e["until"]}
        openx = [(e["deployment_id"], (e["ecosystem"], e["package"]), self.cur_ranges(e["advisory_id"]))
                 for e in ee if (e["deployment_id"], e["advisory_id"]) not in accepted_on_day]
        check_plan3(p, day, slots, self.W, running, win, frozen, openx)
        per = {}
        for u in p["upgrades"]:
            per.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for d, ups in per.items():
            ups = {k: v for k, v in ups.items() if rnd.random() < .75}       # teams may fail to carry some out
            if not ups:
                continue
            new = {**running[d], **ups}
            expect(scn(d, [(k[0], k[1], v) for k, v in sorted(new.items())], day), 200)
            self.acc("scan", day, dep=d, packages=new)

    def cur_ranges(self, a):
        rg = None
        for e in self.log:
            if e["k"] == "advisory" and e["id"] == a:
                rg = e["ranges"]
            elif e["k"] == "amend" and e["id"] == a and "ranges" in e:
                rg = e["ranges"]
        return rg


def run_walk4(seed, steps=60):
    w = Walk(seed)
    for k in PK3:
        for v in w.rnd.sample(POOL3[k[0]], 3):
            if not w.released(k, v):
                w.add_release(k, v, 0)
    for step in range(steps):
        w.step("seed %d step %d" % (seed, step))
        if step % 6 == 5:
            w.verify_past("seed %d step %d" % (seed, step))
    for D in range(0, w.hi + 1, max(1, w.hi // 12)):
        ee, es, _ = w.state(D)
        assert all_expos(as_of=D) == ee and expect(summ_as(D), 200) == es, (seed, "final", D)
    return w


def test_random_walk_stage4(env):
    """Exposures, summary, deployments, as_of and known stay consistent through arbitrary amendments, withdrawals, late flags, late scans, acceptances and plans (stages 1-4)."""
    for seed in (4, 9):
        run_walk4(seed)


# ------------------------------------------------------------------ stage-3 import, history across export and restart

def build_stage3_service():
    tmp = tempfile.mkdtemp(prefix="exam-s3-")
    raw = subprocess.run(["git", "-C", S3_REPO, "archive", S3_COMMIT, "stage-3"], capture_output=True)
    assert raw.returncode == 0, raw.stderr
    with tarfile.open(fileobj=io.BytesIO(raw.stdout)) as t:
        t.extractall(tmp)
    return Server(os.path.join(tmp, "stage-3"))


class S3:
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


def test_import_of_a_stage_3_export(env):
    """POST /_test/import also accepts a document exported by the stage-3 service ... a response completed before the export is repeated exactly; a scan dated before the highest day the document records is 409 stale_time, and known must also be at least that day."""
    s3 = build_stage3_service()
    try:
        c = S3(s3.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        sent = {}

        def go(name, m, path, tok=None, body=None):
            r = c.call(m, path, tok, body, name)
            sent[name] = ((m, path, tok, body, name), r)
            return r
        assert go("r1", "POST", "/releases", FEED, {"package": "libz", "ecosystem": "wren", "version": "1.0.0", "day": 0})[0] == 201
        assert go("r2", "POST", "/releases", FEED, {"package": "libz", "ecosystem": "wren", "version": "2.0.0", "day": 0})[0] == 201
        assert go("r3", "POST", "/releases", FEED, {"package": "app", "ecosystem": "wren", "version": "1.0.0", "day": 0, "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "2.0.0"}}]})[0] == 201
        assert go("a1", "POST", "/advisories", FEED, {"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 95, "likelihood": 5, "day": 1})[0] == 201
        assert go("s1", "POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}, {"ecosystem": "wren", "package": "app", "version": "1.0.0"}]})[0] == 200
        assert go("e1", "POST", "/advisories/A1/exploited", FEED, {"day": 3})[0] == 200
        assert go("p1", "POST", "/plans", OPS, {"day": 7, "slots": 3})[0] == 201
        sum_ = c.call("GET", "/summary", OPS)[1]
        exp_ = c.call("GET", "/exposures?limit=500", OPS)[1]["exposures"]
        past = c.call("GET", "/exposures?as_of=5", OPS)[1]["exposures"]
        d1 = c.call("GET", "/deployments/d1", OPS)[1]["deployment"]
        doc = httpx.get(s3.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s3.close()
    H = 7
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc)[0] == 204
    assert rawcall("GET", "/summary", OPS)[1] == sum_
    es = all_expos()
    assert [{k: v for k, v in e.items() if k != "accepted_until"} for e in es] == exp_ and all(e["accepted_until"] is None for e in es)
    assert [{k: v for k, v in e.items() if k != "accepted_until"} for e in ex4(as_of=5)] == past
    assert dep2("d1") == d1
    a = get_adv("A1")
    assert a["amended_day"] is None and a["withdrawn_day"] is None and a["exploited_day"] == 3
    for name, ((m, path, tok, body, key), resp) in sent.items():
        assert rawcall(m, path, tok, body, key=key) == resp, name
    expect(scn("d1", [("wren", "libz", "2.0.0")], 6), 409, "stale_time")      # even within 14 days
    expect(scn("d1", [("wren", "libz", "2.0.0")], 0), 409, "stale_time")
    for K in range(0, H):
        expect(rawcall("GET", "/exposures?as_of=%d&known=%d" % (K, K), OPS), 422, "validation_failed")
        expect(sm4(K, K), 422, "validation_failed")
    assert rawcall("GET", "/exposures?as_of=3&known=%d" % H, OPS)[0] == 200
    assert ex4(as_of=H, known=H) == es and expect(sm4(H, H), 200) == sum_
    expect(rel("plain", "bump", "1.0.0", 20), 201)
    expect(scn("d1", [("wren", "libz", "2.0.0")], 7), 200)                    # dated from the old highest day on: accepted
    expect(scn("d1", [("wren", "libz", "2.0.0")], 6), 409, "stale_time")
    assert all_expos() == [] and dep2("d1")["last_scan_day"] == 7
    expect(amend("A1", 21, severity=5), 200)
    assert get_adv("A1")["amended_day"] == 21


def story4():
    d = Day()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        expect(relr("wren", "libz", v, d()), 201)
    expect(relr("wren", "api", "1.0.0", d(), [req("libz", None, "1.1.0")]), 201)
    expect(relr("wren", "api", "2.0.0", d(), [req("libz", "1.1.0", None)]), 201)
    expect(adv("A1", "wren", "libz", [rng(None, "1.1.0")], 95, 5, d()), 201)
    expect(adv("A2", "wren", "api", [rng(None, "2.0.0")], 45, 5, d()), 201)
    expect(scn("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")], d()), 200)
    expect(scn("d2", [("wren", "libz", "1.0.0")], d()), 200)
    expect(amend("A2", d(), severity=80), 200)
    expect(accept("d1", "A2", d.d + 20, d()), 201)
    expect(flag("A1", d(), since=6), 200)
    expect(rel("plain", "bump", "1.0.0", d(6)), 201)
    expect(scn("d2", [("wren", "libz", "1.1.0")], d.d - 9), 200)         # a late scan
    expect(amend("A1", d(), ranges=[rng(None, "2.0.0")]), 200)
    expect(plan2(d(), 3), 201)
    expect(scn("d1", [("wren", "libz", "1.1.0"), ("wren", "api", "2.0.0")], d()), 200)
    expect(withdraw("A2", d()), 200)
    expect(rel("plain", "bump2", "1.0.0", d(30)), 201)
    return d.d


def answers4(top):
    out = {}
    for D in range(0, top + 1, 2):
        for K in sorted({D, min(top, D + 3), top}):
            out[(D, K)] = (ex4(as_of=D, known=K), expect(sm4(D, K), 200))
        out[D] = (ex4(as_of=D), expect(dep_as("d1", D), 200), expect(dep_as("d2", D), 200))
    out["now"] = (all_expos(), summ(), get_adv("A1"), get_adv("A2"))
    return out


def test_stage4_history_survives_export_import(env):
    """After an import, the service behaves as the exporting one would have (as_of, known, amendments, acceptances, late scans)."""
    top = story4()
    before = answers4(top)
    s, doc = rawcall("GET", "/_test/export")
    assert s == 200
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc)[0] == 204
    assert answers4(top) == before
    expect(scn("d1", [], top - 14), 200)
    expect(scn("d1", [], top - 15), 409, "stale_time")


def test_stage4_history_survives_restart(env):
    """State survives a restart of the container, including one that gives the process no chance to shut down: every response stays true, as_of and known included."""
    top = story4()
    before = answers4(top)
    env.kill9(); env.start()
    assert answers4(top) == before
    expect(rawcall("GET", "/exposures?as_of=%d&known=%d" % (top, top + 1), OPS), 422, "validation_failed")


from test_7_import_dashboard import build_s1_service, S1
from test_8_stage3 import build_stage2_service, S2


@pytest.mark.parametrize("old", ["stage1", "stage2", "stage3"])
def test_late_scan_after_importing_an_older_export(env, old):
    """An exposure runs from the moment rule 2 starts to hold until the moment it stops; the quarter continues from where the export left it (a late scan after importing a stage-1, 2 or 3 export keeps the exposure that was open before the export)."""
    srv, Cl = {"stage1": (build_s1_service, S1), "stage2": (build_stage2_service, S2), "stage3": (build_stage3_service, S3)}[old]
    s = srv()
    try:
        c = Cl(s.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        for v in ("1.0.0", "1.1.0"):
            assert c.call("POST", "/releases", FEED, {"package": "lib", "version": v, "day": 0}, "r" + v)[0] == 201
        assert c.call("POST", "/releases", FEED, {"package": "side", "version": "1.0.0", "day": 0}, "rs")[0] == 201
        assert c.call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "lib", "ranges": [rng(None, "1.1.0")], "severity": 95, "likelihood": 5, "day": 0}, "a1")[0] == 201
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [{"package": "lib", "version": "1.0.0"}]}, "s1")[0] == 200
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 3, "packages": [{"package": "lib", "version": "1.0.0"}, {"package": "side", "version": "1.0.0"}]}, "s3")[0] == 200
        assert c.call("POST", "/releases", FEED, {"package": "bump", "version": "1.0.0", "day": 5}, "rb")[0] == 201
        doc = httpx.get(s.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s.close()
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc)[0] == 204
    e = all_expos()
    assert [(x["opened_day"], x["fix_by"]) for x in e] == [(1, 8)]
    expect(rel("plain", "bump2", "1.0.0", 6), 201)
    expect(scn("d1", [("plain", "lib", "1.0.0")], 5), 200)               # a late scan dated day 5: it drops only the sidecar
    for got in (all_expos(), ex4(as_of=5), ex4(as_of=6)):
        assert [(x["opened_day"], x["fix_by"], x["version"]) for x in got] == [(1, 8, "1.0.0")], got
    assert dep2("d1")["last_scan_day"] == 5 and len(dep2("d1")["packages"]) == 1


@pytest.mark.parametrize("old", ["stage1", "stage2"])
def test_late_scan_after_importing_a_chained_export(env, old):
    """The quarter continues from where the export left it: an old export that went through a stage-3 service first (import, re-export) keeps its exposures' opening days when a late scan arrives at stage 4."""
    srv, Cl = {"stage1": (build_s1_service, S1), "stage2": (build_stage2_service, S2)}[old]
    s = srv()
    try:
        c = Cl(s.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        for v in ("1.0.0", "1.1.0"):
            assert c.call("POST", "/releases", FEED, {"package": "lib", "version": v, "day": 0}, "r" + v)[0] == 201
        assert c.call("POST", "/releases", FEED, {"package": "side", "version": "1.0.0", "day": 0}, "rs")[0] == 201
        assert c.call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "lib", "ranges": [rng(None, "1.1.0")], "severity": 95, "likelihood": 5, "day": 0}, "a1")[0] == 201
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [{"package": "lib", "version": "1.0.0"}]}, "s1")[0] == 200
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 3, "packages": [{"package": "lib", "version": "1.0.0"}, {"package": "side", "version": "1.0.0"}]}, "s3")[0] == 200
        assert c.call("POST", "/releases", FEED, {"package": "bump", "version": "1.0.0", "day": 5}, "rb")[0] == 201
        doc = httpx.get(s.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s.close()
    s3 = build_stage3_service()
    try:
        assert httpx.post(s3.url + "/_test/reset", json=bigcfg(1), timeout=30, trust_env=False).status_code == 204
        assert httpx.post(s3.url + "/_test/import", json=doc, timeout=60, trust_env=False).status_code == 204
        doc3 = httpx.get(s3.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s3.close()
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc3)[0] == 204
    assert [(x["opened_day"], x["fix_by"]) for x in all_expos()] == [(1, 8)]
    expect(rel("plain", "bump2", "1.0.0", 6), 201)
    expect(scn("d1", [("plain", "lib", "1.0.0")], 5), 200)
    for got in (all_expos(), ex4(as_of=5), ex4(as_of=6)):
        assert [(x["opened_day"], x["fix_by"], x["version"]) for x in got] == [(1, 8, "1.0.0")], got


@pytest.mark.parametrize("old", ["stage1", "stage2"])
def test_late_scan_after_chained_export_with_later_scans(env, old):
    """A deployment runs, at a moment, what its last scan up to that moment reported (a stage-3 service scanned the patched library on day 12 after taking over an old export; a late scan then arrives at stage 4)."""
    srv, Cl = {"stage1": (build_s1_service, S1), "stage2": (build_stage2_service, S2)}[old]
    s = srv()
    try:
        c = Cl(s.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        for v in ("1.0.0", "1.1.0"):
            assert c.call("POST", "/releases", FEED, {"package": "lib", "version": v, "day": 0}, "r" + v)[0] == 201
        assert c.call("POST", "/releases", FEED, {"package": "side", "version": "1.0.0", "day": 0}, "rs")[0] == 201
        assert c.call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "lib", "ranges": [rng(None, "1.1.0")], "severity": 95, "likelihood": 5, "day": 0}, "a1")[0] == 201
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [{"package": "lib", "version": "1.0.0"}]}, "s1")[0] == 200
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 3, "packages": [{"package": "lib", "version": "1.0.0"}, {"package": "side", "version": "1.0.0"}]}, "s3")[0] == 200
        assert c.call("POST", "/releases", FEED, {"package": "bump", "version": "1.0.0", "day": 5}, "rb")[0] == 201
        doc = httpx.get(s.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s.close()
    s3 = build_stage3_service()
    try:
        assert httpx.post(s3.url + "/_test/reset", json=bigcfg(1), timeout=30, trust_env=False).status_code == 204
        assert httpx.post(s3.url + "/_test/import", json=doc, timeout=60, trust_env=False).status_code == 204
        c3 = S3(s3.url)
        r = c3.call("POST", "/deployments/d1/scans", SCAN, {"day": 12, "packages": [{"package": "lib", "version": "1.1.0"}, {"package": "side", "version": "1.0.0"}]}, "s12")
        assert r[0] == 200, r
        doc3 = httpx.get(s3.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s3.close()
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc3)[0] == 204
    before9 = ex4(as_of=9)
    assert [(x["opened_day"], x["fix_by"]) for x in before9] == [(1, 8)]
    assert all_expos() == []
    expect(rel("plain", "bump2", "1.0.0", 13), 201)
    expect(scn("d1", [("plain", "lib", "1.1.0")], 12), 200)       # late: drops only the sidecar
    assert [(x["opened_day"], x["fix_by"]) for x in ex4(as_of=9)] == [(1, 8)]
    assert ex4(as_of=9) == before9
    assert all_expos() == [] and sm4(9, 13)[1] == expect(summ_as(9), 200)
    assert ex4(as_of=9, known=12) == before9


@pytest.mark.parametrize("old", ["stage1", "stage2"])
def test_late_scan_after_chained_export_with_reopening(env, old):
    """Same-day requests are ordered by acceptance order; an exposure that closes and later holds again is a new exposure (an old export, a stage-3 service that closes and reopens it on day 5, then a late scan at stage 4)."""
    srv, Cl = {"stage1": (build_s1_service, S1), "stage2": (build_stage2_service, S2)}[old]
    s = srv()
    try:
        c = Cl(s.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        for v in ("1.0.0", "1.1.0"):
            assert c.call("POST", "/releases", FEED, {"package": "lib", "version": v, "day": 0}, "r" + v)[0] == 201
        assert c.call("POST", "/releases", FEED, {"package": "side", "version": "1.0.0", "day": 0}, "rs")[0] == 201
        assert c.call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "lib", "ranges": [rng(None, "1.1.0")], "severity": 95, "likelihood": 5, "day": 0}, "a1")[0] == 201
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [{"package": "lib", "version": "1.0.0"}]}, "s1")[0] == 200
        assert c.call("POST", "/deployments/d1/scans", SCAN, {"day": 5, "packages": [{"package": "lib", "version": "1.0.0"}, {"package": "side", "version": "1.0.0"}]}, "s5")[0] == 200
        doc = httpx.get(s.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s.close()
    s3 = build_stage3_service()
    try:
        assert httpx.post(s3.url + "/_test/reset", json=bigcfg(1), timeout=30, trust_env=False).status_code == 204
        assert httpx.post(s3.url + "/_test/import", json=doc, timeout=60, trust_env=False).status_code == 204
        c3 = S3(s3.url)
        pk = lambda v: [{"package": "lib", "version": v}, {"package": "side", "version": "1.0.0"}]
        assert c3.call("POST", "/deployments/d1/scans", SCAN, {"day": 5, "packages": pk("1.1.0")}, "p5a")[0] == 200     # closes
        assert c3.call("POST", "/deployments/d1/scans", SCAN, {"day": 5, "packages": pk("1.0.0")}, "p5b")[0] == 200     # reopens: a new exposure
        assert c3.call("POST", "/releases", FEED, {"package": "bump", "version": "1.0.0", "day": 7}, "rb")[0] == 201
        doc3 = httpx.get(s3.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s3.close()
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc3)[0] == 204
    s4, doc4 = rawcall("GET", "/_test/export")                               # the stage-4 service's own round trip
    assert s4 == 200
    reset(bigcfg(1))
    assert rawcall("POST", "/_test/import", body=doc4)[0] == 204
    assert [(x["opened_day"], x["fix_by"]) for x in all_expos()] == [(5, 12)]
    expect(rel("plain", "bump2", "1.0.0", 10), 201)
    expect(scn("d1", [("plain", "lib", "1.0.0")], 7), 200)                  # late: drops only the sidecar
    for got in (all_expos(), ex4(as_of=7), ex4(as_of=7, known=7), ex4(as_of=10)):
        assert [(x["opened_day"], x["fix_by"]) for x in got] == [(5, 12)], got
    assert sm4(7, 7)[1]["risk"] == 3 * 95
