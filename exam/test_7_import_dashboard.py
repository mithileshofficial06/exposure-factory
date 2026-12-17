import io, json, os, re, subprocess, tarfile, tempfile, time
import httpx
import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS, Server
from helpers2 import *

S1_COMMIT = os.environ.get("EXAM_S1_COMMIT", "c7b1a6f")
S1_REPO = os.environ.get("EXAM_S1_REPO", r"D:\Projects\2-In-Progress\exposure-factory")


# ------------------------------------------------------------------ importing a stage-1 export

class S1:
    def __init__(self, url):
        self.c = httpx.Client(base_url=url, timeout=30, trust_env=False)
        self.n = 0

    def call(self, m, path, tok=None, body=None, key=None):
        h = {}
        if tok:
            h["Authorization"] = "Bearer " + tok
        if key:
            h["Idempotency-Key"] = key
        r = self.c.request(m, path, headers=h, content=None if body is None else json.dumps(body))
        return r.status_code, (r.json() if r.content else None)


def build_s1_service():
    tmp = tempfile.mkdtemp(prefix="exam-s1-")
    raw = subprocess.run(["git", "-C", S1_REPO, "archive", S1_COMMIT, "stage-1"], capture_output=True)
    assert raw.returncode == 0, raw.stderr
    with tarfile.open(fileobj=io.BytesIO(raw.stdout)) as t:
        t.extractall(tmp)
    return Server(os.path.join(tmp, "stage-1"))


def test_import_of_a_stage_1_export(env):
    """POST /_test/import also accepts a document exported by the stage-1 service. Every package in it is in plain, and the quarter continues from where the export left it. A response completed before the export is repeated exactly as it was."""
    s1srv = build_s1_service()
    try:
        c = S1(s1srv.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        sent = {}

        def go(name, *a, **kw):
            r = c.call(*a, **kw)
            sent[name] = (a, kw, r)
            return r
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            assert go("rel" + v, "POST", "/releases", FEED, {"package": "libz", "version": v, "day": 0}, key="rel" + v)[0] == 201
        assert go("adv1", "POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 95, "likelihood": 5, "day": 1}, key="adv1")[0] == 201
        assert go("adv2", "POST", "/advisories", FEED, {"advisory_id": "A2", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 50, "likelihood": 5, "day": 1}, key="adv2")[0] == 201
        assert go("scan1", "POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, key="scan1")[0] == 200
        assert go("scan3", "POST", "/deployments/d3/scans", SCAN, {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]}, key="scan3")[0] == 200
        assert go("expl", "POST", "/advisories/A2/exploited", FEED, {"day": 3}, key="expl")[0] == 200
        assert go("chg", "POST", "/deployments/d2/changes", OPS, {"day": 4, "criticality": 5, "windows": [2, 5]}, key="chg")[0] == 200
        assert go("tok", "POST", "/tokens", OPS, {"team_id": "t1", "token": "feed-new", "day": 5, "feed": True}, key="tok")[0] == 200 \
            or go("tok", "POST", "/tokens", OPS, {"team_id": "t1", "token": "feed-new", "day": 5, "role": "feed"}, key="tok")[0] == 200
        assert go("plan", "POST", "/plans", OPS, {"day": 7, "slots": 2}, key="plan")[0] == 201
        refuse = go("refuse", "POST", "/deployments/d1/scans", SCAN, {"day": 8, "packages": [{"package": "nope", "version": "1.0.0"}]}, key="refuse")
        assert refuse[0] == 409
        s_sum = c.call("GET", "/summary", OPS)[1]
        s_exp = c.call("GET", "/exposures?limit=500", OPS)[1]
        s_d1 = c.call("GET", "/deployments/d1", OPS)[1]
        r = s1srv_export = httpx.get(s1srv.url + "/_test/export", timeout=30, trust_env=False)
        assert r.status_code == 200
        doc = r.json()
    finally:
        s1srv.close()
    feed_tok = "feed-new" if sent["tok"][2][0] == 200 else FEED
    # ---- now the stage-2 service takes it over
    reset(bigcfg(1))
    s, _ = rawcall("POST", "/_test/import", body=doc)
    assert s == 204
    assert rawcall("GET", "/summary", OPS)[1] == s_sum
    # packages are all in plain: records carry it, and the content is otherwise the stage-1 one
    es = all_expos()
    assert [{k: v for k, v in e.items() if k != "ecosystem"} for e in es] == s_exp["exposures"]
    assert all(e["ecosystem"] == "plain" for e in es) and es
    d1 = dep2("d1")
    assert {k: v for k, v in d1.items() if k != "packages"} == {k: v for k, v in s_d1["deployment"].items() if k != "packages"}
    assert d1["packages"] == [{"ecosystem": "plain", "package": p["package"], "version": p["version"]} for p in s_d1["deployment"]["packages"]]
    a = expect(rawcall("GET", "/advisories/A1", OPS), 200)["advisory"]
    assert a["ecosystem"] == "plain" and a["exploited_day"] is None and a["published_day"] == 1
    # responses completed before the export repeat exactly as they were
    for name, (args, kw, resp) in sent.items():
        m, path = args[0], args[1]
        tok = args[2] if len(args) > 2 else None
        body = args[3] if len(args) > 3 else None
        if name == "tok":
            tok = OPS
        if tok == FEED and feed_tok != FEED:
            tok = feed_tok
        again = rawcall(m, path, tok, body, key=kw["key"])
        assert again == resp, (name, again, resp)
    # the quarter continues: highest day, one plan a day, tokens, new requests with ecosystems
    expect(rawcall("POST", "/plans", OPS, {"day": 7, "slots": 2}, key="late"), 409, "already_planned")
    expect(rawcall("POST", "/plans", OPS, {"day": 6, "slots": 2}, key="late1"), 409, "stale_time")
    expect(rawcall("POST", "/releases", feed_tok, {"package": "libz", "version": "3.0.0", "day": 6}, key="late2"), 409, "stale_time")
    if feed_tok != FEED:
        expect(rawcall("POST", "/releases", FEED, {"package": "libz", "version": "3.0.0", "day": 9}), 401, "unauthenticated")
    expect(rel("plain", "libz", "3.0.0", 9, tok=feed_tok), 201)
    expect(rel("heron", "libz", "1.0", 9, tok=feed_tok), 201)
    expect(rel(None, "libz", "3.0.0", 9, tok=feed_tok), 409, "already_released")
    j = expect(plan2(10, 5), 201)["plan"]
    assert all(u["ecosystem"] == "plain" for u in j["upgrades"])
    expect(plan2(10, 5), 409, "already_planned")


def test_import_of_a_stage_1_export_survives_restart(env):
    """A repeat is recognised after a restart of the container (also for completed responses taken over from stage 1)."""
    s1srv = build_s1_service()
    try:
        c = S1(s1srv.url)
        assert c.call("POST", "/_test/reset", body=CFG)[0] == 204
        r1 = c.call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, key="rk")
        assert r1[0] == 201
        doc = httpx.get(s1srv.url + "/_test/export", timeout=30, trust_env=False).json()
    finally:
        s1srv.close()
    assert rawcall("POST", "/_test/import", body=doc)[0] == 204
    env.kill9(); env.start()
    assert rawcall("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, key="rk") == r1
    expect(rel("plain", "libz", "1.0.0", 4), 409, "already_released")


# ------------------------------------------------------------------ dashboard

pw = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    p = pw.sync_playwright().start()
    b = p.chromium.launch()
    yield b
    b.close()
    p.stop()


SIZES = [("desktop", 1280, 800), ("phone", 375, 700)]
SUMMARY_IDS = ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"]


def seed_fleet():
    reset(bigcfg(3))
    d = Day()
    for e in ECOS:
        expect(rel(e, "lib", "1.0.0", d()), 201)
        expect(rel(e, "lib", "2.0.0", d()), 201)
    for i in range(68):
        e = ECOS[i % 4]
        sev = 95 if i % 5 == 0 else 50
        expect(adv("A%02d" % i, e, "lib", [rng(None, "2.0.0")], sev, 5, d()), 201)
    for dd in ("d000", "d001", "d002"):
        expect(scn(dd, [(e, "lib", "1.0.0") for e in ECOS], d()), 200)
    expect(rawcall("POST", "/advisories/A02/exploited", FEED, {"day": d()}), 200)
    expect(rawcall("POST", "/advisories/A05/exploited", FEED, {"day": d()}), 200)
    expect(rel("plain", "late", "1.0.0", d(40)), 201)       # pushes the clock past the short fix-by days


def want_rows(eco=""):
    es = all_expos(ecosystem=eco) if eco else all_expos()
    return es[:50]


def state_of(e):
    return "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"


def tid(page, x):
    return page.locator('[data-testid="%s"]' % x)


def until(fn, timeout=10.0):
    t = time.time()
    last = None
    while time.time() - t < timeout:
        try:
            last = fn()
            if last:
                return True
        except Exception as e:
            last = e
        time.sleep(0.15)
    raise AssertionError("timed out waiting: %r" % (last,))


def visible_fleet(page):
    return page.locator('[data-testid^="summary-"], [data-testid^="exposure-"]').evaluate_all(
        "els => els.filter(e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); "
        "return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; }).length")


def open_page(browser, env, w, h):
    ctx = browser.new_context(viewport={"width": w, "height": h})
    page = ctx.new_page()
    reqs = []
    page.on("request", lambda r: reqs.append(r.url))
    page.goto(env.url + "/dashboard")
    return ctx, page, reqs


def sign_in(page, token=OPS):
    tid(page, "dashboard-token").fill(token)
    tid(page, "dashboard-open").click()


def read_summary(page):
    return {k: tid(page, k).inner_text().strip() for k in SUMMARY_IDS}


def check_rows(page, eco=""):
    want = want_rows(eco)
    ids = ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in want]

    def kids():
        return page.locator('[data-testid="exposures"] > *').evaluate_all("els => els.map(e => e.getAttribute('data-testid'))")
    until(lambda: [k for k in kids() if k and k.startswith("exposure-")] == ids)
    for e in want[:50:7] + want[-2:]:
        base = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
        assert tid(page, base + "-package").inner_text().strip() == "%s %s" % (e["ecosystem"], e["package"])
        assert tid(page, base + "-version").inner_text().strip() == e["version"]
        assert tid(page, base + "-due").inner_text().strip() == str(e["fix_by"])
        assert tid(page, base + "-state").inner_text().strip() == state_of(e)
    return want


@pytest.fixture()
def fleet(env):
    seed_fleet()
    return env


def test_dashboard_is_served_without_token_and_loads_nothing_external(fleet, browser):
    """GET /dashboard serves a page for the operations team and needs no token. It is served by the service itself and loads nothing from any other host."""
    r = httpx.get(fleet.url + "/dashboard", trust_env=False)
    assert r.status_code == 200 and "html" in r.headers.get("content-type", "").lower()
    for m in re.finditer(r'(?:src|href|action)\s*=\s*["\']?\s*(?:https?:)?//([^/"\'\s>]+)', r.text):
        assert m.group(1) == fleet.url.split("//")[1], "external reference %s" % m.group(0)
    assert not re.search(r'@import\s+(?:url\()?["\']?(?:https?:)?//', r.text)
    ctx, page, reqs = open_page(browser, fleet, 1280, 800)
    sign_in(page)
    until(lambda: tid(page, "summary-day").is_visible())
    page.wait_for_timeout(500)
    host = fleet.url
    assert reqs and all(u.startswith(host) or u.startswith("data:") or u.startswith("blob:") or u.startswith("about:") for u in reqs), \
        [u for u in reqs if not u.startswith(host)]
    ctx.close()


@pytest.mark.parametrize("name,w,h", SIZES)
def test_dashboard_hidden_until_opened_and_wrong_token(fleet, browser, name, w, h):
    """Before dashboard-open succeeds, no summary-* or exposure-* element is visible. dashboard-error is visible, with a message, when the token is not the ops token. No part of the fleet is shown with it."""
    ctx, page, _ = open_page(browser, fleet, w, h)
    for x in ("dashboard-token", "dashboard-open"):
        assert tid(page, x).is_visible(), x
    assert visible_fleet(page) == 0
    assert not tid(page, "dashboard-error").count() or not tid(page, "dashboard-error").is_visible()
    for bad in ("wrong-token", FEED, T1, ""):
        sign_in(page, bad)
        until(lambda: tid(page, "dashboard-error").is_visible())
        assert tid(page, "dashboard-error").inner_text().strip() != ""
        assert visible_fleet(page) == 0
    ctx.close()


@pytest.mark.parametrize("name,w,h", SIZES)
def test_dashboard_shows_the_fleet(fleet, browser, name, w, h):
    """summary-*: the five fields of GET /summary, each as a plain decimal integer. exposures: its children are the exposure rows: the first 50 exposures of GET /exposures in the chosen ecosystem, in that order."""
    ctx, page, _ = open_page(browser, fleet, w, h)
    sign_in(page)
    s = summ()
    until(lambda: tid(page, "summary-risk").is_visible())
    until(lambda: read_summary(page) == {"summary-day": str(s["day"]), "summary-open-exposures": str(s["open_exposures"]),
                                          "summary-overdue": str(s["overdue"]), "summary-exploited-open": str(s["exploited_open"]),
                                          "summary-risk": str(s["risk"])})
    for k, v in read_summary(page).items():
        assert re.fullmatch(r"0|[1-9][0-9]*", v), (k, v)
    assert s["open_exposures"] == 204 and s["overdue"] > 0 and s["exploited_open"] > 0
    rows = check_rows(page)
    assert len(rows) == 50
    assert {state_of(e) for e in rows} >= {"open", "exploited", "overdue"} or {state_of(e) for e in rows} >= {"exploited", "overdue"}
    assert not tid(page, "dashboard-error").count() or not tid(page, "dashboard-error").is_visible()
    # the controls are all usable at this width: inside the viewport, not cut off
    for x in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
        bb = tid(page, x).bounding_box()
        assert bb and bb["x"] >= -1 and bb["x"] + bb["width"] <= w + 1, (name, x, bb)
    ctx.close()


@pytest.mark.parametrize("name,w,h", SIZES)
def test_dashboard_ecosystem_filter_and_refresh(fleet, browser, name, w, h):
    """exposures-ecosystem: select with five options (the empty string and the four ecosystems). Choosing one shows the matching exposures. dashboard-refresh reads the fleet again, keeping the token and the ecosystem filter."""
    ctx, page, _ = open_page(browser, fleet, w, h)
    sign_in(page)
    until(lambda: tid(page, "summary-day").is_visible())
    vals = tid(page, "exposures-ecosystem").locator("option").evaluate_all("els => els.map(e => e.value)")
    assert sorted(vals) == sorted(["", "plain", "wren", "heron", "crane"]), vals
    assert tid(page, "exposures-ecosystem").evaluate("e => e.tagName") == "SELECT"
    for eco in ("heron", "crane", "", "wren", "plain"):
        tid(page, "exposures-ecosystem").select_option(value=eco)
        check_rows(page, eco)
        if eco:
            rows = tid(page, "exposures").locator("> *").evaluate_all("els => els.map(e => e.getAttribute('data-testid'))")
            for r in rows:
                if r and r.startswith("exposure-"):
                    assert tid(page, r + "-package").inner_text().startswith(eco + " ")
    # refresh keeps the filter and token and rereads the fleet
    tid(page, "exposures-ecosystem").select_option(value="heron")
    check_rows(page, "heron")
    before = [e for e in want_rows("heron")]
    victim = before[0]
    expect(scn(victim["deployment_id"], [(e, "lib", "1.0.0") for e in ECOS if e != "heron"], summ()["day"]), 200)   # stops running heron lib
    tid(page, "dashboard-refresh").click()
    until(lambda: not tid(page, "exposure-%s/%s" % (victim["deployment_id"], victim["advisory_id"])).count())
    check_rows(page, "heron")
    assert tid(page, "exposures-ecosystem").input_value() == "heron"
    s = summ()
    until(lambda: tid(page, "summary-open-exposures").inner_text().strip() == str(s["open_exposures"]))
    assert visible_fleet(page) > 0
    # a wrong token afterwards hides the fleet again
    tid(page, "dashboard-token").fill("not-the-token")
    tid(page, "dashboard-open").click()
    until(lambda: tid(page, "dashboard-error").is_visible())
    assert visible_fleet(page) == 0
    sign_in(page)
    until(lambda: tid(page, "summary-day").is_visible())
    until(lambda: not tid(page, "dashboard-error").count() or not tid(page, "dashboard-error").is_visible())
    ctx.close()


def test_dashboard_empty_fleet(env, browser):
    """exposures: Container whose children are the exposure rows (none when nothing is exposed); the summary is all zeros."""
    ctx, page, _ = open_page(browser, env, 1280, 800)
    sign_in(page)
    until(lambda: tid(page, "summary-day").is_visible())
    until(lambda: read_summary(page) == {k: "0" for k in SUMMARY_IDS})
    kids = page.locator('[data-testid="exposures"] > [data-testid^="exposure-"]').count()
    assert kids == 0
    ctx.close()


def test_dashboard_refresh_before_open_shows_nothing(fleet, browser):
    """Before dashboard-open succeeds, no summary-* or exposure-* element is visible (pressing dashboard-refresh first does not open the fleet)."""
    ctx, page, _ = open_page(browser, fleet, 1280, 800)
    tid(page, "dashboard-token").fill(OPS)
    tid(page, "dashboard-refresh").click(force=True)
    page.wait_for_timeout(1500)
    assert visible_fleet(page) == 0
    ctx.close()


def test_dashboard_integers_are_exact(env, browser):
    """summary-*: the five fields of GET /summary, each as a plain decimal integer (days beyond 2^53 stay exact)."""
    big = 9007199254740993
    expect(rel("plain", "libz", "1.0.0", big), 201)
    assert summ()["day"] == big
    for w, h in ((1280, 800), (390, 700)):
        ctx, page, _ = open_page(browser, env, w, h)
        sign_in(page)
        until(lambda: tid(page, "summary-day").is_visible())
        until(lambda: tid(page, "summary-day").inner_text().strip() == str(big))
        ctx.close()


@pytest.mark.parametrize("name,w,h", SIZES)
def test_dashboard_filter_chosen_while_loading(fleet, browser, name, w, h):
    """exposures-ecosystem: Choosing one shows the matching exposures (also when it is chosen while the first load is still pending)."""
    ctx, page, _ = open_page(browser, fleet, w, h)
    held = []
    page.route(re.compile(r".*/(summary|exposures)(\?.*)?$"), lambda route: held.append(route))
    sign_in(page)
    until(lambda: len(held) > 0)
    tid(page, "exposures-ecosystem").select_option(value="crane")
    page.wait_for_timeout(300)
    page.unroute(re.compile(r".*/(summary|exposures)(\?.*)?$"))
    for r in list(held):
        try:
            r.continue_()
        except Exception:
            pass
    until(lambda: tid(page, "summary-day").is_visible())
    assert tid(page, "exposures-ecosystem").input_value() == "crane"
    check_rows(page, "crane")
    rows = tid(page, "exposures").locator("> *").evaluate_all("els => els.map(e => e.getAttribute('data-testid'))")
    assert all(tid(page, r + "-package").inner_text().startswith("crane ") for r in rows if r and r.startswith("exposure-"))
    ctx.close()
