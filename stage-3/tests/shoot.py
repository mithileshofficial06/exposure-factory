"""Dashboard in a real browser at desktop and phone widths: python tests/shoot.py OUTDIR (needs playwright)."""
import json
import os
import sys
import tempfile
import threading
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from playwright.sync_api import sync_playwright  # noqa: E402

from app.journal import Journal  # noqa: E402
from app.server import Server, make_handler  # noqa: E402
from app.service import Service  # noqa: E402


def start():
    server = Server(("127.0.0.1", 0), make_handler(Service(Journal(tempfile.mkdtemp()))))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d" % server.server_address[1]


def post(base, path, token, body, key=None):
    req = urllib.request.Request(base + path, method="POST", data=json.dumps(body).encode())
    for name, value in (("Authorization", token and "Bearer " + token), ("Idempotency-Key", key)):
        if value:
            req.add_header(name, value)
    try:
        return urllib.request.urlopen(req).status
    except urllib.error.HTTPError as err:
        return err.code


def seed(base):
    post(base, "/_test/reset", None, {
        "teams": [{"team_id": "t1", "token": "tt1"}],
        "deployments": [{"deployment_id": "payments-%02d" % i, "team_id": "t1", "criticality": 1 + i % 5,
                         "windows": [i % 7]} for i in range(8)],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
    libs = [("wren", "libz", "1.0.0", "1.2.0"), ("heron", "libq", "2.0", "2.1"), ("crane", "libx", "1.0-1", "1.0-2"),
            ("plain", "libp", "1.0.0", "1.1.0")]
    for n, (eco, name, old, new) in enumerate(libs):
        for v in (old, new):
            post(base, "/releases", "feed", {"ecosystem": eco, "package": name, "version": v, "day": 0}, "r%d%s" % (n, v))
    for n, (eco, name, old, new) in enumerate(libs):
        post(base, "/advisories", "feed", {"advisory_id": "ADV-%d" % n, "ecosystem": eco, "package": name,
             "ranges": [{"introduced": None, "fixed": new}], "severity": [95, 75, 45, 20][n], "likelihood": 100,
             "day": 1}, "a%d" % n)
    for i in range(8):
        post(base, "/deployments/payments-%02d/scans" % i, "scan", {"day": 2, "packages": [
            {"ecosystem": e, "package": p, "version": old} for e, p, old, _ in libs[: 1 + i % 4]]}, "s%d" % i)
    post(base, "/advisories/ADV-0/exploited", "feed", {"day": 40}, "x0")


def main(out):
    base = start()
    seed(base)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for name, size in (("desktop", (1280, 800)), ("phone", (390, 800))):
            page = browser.new_page(viewport={"width": size[0], "height": size[1]})
            page.goto(base + "/dashboard")
            page.screenshot(path=os.path.join(out, name + "-1-idle.png"), full_page=True)
            page.get_by_test_id("dashboard-token").fill("wrong")
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("dashboard-error").wait_for()
            page.screenshot(path=os.path.join(out, name + "-2-error.png"), full_page=True)
            page.get_by_test_id("dashboard-token").fill("ops")
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("summary-day").wait_for()
            page.screenshot(path=os.path.join(out, name + "-3-open.png"), full_page=True)
            page.get_by_test_id("exposures-ecosystem").select_option("heron")
            page.wait_for_function("document.querySelectorAll('[data-testid=exposures] > div').length > 0")
            page.screenshot(path=os.path.join(out, name + "-4-heron.png"), full_page=True)
            rows = page.locator("[data-testid=exposures] > div").count()
            print(name, "heron rows", rows, "font", page.evaluate("getComputedStyle(document.body).fontFamily"),
                  "fonts ready", page.evaluate("document.fonts.check('15px \"Plex Mono\"')"))
            page.close()
        browser.close()


if __name__ == "__main__":
    main(sys.argv[1])
