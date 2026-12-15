"""The dashboard in Chromium. Needs playwright (the dark-factory virtualenv has it); skipped without it.

    python -m unittest tests.test_dashboard_browser   (with the dark-factory virtualenv python)
"""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover
    sync_playwright = None

from app.journal import Journal
from app.server import Server, make_handler
from app.service import Service

BIG_DAY = 9007199254740993  # one more than a JavaScript number can hold exactly
WIDTHS = (390, 1280)


def post(base, path, token, body, key="k"):
    req = urllib.request.Request(base + path, method="POST", data=json.dumps(body).encode())
    for name, value in (("Authorization", token and "Bearer " + token), ("Idempotency-Key", key)):
        if value:
            req.add_header(name, value)
    try:
        return urllib.request.urlopen(req).status
    except urllib.error.HTTPError as err:
        return err.code


@unittest.skipUnless(sync_playwright, "playwright is not installed")
class DashboardBrowserTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server = Server(("127.0.0.1", 0), make_handler(Service(Journal(tempfile.mkdtemp()))))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.server, cls.base = server, "http://127.0.0.1:%d" % server.server_address[1]
        cls.playwright = sync_playwright().start()
        try:
            cls.browser = cls.playwright.chromium.launch()
        except Exception as problem:  # no browser installed for this interpreter
            cls.playwright.stop()
            server.shutdown()
            raise unittest.SkipTest("chromium is not available: %s" % str(problem)[:60])

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()

    def seed(self, package="libz", version="1.0.0", newer="9.0.0", ecosystem="plain", day=0):
        post(self.base, "/_test/reset", None, {
            "teams": [{"team_id": "t1", "token": "tt"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [1]}],
            "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
        for number, text in enumerate((version, newer)):
            post(self.base, "/releases", "feed", {"ecosystem": ecosystem, "package": package, "version": text,
                                                  "day": day}, "r%d" % number)
        post(self.base, "/advisories", "feed", {
            "advisory_id": "A1", "ecosystem": ecosystem, "package": package, "severity": 75, "likelihood": 1,
            "ranges": [{"introduced": None, "fixed": newer}],
            "day": day}, "a")
        post(self.base, "/deployments/d1/scans", "scan", {"day": day, "packages": [
            {"ecosystem": ecosystem, "package": package, "version": version}]}, "s")

    def page(self, width=1280):
        page = self.browser.new_page(viewport={"width": width, "height": 800})
        self.addCleanup(page.close)
        page.goto(self.base + "/dashboard")
        return page

    @staticmethod
    def fleet_visible(page):
        return page.locator("[data-testid^=summary-]:visible, [data-testid^=exposure-]:visible").count() > 0

    def test_refresh_shows_nothing_until_an_open_has_succeeded(self):
        self.seed()
        for width in WIDTHS:
            page = self.page(width)
            page.get_by_test_id("dashboard-token").fill("ops")
            self.assertTrue(page.get_by_test_id("dashboard-refresh").is_disabled())
            page.evaluate("document.querySelector('[data-testid=dashboard-refresh]').click()")
            page.wait_for_timeout(300)
            self.assertFalse(self.fleet_visible(page))
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("summary-day").wait_for()
            self.assertFalse(page.get_by_test_id("dashboard-refresh").is_disabled())

    def test_a_failed_open_leaves_nothing_visible(self):
        self.seed()
        page = self.page()
        page.get_by_test_id("dashboard-token").fill("ops")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for()
        page.get_by_test_id("dashboard-token").fill("wrong")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("dashboard-error").wait_for()
        self.assertFalse(self.fleet_visible(page))
        self.assertTrue(page.get_by_test_id("dashboard-refresh").is_disabled())

    def test_numbers_beyond_a_javascript_number_are_shown_exactly(self):
        self.seed(day=BIG_DAY)
        page = self.page()
        page.get_by_test_id("dashboard-token").fill("ops")
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for()
        self.assertEqual(page.get_by_test_id("summary-day").inner_text().strip(), str(BIG_DAY))
        self.assertEqual(page.get_by_test_id("exposure-d1/A1-due").inner_text().strip(), str(BIG_DAY + 30))
        for name, want in (("open-exposures", "1"), ("overdue", "0"), ("exploited-open", "0"),
                           ("risk", str(2 * 75))):
            self.assertEqual(page.get_by_test_id("summary-" + name).inner_text().strip(), want)

    def test_long_values_wrap_and_never_push_the_state_off_screen(self):
        package, version = "a" * 64, "1.0.0-" + "b" * 58
        self.seed(package=package, version=version, newer="1.0.0-" + "c" * 58, ecosystem="wren")
        for width in WIDTHS:
            page = self.page(width)
            page.get_by_test_id("dashboard-token").fill("ops")
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("summary-day").wait_for()
            self.assertEqual(page.get_by_test_id("exposure-d1/A1-package").inner_text().strip(), "wren " + package)
            self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), width)
            box = page.get_by_test_id("exposure-d1/A1-state").bounding_box()
            self.assertLessEqual(box["x"] + box["width"], width)
            self.assertGreaterEqual(box["x"], 0)

    def held_page(self, width):
        """A page whose next two responses (summary and exposures) wait until `release` is called."""
        page = self.page(width)
        state = {"hold": False, "held": []}

        def handler(route):
            if state["hold"] and len(state["held"]) < 2:
                state["held"].append(route)
            else:
                route.continue_()

        page.route("**/summary", handler)
        page.route("**/exposures*", handler)

        def hold():
            state["held"].clear()
            state["hold"] = True

        def release():
            for route in state["held"]:
                route.continue_()
            state["hold"] = False

        def both_held():
            for _ in range(100):
                if len(state["held"]) == 2:
                    return
                page.wait_for_timeout(50)
            raise AssertionError("the requests were not made")

        return page, hold, both_held, release

    def agree(self, page, ecosystem, rows):
        page.wait_for_function("document.querySelector('[data-testid=dashboard-open]').disabled === false")
        self.assertEqual(page.get_by_test_id("exposures-ecosystem").input_value(), ecosystem)
        self.assertEqual(page.locator("[data-testid=exposures] > div").count(), rows)
        self.assertEqual(page.locator("#empty").is_visible(), rows == 0)

    def test_a_filter_chosen_while_the_first_load_is_pending_is_applied(self):
        self.seed(ecosystem="wren")
        for width in WIDTHS:
            page, hold, both_held, release = self.held_page(width)
            page.get_by_test_id("dashboard-token").fill("ops")
            hold()
            page.get_by_test_id("dashboard-open").click()
            both_held()
            page.get_by_test_id("exposures-ecosystem").select_option("crane")
            release()
            page.get_by_test_id("summary-day").wait_for()
            self.agree(page, "crane", 0)
            page.get_by_test_id("exposures-ecosystem").select_option("wren")
            page.locator("[data-testid=exposures] > div").first.wait_for()
            self.agree(page, "wren", 1)

    def test_a_filter_chosen_while_a_refresh_is_pending_is_applied(self):
        self.seed(ecosystem="wren")
        for width in WIDTHS:
            page, hold, both_held, release = self.held_page(width)
            page.get_by_test_id("dashboard-token").fill("ops")
            page.get_by_test_id("dashboard-open").click()
            page.locator("[data-testid=exposures] > div").first.wait_for()
            hold()
            page.get_by_test_id("dashboard-refresh").click()
            both_held()
            page.get_by_test_id("exposures-ecosystem").select_option("crane")
            release()
            page.locator("#empty").wait_for()
            page.wait_for_timeout(300)
            self.agree(page, "crane", 0)

    def test_loading_is_announced(self):
        page = self.page()
        self.assertEqual(page.locator("[role=status][aria-live=polite]").count(), 1)


if __name__ == "__main__":
    unittest.main()
