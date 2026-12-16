import json
import os
import subprocess
import sys
import unittest

from tests.harness import RESET, Client

STAGE_1 = os.path.join(os.path.dirname(__file__), "..", "..", "stage-1")


def release(c, eco, package, *versions, day=0):
    return [c.post("/releases", "feed", {"ecosystem": eco, "package": package, "version": v, "day": day})
            for v in versions]


def advisory(c, adv_id, eco, package, fixed, severity=50, introduced=None, day=0):
    return c.post("/advisories", "feed", {
        "advisory_id": adv_id, "ecosystem": eco, "package": package, "severity": severity,
        "ranges": [{"introduced": introduced, "fixed": fixed}], "likelihood": 10, "day": day})


def scan(c, dep, *running, day=0):
    return c.post("/deployments/%s/scans" % dep, "scan", {"day": day, "packages": [
        {"ecosystem": e, "package": p, "version": v} for e, p, v in running]})


def fresh(deployments=3):
    c = Client()
    c.reset({**RESET, "deployments": [
        {"deployment_id": "d%d" % i, "team_id": "t1" if i % 2 else "t2", "criticality": 3,
         "windows": list(range(7))} for i in range(1, deployments + 1)]})
    return c


class EcosystemTest(unittest.TestCase):
    def test_a_package_is_its_ecosystem_and_name(self):
        c = fresh()
        self.assertEqual(release(c, "wren", "libz", "1.0.0")[0][1]["release"],
                         {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []})
        self.assertEqual(c.post("/releases", "feed", {"package": "libz", "version": "1.0.0", "day": 0})[0], 201)
        self.assertEqual(scan(c, "d1", ("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"))[0], 200)
        _, body = c.call("GET", "/deployments/d1", "ops")
        self.assertEqual([(p["ecosystem"], p["package"]) for p in body["deployment"]["packages"]],
                         [("plain", "libz"), ("wren", "libz")])
        self.assertEqual(scan(c, "d1", ("crane", "libz", "1.0"))[1]["error"]["code"], "unknown_release")

    def test_unknown_ecosystem_is_422_everywhere(self):
        c = fresh()
        for bad in ("pip", "", None, 3, ["wren"]):
            self.assertEqual(c.post("/releases", "feed", {"ecosystem": bad, "package": "a", "version": "1.0.0", "day": 0})[0], 422)
            self.assertEqual(c.post("/yanks", "feed", {"ecosystem": bad, "package": "a", "version": "1.0.0", "day": 0})[0], 422)
            self.assertEqual(c.post("/advisories", "feed", {"ecosystem": bad, "advisory_id": "A", "package": "a", "ranges": [
                {"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 0})[0], 422)
            self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 0, "packages": [
                {"ecosystem": bad, "package": "a", "version": "1.0.0"}]})[0], 422)
        self.assertEqual(c.call("GET", "/exposures?ecosystem=pip", "ops")[0], 422)

    def test_one_version_written_two_ways(self):
        c = fresh()
        release(c, "heron", "libz", "2.0")
        self.assertEqual(release(c, "heron", "libz", "2.0.0")[0][1]["error"]["code"], "already_released")
        self.assertEqual(release(c, "heron", "libz", "0!2.0")[0][0], 409)
        status, body = scan(c, "d1", ("heron", "libz", "2.0.0"))
        self.assertEqual((status, body["deployment"]["packages"][0]["version"]), (200, "2.0.0"))
        self.assertEqual(release(c, "heron", "libz", "x" * 65)[0][0], 422)
        self.assertEqual(release(c, "crane", "libz", "1-2-3")[0][0], 422)
        self.assertEqual(release(c, "wren", "libz", "1.0.0-01")[0][0], 422)

    def test_ranges_use_the_ecosystem_order(self):
        c = fresh()
        release(c, "crane", "libq", "1.0~rc1-1", "1.0-1", "1.0+dfsg-1")
        self.assertEqual(advisory(c, "A1", "crane", "libq", "1.0-1")[0], 201)
        scan(c, "d1", ("crane", "libq", "1.0~rc1-1"))
        scan(c, "d2", ("crane", "libq", "0:1.0-1"))
        scan(c, "d3", ("crane", "libq", "1.0+dfsg-1"))
        _, body = c.call("GET", "/exposures", "ops")
        self.assertEqual([(e["deployment_id"], e["version"], e["ecosystem"]) for e in body["exposures"]],
                         [("d1", "1.0~rc1-1", "crane")])
        self.assertEqual(advisory(c, "A2", "crane", "libq", "1.0-1", introduced="1.0-1")[0], 422)
        _, adv = c.call("GET", "/advisories/A1", "ops")
        self.assertEqual(adv["advisory"]["ranges"], [{"introduced": None, "fixed": "1.0-1"}])
        self.assertEqual(adv["advisory"]["ecosystem"], "crane")

    def test_exposure_version_follows_the_latest_scan_text(self):
        c = fresh()
        release(c, "heron", "libz", "1.0", "2.0")
        advisory(c, "A1", "heron", "libz", "2.0")
        scan(c, "d1", ("heron", "libz", "1.0"))
        scan(c, "d1", ("heron", "libz", "1.0.0"), day=1)
        _, body = c.call("GET", "/exposures?ecosystem=heron", "ops")
        self.assertEqual((body["exposures"][0]["version"], body["exposures"][0]["opened_day"]), ("1.0.0", 0))
        self.assertEqual(c.call("GET", "/exposures?ecosystem=wren", "ops")[1]["exposures"], [])


class PlanSlotsTest(unittest.TestCase):
    def setUp(self):
        self.c = fresh(4)
        release(self.c, "crane", "libq", "1.0-1", "1.0-2")
        advisory(self.c, "A1", "crane", "libq", "1.0-2")
        for d in ("d1", "d2", "d3"):
            scan(self.c, d, ("crane", "libq", "1.0-1"))

    def test_upgrades_to_one_version_share_a_slot(self):
        _, body = self.c.post("/plans", "ops", {"day": 0, "slots": 1})
        self.assertEqual(sorted(u["deployment_id"] for u in body["plan"]["upgrades"]), ["d1", "d2", "d3"])

    def test_plain_upgrades_take_a_slot_each(self):
        c = fresh()
        release(c, "plain", "lib", "1.0.0", "2.0.0")
        advisory(c, "A1", "plain", "lib", "2.0.0")
        for d in ("d1", "d2", "d3"):
            scan(c, d, ("plain", "lib", "1.0.0"))
        _, body = c.post("/plans", "ops", {"day": 0, "slots": 2})
        self.assertEqual(len(body["plan"]["upgrades"]), 2)

    def test_the_upgrade_names_the_release_as_released(self):
        c = fresh()
        release(c, "heron", "libz", "1.0", "2.0.post0", "3.0.0")
        advisory(c, "A1", "heron", "libz", "2.0")
        scan(c, "d1", ("heron", "libz", "1.0.0"))
        _, body = c.post("/plans", "ops", {"day": 0, "slots": 1})
        self.assertEqual(body["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "3.0.0"}])


class YankTest(unittest.TestCase):
    def test_a_yanked_release_is_never_planned(self):
        c = fresh()
        release(c, "wren", "libz", "1.0.0", "1.1.0", "1.2.0")
        advisory(c, "A1", "wren", "libz", "1.1.0")
        scan(c, "d1", ("wren", "libz", "1.0.0"))
        status, body = c.post("/yanks", "feed", {"ecosystem": "wren", "package": "libz", "version": "1.1.0+x", "day": 3})
        self.assertEqual((status, body), (200, {"yank": {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 3}}))
        self.assertEqual(c.post("/yanks", "feed", {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 3})[1]
                         ["error"]["code"], "already_yanked")
        self.assertEqual(c.post("/yanks", "feed", {"package": "nope", "version": "1.0.0", "day": 3})[1]["error"]["code"],
                         "unknown_release")
        _, plan = c.post("/plans", "ops", {"day": 3, "slots": 1})
        self.assertEqual([u["version"] for u in plan["plan"]["upgrades"]], ["1.2.0"])
        self.assertEqual(scan(c, "d2", ("wren", "libz", "1.1.0"), day=4)[0], 200)

    def test_a_yank_answers_with_the_release_as_released(self):
        c = fresh()
        release(c, "heron", "libz", "2.0")
        _, body = c.post("/yanks", "feed", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9})
        self.assertEqual(body["yank"]["version"], "2.0")

    def test_only_the_feed_yanks_and_a_key_is_needed(self):
        c = fresh()
        release(c, "plain", "libz", "1.0.0")
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(c.post("/yanks", "ops", body)[0], 403)
        self.assertEqual(c.call("POST", "/yanks", "feed", body)[0], 422)


class FreezeTest(unittest.TestCase):
    def test_a_frozen_deployment_has_no_upgrade(self):
        c = fresh()
        release(c, "plain", "libz", "1.0.0", "1.1.0")
        advisory(c, "A1", "plain", "libz", "1.1.0")
        scan(c, "d1", ("plain", "libz", "1.0.0"))
        scan(c, "d2", ("plain", "libz", "1.0.0"))
        status, body = c.post("/freezes", "tt1", {"deployment_id": "d1", "from": 2, "until": 4, "day": 0})
        self.assertEqual((status, body), (201, {"freeze": {"deployment_id": "d1", "from": 2, "until": 4, "day": 0}}))
        for day, frozen in ((1, False), (2, True), (4, True), (5, False)):
            _, plan = c.post("/plans", "ops", {"day": day, "slots": 5})
            self.assertEqual("d1" in [u["deployment_id"] for u in plan["plan"]["upgrades"]], not frozen, day)

    def test_who_may_freeze_what(self):
        c = fresh()
        body = {"deployment_id": "d2", "from": 1, "until": 1, "day": 0}
        self.assertEqual(c.post("/freezes", "tt1", body)[1]["error"]["code"], "not_found")
        self.assertEqual(c.post("/freezes", "tt2", body)[0], 201)
        self.assertEqual(c.post("/freezes", "ops", {**body, "deployment_id": "zz"})[0], 404)
        self.assertEqual(c.post("/freezes", "feed", body)[0], 403)
        for bad in ({"from": 0, "day": 1}, {"until": 0, "from": 1}, {"from": "1"}, {"extra": 1}):
            self.assertEqual(c.post("/freezes", "ops", {**body, **bad})[0], 422, bad)


class RestartTest(unittest.TestCase):
    def test_everything_survives_a_restart_and_an_export(self):
        c = fresh()
        release(c, "heron", "libz", "1.0", "2.0", "2.1")
        advisory(c, "A1", "heron", "libz", "2.0")
        scan(c, "d1", ("heron", "libz", "1.0.0"))
        c.post("/yanks", "feed", {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 1})
        c.post("/freezes", "ops", {"deployment_id": "d2", "from": 1, "until": 9, "day": 1})
        first = c.post("/plans", "ops", {"day": 2, "slots": 2})
        before = c.call("GET", "/_test/export")
        c.open()
        self.assertEqual(c.call("GET", "/_test/export"), before)
        self.assertEqual(Client().call("POST", "/_test/import", body=before[1])[0], 204)
        self.assertEqual([u["version"] for u in first[1]["plan"]["upgrades"]], ["2.0"])


class LargeNumberTest(unittest.TestCase):
    def test_days_beyond_a_float_stay_exact(self):
        big = 9007199254740993
        c = fresh()
        release(c, "plain", "libz", "1.0.0", "2.0.0", day=big)
        advisory(c, "A1", "plain", "libz", "2.0.0", day=big)
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=big)
        self.assertEqual(c.call("GET", "/summary", "ops")[1], {
            "day": big, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 50})
        self.assertEqual(c.call("GET", "/exposures", "ops")[1]["exposures"][0]["fix_by"], big + 90)
        c.open()
        self.assertEqual(c.call("GET", "/summary", "ops")[1]["day"], big)
        _, doc = c.call("GET", "/_test/export")
        other = Client()
        other.call("POST", "/_test/import", body=doc)
        self.assertEqual(other.call("GET", "/summary", "ops")[1]["day"], big)


class DashboardTest(unittest.TestCase):
    def test_the_page_is_served_without_a_token_and_loads_nothing_elsewhere(self):
        c = Client()
        status, page = c.service.handle("GET", "/dashboard", {}, b"")
        self.assertEqual(status, 200)
        html = page.data.decode()
        for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                       "summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open",
                       "summary-risk", "exposures-ecosystem", "exposures"):
            self.assertIn('data-testid="%s"' % testid, html)
        self.assertNotIn("http://", html.replace("http://www.w3.org", ""))
        self.assertNotIn("https://", html)
        for name in ("IBMPlexMono-Regular.ttf", "IBMPlexMono-SemiBold.ttf"):
            self.assertEqual(c.service.handle("GET", "/dashboard/" + name, {}, b"")[0], 200)


@unittest.skipUnless(os.path.isdir(STAGE_1), "stage-1 sources not present")
class StageOneImportTest(unittest.TestCase):
    SCRIPT = """
import json, sys, tempfile
sys.path.insert(0, %r)
from tests.harness import Client, RESET
c = Client()
c.reset()
for v in ("1.0.0", "1.1.0", "1.2.0"):
    c.post("/releases", "feed", {"package": "libz", "version": v, "day": 0}, key="rel" + v)
c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 5, "day": 1,
       "ranges": [{"introduced": None, "fixed": "1.2.0"}]}, key="adv")
c.post("/deployments/d1/scans", "scan", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, key="scan")
c.post("/plans", "ops", {"day": 2, "slots": 3}, key="plan")
c.post("/tokens", "ops", {"team_id": "t1", "token": "newer", "day": 3}, key="tok")
print(json.dumps({"export": c.call("GET", "/_test/export")[1],
                  "plan": c.post("/plans", "ops", {"day": 2, "slots": 3}, key="plan")}))
"""

    def test_a_stage_one_export_continues_here(self):
        out = subprocess.run([sys.executable, "-c", self.SCRIPT % os.path.abspath(STAGE_1)], capture_output=True,
                             text=True, cwd=STAGE_1, check=True).stdout
        made = json.loads(out)
        c = Client()
        self.assertEqual(c.call("POST", "/_test/import", body=made["export"])[0], 204)
        self.assertEqual(c.post("/plans", "ops", {"day": 2, "slots": 3}, key="plan"), (201, made["plan"][1]))
        self.assertEqual(c.call("GET", "/deployments/d1", "newer")[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        _, exposures = c.call("GET", "/exposures", "ops")
        self.assertEqual([(e["ecosystem"], e["version"], e["opened_day"]) for e in exposures["exposures"]],
                         [("plain", "1.0.0", 1)])
        _, plan = c.post("/plans", "ops", {"day": 7, "slots": 3})
        self.assertEqual(plan["plan"]["upgrades"][0]["version"], "1.2.0")
        tampered = json.loads(out)["export"]
        tampered["scans"] = []
        self.assertEqual(c.call("POST", "/_test/import", body=tampered)[0], 422)
        _, mine = c.call("GET", "/_test/export")
        self.assertEqual(Client().call("POST", "/_test/import", body=mine)[0], 204)


if __name__ == "__main__":
    unittest.main()
