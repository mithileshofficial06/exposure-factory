import json
import os
import random
import unittest

from app import versions
from app.model import in_ranges
from tests.harness import RESET, Client


def release(c, package, version, day=0):
    return c.post("/releases", "feed", {"package": package, "version": version, "day": day})


def advisory(c, adv_id, package, ranges, severity=50, day=0, likelihood=100):
    return c.post("/advisories", "feed", {"advisory_id": adv_id, "package": package, "ranges": ranges,
                                          "severity": severity, "likelihood": likelihood, "day": day})


def scan(c, dep, packages, day):
    return c.post("/deployments/%s/scans" % dep, "scan", {"day": day, "packages": [
        {"package": p, "version": v} for p, v in packages]})


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.c = Client()
        self.assertEqual(self.c.reset()[0], 204)
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            release(self.c, "libz", v)

    def test_auth_order(self):
        self.assertEqual(self.c.call("GET", "/summary")[0], 401)
        self.assertEqual(self.c.call("GET", "/summary", "feed")[0], 403)
        self.assertEqual(self.c.call("GET", "/deployments/zz", "tt1")[0], 404)
        self.assertEqual(self.c.call("GET", "/deployments/d2", "tt1")[0], 404)
        self.assertEqual(self.c.call("POST", "/releases", "feed", {"package": "A"}, "k")[0], 422)

    def test_versions(self):
        for bad in ("01.0.0", "1.0", "1.0.0.0", "1.0.x", "1234567890.0.0", " 1.0.0", "1.0.0\n", 5):
            self.assertEqual(release(self.c, "libz", bad)[0], 422, bad)
        self.assertEqual(release(self.c, "libz", "1.10.0")[0], 201)
        self.assertEqual(release(self.c, "libz", "1.10.0")[1]["error"]["code"], "already_released")

    def test_exposure_lifecycle_and_summary(self):
        scan(self.c, "d1", [("libz", "1.0.0")], 1)
        status, _ = advisory(self.c, "A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 3)
        self.assertEqual(status, 201)
        _, body = self.c.call("GET", "/exposures", "tt1")
        self.assertEqual(body["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["libz"],
            "opened_day": 3, "fix_by": 33, "exploited": False, "overdue": False,
            "accepted_until": None}])
        self.assertEqual(self.c.call("GET", "/exposures", "tt2")[1]["exposures"], [])
        self.c.post("/advisories/A1/exploited", "feed", {"day": 9})
        _, summary = self.c.call("GET", "/summary", "ops")
        self.assertEqual(summary, {"day": 9, "open_exposures": 1, "overdue": 0,
                                   "exploited_open": 1, "risk": 3 * 75 * 10})
        scan(self.c, "d1", [("libz", "1.1.0")], 10)  # still inside the range: same exposure
        self.assertEqual(self.c.call("GET", "/exposures", "ops")[1]["exposures"][0]["opened_day"], 3)
        scan(self.c, "d1", [("libz", "1.2.0")], 11)
        self.assertEqual(self.c.call("GET", "/exposures", "ops")[1]["exposures"], [])
        scan(self.c, "d1", [("libz", "1.0.0")], 12)  # holds again: a new exposure
        self.assertEqual(self.c.call("GET", "/exposures", "ops")[1]["exposures"][0]["opened_day"], 12)

    def test_stale_and_idempotency(self):
        self.assertEqual(release(self.c, "libz", "2.0.0", day=5)[0], 201)
        status, body = self.c.post("/releases", "feed", {"package": "libz", "version": "2.1.0", "day": 4}, "s")
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        again = self.c.post("/releases", "feed", {"package": "libz", "version": "2.1.0", "day": 4}, "s")
        self.assertEqual(again, (status, body))
        reuse = self.c.post("/releases", "feed", {"package": "libz", "version": "2.2.0", "day": 6}, "s")
        self.assertEqual(reuse[1]["error"]["code"], "idempotency_key_reuse")
        self.assertEqual(self.c.call("POST", "/releases", "feed", {"package": "a", "version": "1.0.0", "day": 6})[0], 422)
        first = self.c.post("/releases", "feed", {"package": "q", "version": "1.0.0", "day": 6}, "r")
        self.assertEqual(self.c.post("/releases", "feed", {"package": "q", "version": "1.0.0", "day": 6}, "r"), first)

    def test_tokens(self):
        ok = self.c.post("/tokens", "ops", {"team_id": "t1", "token": "new", "day": 1})
        self.assertEqual(ok, (200, {"token": {"team_id": "t1", "day": 1}}))
        self.assertEqual(self.c.call("GET", "/deployments/d1", "tt1")[0], 401)
        self.assertEqual(self.c.call("GET", "/deployments/d1", "new")[0], 200)
        taken = self.c.post("/tokens", "ops", {"team_id": "t1", "token": "tt1", "day": 1})
        self.assertEqual(taken[1]["error"]["code"], "token_taken")
        self.assertEqual(self.c.post("/tokens", "ops", {"team_id": "t1", "token": "f2", "day": 1, "feed": True})[0], 200)
        self.assertEqual(release(self.c, "libz", "3.0.0", 1)[0], 401)
        self.assertEqual(self.c.post("/releases", "f2", {"package": "libz", "version": "3.0.0", "day": 1})[0], 201)
        self.assertEqual(self.c.post("/tokens", "ops", {"team_id": "t1", "token": "x", "day": 1, "feed": True, "scanner": True})[0], 422)
        self.assertEqual(self.c.post("/tokens", "ops", {"role": "scanner", "token": "s2", "day": 1})[0], 200)
        self.assertEqual(self.c.post("/tokens", "ops", {"token": "s3", "day": 1})[0], 422)
        self.assertEqual(self.c.post("/tokens", "ops", {"team_id": "zz", "token": "y", "day": 1})[0], 404)

    def test_restart_keeps_everything(self):
        scan(self.c, "d1", [("libz", "1.0.0")], 1)
        advisory(self.c, "A1", "libz", [{"introduced": None, "fixed": "1.2.0"}], 95, 2)
        first = self.c.post("/plans", "ops", {"day": 3, "slots": 5}, "p")
        self.c.post("/tokens", "ops", {"team_id": "t1", "token": "new", "day": 3})
        before = self.c.call("GET", "/_test/export")
        self.c.open()
        self.assertEqual(self.c.call("GET", "/_test/export"), before)
        self.assertEqual(self.c.post("/plans", "ops", {"day": 3, "slots": 5}, "p"), first)
        self.assertEqual(self.c.call("GET", "/deployments/d1", "new")[0], 200)

    def test_export_import_roundtrip_and_rejection(self):
        scan(self.c, "d1", [("libz", "1.0.0")], 1)
        advisory(self.c, "A1", "libz", [{"introduced": None, "fixed": None}], 10, 2)
        _, doc = self.c.call("GET", "/_test/export")
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=doc)[0], 204)
        self.assertEqual(other.call("GET", "/_test/export"), (200, doc))
        self.assertEqual(other.call("POST", "/_test/import", body={"x": 1})[0], 422)
        self.assertEqual(other.call("GET", "/_test/export"), (200, doc))

    def test_paging(self):
        for i in range(5):
            advisory(self.c, "A%d" % i, "libz", [{"introduced": None, "fixed": None}], 10, 0)
        scan(self.c, "d1", [("libz", "1.0.0")], 1)
        _, page = self.c.call("GET", "/exposures?limit=2&after=d1/A1", "ops")
        self.assertEqual([e["advisory_id"] for e in page["exposures"]], ["A2", "A3"])
        self.assertTrue(page["has_more"])
        for bad in ("limit=0", "limit=501", "after=d1", "limit=x"):
            self.assertEqual(self.c.call("GET", "/exposures?" + bad, "ops")[0], 422, bad)
        self.assertEqual(self.c.call("GET", "/exposures?deployment_id=d2", "tt1")[0], 404)


class ZeroValueTest(unittest.TestCase):
    def test_zero_severity_upgrade_still_fills_a_slot(self):
        c = Client()
        c.reset()
        release(c, "lib", "1.0.0")
        release(c, "lib", "2.0.0")
        advisory(c, "A0", "lib", [{"introduced": None, "fixed": "2.0.0"}], severity=0)
        scan(c, "d1", [("lib", "1.0.0")], 0)
        status, body = c.post("/plans", "ops", {"day": 0, "slots": 1})
        self.assertEqual(body["plan"]["upgrades"],
                         [{"deployment_id": "d1", "ecosystem": "plain", "package": "lib", "version": "2.0.0"}])

    def test_zero_value_ranks_after_valuable_ones(self):
        c = Client()
        c.reset({**RESET, "deployments": RESET["deployments"] + [
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0]}]})
        for p in ("a", "b"):
            release(c, p, "1.0.0")
            release(c, p, "2.0.0")
        advisory(c, "Z", "a", [{"introduced": None, "fixed": "2.0.0"}], severity=0)
        advisory(c, "V", "b", [{"introduced": None, "fixed": "2.0.0"}], severity=50)
        scan(c, "d1", [("a", "1.0.0")], 0)
        scan(c, "d3", [("b", "1.0.0")], 0)
        _, one = c.post("/plans", "ops", {"day": 0, "slots": 1})
        self.assertEqual(one["plan"]["upgrades"][0]["package"], "b")
        _, two = c.post("/plans", "ops", {"day": 7, "slots": 5})
        self.assertEqual(len(two["plan"]["upgrades"]), 2)


ECOSYSTEM_VERSIONS = {
    "plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0", "3.0.0"],
    "wren": ["1.0.0", "1.1.0-rc.1", "1.1.0", "2.0.0-alpha", "2.0.0", "2.1.0+b1"],
    "heron": ["1.0", "1.1", "1.2.post1", "2.0rc1", "2.0", "1!0.1"],
    "crane": ["1.0-1", "1.0-2", "1.1~rc1-1", "1.1-1", "2:0.1", "2:0.1+dfsg-1"]}


class PlanRulesTest(unittest.TestCase):
    """Random fleets: rules 3 and 4 of the job hold for every plan, with slots counted as slots."""

    def test_random_plans(self):
        rng = random.Random(7)
        made = 0
        for _ in range(60):
            c = Client()
            c.reset({**RESET, "deployments": [
                {"deployment_id": "d%d" % i, "team_id": "t1", "criticality": rng.randint(1, 5),
                 "windows": rng.sample(range(7), rng.randint(1, 4))} for i in range(8)]})
            keys = [(eco, "p%d" % i) for eco in ECOSYSTEM_VERSIONS for i in range(2)]
            for eco, name in keys:
                for v in rng.sample(ECOSYSTEM_VERSIONS[eco], 5):
                    c.post("/releases", "feed", {"ecosystem": eco, "package": name, "version": v, "day": 0})
            for i in range(14):
                eco, name = rng.choice(keys)
                low, high = sorted(rng.sample(ECOSYSTEM_VERSIONS[eco], 2), key=lambda v: versions.parse(eco, v))
                c.post("/advisories", "feed", {
                    "advisory_id": "A%d" % i, "ecosystem": eco, "package": name,
                    "ranges": [{"introduced": rng.choice([None, low]), "fixed": rng.choice([None, high])}],
                    "severity": rng.choice([0, 0, rng.randint(0, 100)]), "day": 0,
                    "likelihood": rng.randint(0, 1000)})
            state = c.service.state
            for d in range(8):
                running = []
                for eco, name in rng.sample(keys, 5):
                    package = eco + "/" + name
                    version = rng.choice(state.releases[package])
                    running.append({"ecosystem": eco, "package": name,
                                    "version": state.release_text[(package, version)]})
                c.post("/deployments/d%d/scans" % d, "scan", {"day": 1, "packages": running})
            for _ in range(rng.randint(0, 3)):
                eco, name = rng.choice(keys)
                text = state.release_text[(eco + "/" + name, rng.choice(state.releases[eco + "/" + name]))]
                c.post("/yanks", "feed", {"ecosystem": eco, "package": name, "version": text, "day": 1})
            for _ in range(rng.randint(0, 3)):
                c.post("/freezes", "ops", {"deployment_id": "d%d" % rng.randint(0, 7), "from": 1,
                                           "until": rng.randint(1, 30), "day": 1})
            day, slots = rng.randint(1, 20), rng.randint(0, 6)
            status, body = c.post("/plans", "ops", {"day": day, "slots": slots})
            self.assertEqual(status, 201)
            self.check_plan(state, day, slots, body["plan"]["upgrades"])
            made += len(body["plan"]["upgrades"])
        self.assertGreater(made, 40)

    def check_plan(self, state, day, slots, upgrades):
        pairs, shared = set(), set()
        for up in upgrades:
            package = up["ecosystem"] + "/" + up["package"]
            dep = state.deployments[up["deployment_id"]]
            version = versions.parse(up["ecosystem"], up["version"])
            self.assertIn(day % 7, dep["windows"])
            self.assertFalse(state.is_frozen(dep, day))
            self.assertGreater(version, dep["packages"][package])
            self.assertTrue(state.is_released(package, version))
            self.assertNotIn((package, version), state.yanked)
            self.assertNotIn((up["deployment_id"], package), pairs)
            pairs.add((up["deployment_id"], package))
            shared.add((package, version) if up["ecosystem"] != "plain" else (package, version, up["deployment_id"]))
        self.assertLessEqual(len(shared), slots)
        if len(shared) < slots:
            for dep_id, exps in state.exposures.items():
                dep = state.deployments[dep_id]
                if day % 7 not in dep["windows"] or state.is_frozen(dep, day):
                    continue
                for adv_id in exps:
                    package = state.advisories[adv_id]["package"]
                    if (dep_id, package) in pairs:
                        continue
                    closing = [v for v in state.releases[package] if v > dep["packages"][package]
                               and (package, v) not in state.yanked
                               and not in_ranges(v, state.advisories[adv_id]["ranges"])]
                    self.assertEqual(closing, [], "rule 4 broken")


if __name__ == "__main__":
    unittest.main()
