import copy
import json
import os
import subprocess
import sys
import unittest

from tests.harness import RESET, Client
from tests.test_stage2 import advisory, fresh, release, scan

STAGE_3 = os.path.join(os.path.dirname(__file__), "..", "..", "stage-3")


def amend(c, adv, body, key="auto"):
    return c.post("/advisories/%s/amendments" % adv, "feed", body, key)


def setup(c=None):
    c = c or fresh()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        release(c, "plain", "libz", v)
    return c


def listed(c, query="", token="ops"):
    status, body = c.call("GET", "/exposures" + query, token)
    return status, [(e["deployment_id"], e["advisory_id"], e["version"], e["opened_day"], e["fix_by"],
                     e["overdue"], e["exploited"], e["accepted_until"]) for e in body.get("exposures", [])]


class AdvisoryRevisionTest(unittest.TestCase):
    def test_amendment_moves_ranges_and_severity_from_its_day(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.1.0", severity=50, day=1)
        scan(c, "d1", ("plain", "libz", "1.1.0"), day=1)
        scan(c, "d2", ("plain", "libz", "1.0.0"), day=1)
        self.assertEqual([r[0] for r in listed(c)[1]], ["d2"])
        status, body = amend(c, "A1", {"day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}], "severity": 95})
        self.assertEqual(status, 200)
        self.assertEqual((body["advisory"]["amended_day"], body["advisory"]["severity"], body["advisory"]["withdrawn_day"]),
                         (5, 95, None))
        rows = listed(c)[1]
        self.assertEqual([(r[0], r[3], r[4]) for r in rows], [("d1", 5, 12), ("d2", 1, 8)])  # fix_by follows today's severity
        self.assertEqual([r[0] for r in listed(c, "?as_of=3")[1]], ["d2"])
        self.assertEqual([(r[0], r[4]) for r in listed(c, "?as_of=3")[1]], [("d2", 91)])  # severity 50 then: 90 days
        self.assertEqual(c.call("GET", "/advisories/A1", "ops")[1]["advisory"]["ranges"],
                         [{"introduced": "1.0.0", "fixed": "1.3.0"}])

    def test_amendment_validation(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.1.0", day=1)
        for body in ({"day": 2}, {"day": 2, "ranges": []}, {"day": 2, "severity": 101}, {"day": 2, "severity": True},
                     {"day": 2, "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]}, {"day": 2, "ranges": "x"},
                     {"day": 2, "extra": 1}, {"severity": 5}, {"day": -1, "severity": 5}):
            self.assertEqual(amend(c, "A1", body)[0], 422, body)
        self.assertEqual(amend(c, "NOPE", {"day": 2, "severity": 5})[0], 404)
        self.assertEqual(c.post("/advisories/A1/amendments", "ops", {"day": 2, "severity": 5})[0], 403)
        self.assertEqual(amend(c, "A1", {"day": 0, "severity": 5})[1]["error"]["code"], "stale_time")
        self.assertEqual(amend(c, "A1", {"day": 2, "severity": 5}, key=None)[0], 422)

    def test_withdrawal_closes_everything_and_blocks_further_changes(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.2.0", day=1)
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=1)
        status, body = c.post("/advisories/A1/withdrawal", "feed", {"day": 4})
        self.assertEqual((status, body["advisory"]["withdrawn_day"]), (200, 4))
        self.assertEqual(listed(c)[1], [])
        self.assertEqual([r[0] for r in listed(c, "?as_of=3")[1]], ["d1"])
        self.assertEqual(c.call("GET", "/summary", "ops")[1]["open_exposures"], 0)
        for path, body in (("withdrawal", {"day": 5}), ("amendments", {"day": 5, "severity": 1}),
                           ("exploited", {"day": 5})):
            self.assertEqual(c.post("/advisories/A1/" + path, "feed", body)[1]["error"]["code"], "withdrawn", path)
        scan(c, "d2", ("plain", "libz", "1.0.0"), day=6)
        self.assertEqual(listed(c)[1], [])
        _, plan = c.post("/plans", "ops", {"day": 7, "slots": 5})
        self.assertEqual(plan["plan"]["upgrades"], [])

    def test_exploited_since(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.2.0", day=3)
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=3)
        for body in ({"day": 9, "since": 10}, {"day": 9, "since": -1}, {"day": 9, "since": "5"}, {"day": 9, "since": 1.5},
                     {"day": 9, "since": None}, {"day": 9, "since": True}):
            self.assertEqual(c.post("/advisories/A1/exploited", "feed", body)[0], 422, body)
        self.assertEqual(c.post("/advisories/A1/exploited", "feed", {"day": 9, "since": 2})[1]["error"]["code"],
                         "before_publication")
        status, body = c.post("/advisories/A1/exploited", "feed", {"day": 9, "since": 5})
        self.assertEqual((status, body["advisory"]["exploited_day"]), (200, 5))
        self.assertEqual(c.post("/advisories/A1/exploited", "feed", {"day": 9})[1]["error"]["code"], "already_exploited")
        self.assertEqual([r[6] for r in listed(c, "?as_of=4")[1]], [False])
        self.assertEqual([r[6] for r in listed(c, "?as_of=5")[1]], [True])
        self.assertEqual(c.call("GET", "/summary?as_of=5", "ops")[1]["risk"], 3 * 50 * 10)
        self.assertEqual(c.call("GET", "/summary?as_of=4", "ops")[1]["risk"], 3 * 50)


class LateScanTest(unittest.TestCase):
    def test_a_late_scan_rewrites_the_days_it_covers(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.2.0", severity=95, day=1)
        scan(c, "d1", ("plain", "libz", "1.2.0"), day=2)
        scan(c, "d1", ("plain", "libz", "1.2.0"), day=10)
        self.assertEqual(listed(c)[1], [])
        status, body = scan(c, "d1", ("plain", "libz", "1.0.0"), day=5)        # late, 5 days back
        self.assertEqual(status, 200)
        self.assertEqual(body["deployment"]["last_scan_day"], 10)
        self.assertEqual(body["deployment"]["packages"][0]["version"], "1.2.0")  # the day 10 scan still decides now
        self.assertEqual(listed(c)[1], [])
        for day, want in ((4, []), (5, ["d1"]), (9, ["d1"]), (10, [])):
            self.assertEqual([r[0] for r in listed(c, "?as_of=%d" % day)[1]], want, day)
        _, past = c.call("GET", "/exposures?as_of=7", "ops")
        self.assertEqual((past["exposures"][0]["opened_day"], past["exposures"][0]["version"], past["exposures"][0]["fix_by"]),
                         (5, "1.0.0", 12))
        self.assertEqual(c.call("GET", "/deployments/d1?as_of=7", "ops")[1]["deployment"]["last_scan_day"], 5)
        self.assertEqual(c.call("GET", "/summary?as_of=7", "ops")[1]["open_exposures"], 1)

    def test_how_late_a_scan_may_be(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.2.0", day=1)
        c.post("/releases", "feed", {"package": "other", "version": "1.0.0", "day": 30})
        self.assertEqual(scan(c, "d1", ("plain", "libz", "1.0.0"), day=15)[1]["error"]["code"], "stale_time")
        self.assertEqual(scan(c, "d1", ("plain", "libz", "1.0.0"), day=16)[0], 200)
        self.assertEqual(c.post("/releases", "feed", {"package": "other", "version": "2.0.0", "day": 29})[1]["error"]["code"],
                         "stale_time")      # only scans may lag
        self.assertEqual(c.post("/advisories/A1/amendments", "feed", {"day": 29, "severity": 1})[1]["error"]["code"],
                         "stale_time")
        self.assertEqual(c.post("/freezes", "ops", {"deployment_id": "d1", "from": 29, "until": 30, "day": 29})[0], 409)
        self.assertEqual(c.call("GET", "/summary", "ops")[1]["day"], 30)      # a late scan never lowers the highest day

    def test_a_late_scan_and_an_amendment_in_the_order_of_moments(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.1.0", day=1)
        scan(c, "d1", ("plain", "libz", "1.1.0"), day=2)
        amend(c, "A1", {"day": 6, "ranges": [{"introduced": None, "fixed": "1.3.0"}]})
        self.assertEqual([r[0] for r in listed(c)[1]], ["d1"])
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=4)            # exposed from 4 to 6 (it was covered), then both
        self.assertEqual([(r[0], r[3]) for r in listed(c, "?as_of=3")[1]], [])
        self.assertEqual([(r[0], r[3]) for r in listed(c, "?as_of=5")[1]], [("d1", 4)])
        self.assertEqual([(r[0], r[3]) for r in listed(c, "?as_of=6")[1]], [("d1", 4)])     # the amendment still covers it
        scan(c, "d2", ("plain", "libz", "1.0.0"), day=6)
        self.assertEqual([r[0] for r in listed(c)[1]], ["d1", "d2"])

    def test_last_scan_day_is_the_highest_day(self):
        c = setup()
        scan(c, "d1", ("plain", "libz", "1.1.0"), day=8)
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=3)
        self.assertEqual(c.call("GET", "/deployments/d1", "ops")[1]["deployment"]["last_scan_day"], 8)


class KnownTest(unittest.TestCase):
    def build(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.2.0", severity=95, day=1)            # request 1
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=2)                           # request 2
        c.post("/advisories/A1/exploited", "feed", {"day": 6, "since": 3})         # request 3
        scan(c, "d1", ("plain", "libz", "1.2.0"), day=9)                           # request 4
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=5)                           # request 5: late
        return c

    def test_known_cuts_at_the_first_request_after_that_day(self):
        c = self.build()
        # what is known after day 6: the day 9 scan had not arrived, and the exposure holds through day 7
        self.assertEqual([r[0] for r in listed(c, "?as_of=7&known=7")[1]], ["d1"])
        self.assertEqual([r[0] for r in listed(c, "?as_of=7")[1]], ["d1"])
        self.assertEqual([r[0] for r in listed(c, "?as_of=10&known=10")[1]], [])
        # day 5 as known after day 6 (before the late scan, which has day 5 and is the last request)
        self.assertEqual(listed(c, "?as_of=5&known=6")[1][0][6], True)
        self.assertEqual(listed(c, "?as_of=2&known=2")[1][0][3], 2)

    def test_known_ignores_requests_accepted_after_a_later_day_arrived(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.2.0", severity=95, day=1)
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=2)
        c.post("/releases", "feed", {"package": "other", "version": "1.0.0", "day": 10})   # a request of day 10
        scan(c, "d1", ("plain", "libz", "1.2.0"), day=4)                                   # accepted after it: late
        self.assertEqual([r[0] for r in listed(c, "?as_of=5&known=5")[1]], ["d1"])         # cut before the day 10 request
        self.assertEqual([r[0] for r in listed(c, "?as_of=5&known=10")[1]], [])
        self.assertEqual(c.call("GET", "/summary?as_of=5&known=5", "ops")[1]["open_exposures"], 1)
        self.assertEqual(c.call("GET", "/summary?as_of=5&known=10", "ops")[1]["open_exposures"], 0)
        self.assertEqual(c.call("GET", "/summary?as_of=5&known=5", "ops")[1]["risk"], 3 * 95)

    def test_known_validation(self):
        c = self.build()
        for query in ("known=7", "as_of=5&known=4", "as_of=5&known=10", "as_of=5&known=x", "as_of=5&known=",
                      "as_of=5&known=-1", "as_of=5&known=05", "as_of=5&known=7&known=8", "as_of=5&known=%d" % 10 ** 30,
                      "known=5&as_of=x"):
            for path in ("/exposures", "/summary"):
                self.assertEqual(c.call("GET", "%s?%s" % (path, query), "ops")[0], 422, (path, query))
        self.assertEqual(c.call("GET", "/exposures?as_of=5&known=9", "ops")[0], 200)
        self.assertEqual(c.call("GET", "/exposures?limit=0&as_of=x&known=y", "ops")[0], 422)
        self.assertEqual(c.call("GET", "/exposures?as_of=5&known=7&deployment_id=zz", "ops")[0], 404)
        self.assertEqual(c.call("GET", "/exposures?as_of=5&known=7&ecosystem=wren", "tt1")[0], 200)

    def test_known_survives_restart_and_export(self):
        c = self.build()
        reads = ["/exposures?as_of=%d&known=%d" % (a, k) for k in range(2, 10) for a in range(0, k + 1, 3)] + \
                ["/summary?as_of=%d&known=%d" % (a, k) for k in range(2, 10) for a in range(0, k + 1, 3)]
        before = [c.call("GET", r, "ops") for r in reads]
        c.open()
        self.assertEqual([c.call("GET", r, "ops") for r in reads], before)
        _, doc = c.call("GET", "/_test/export")
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=doc)[0], 204)
        self.assertEqual([other.call("GET", r, "ops") for r in reads], before)
        self.assertEqual(other.call("GET", "/_test/export"), (200, doc))
        bad = copy.deepcopy(doc)
        bad["history"]["log_days"] = [0] + bad["history"]["log_days"][1:-1] + [bad["history"]["log_days"][-1] + 1]
        self.assertEqual(Client().call("POST", "/_test/import", body=bad)[0], 422)


class WarmExportTest(unittest.TestCase):
    def test_a_stepwise_build_equals_a_cold_one_and_is_dropped_when_a_request_intervenes(self):
        from app import snapshot
        c = KnownTest().build()
        service = c.service
        service._warm_once()
        warm = service.state.export_cache
        self.assertEqual(warm[0], service.state.revision)
        service.state.export_cache = None
        cold = snapshot.export(service.state)
        self.assertEqual(b"".join(warm[1]), b"".join(cold))
        # a request while the build is half done: the build is dropped, the next export is complete and fresh
        service.state.export_cache = None
        steps = snapshot.export_steps(service.state)
        next(steps)
        c.post("/releases", "feed", {"package": "later", "version": "1.0.0", "day": 30})
        self.assertIn(b"later", b"".join(snapshot.export(service.state)))
        self.assertIn("later", json.dumps(c.call("GET", "/_test/export")[1]))


class AcceptanceTest(unittest.TestCase):
    def build(self):
        c = setup()
        advisory(c, "A1", "plain", "libz", "1.2.0", severity=95, day=1)     # fix in 7 days
        scan(c, "d1", ("plain", "libz", "1.0.0"), day=1)
        return c

    def test_an_accepted_exposure_is_not_overdue_and_weighs_nothing(self):
        c = self.build()
        status, body = c.post("/acceptances", "tt1", {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 3})
        self.assertEqual((status, body), (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 3, "until": 12}}))
        c.post("/releases", "feed", {"package": "other", "version": "1.0.0", "day": 10})
        row = listed(c)[1][0]
        self.assertEqual((row[5], row[7], row[4]), (False, 12, 8))         # day 10 > fix_by 8 but accepted
        self.assertEqual(c.call("GET", "/summary", "ops")[1], {"day": 10, "open_exposures": 1, "overdue": 0,
                                                               "exploited_open": 0, "risk": 0})
        c.post("/releases", "feed", {"package": "other", "version": "1.1.0", "day": 13})
        self.assertEqual(listed(c)[1][0][5:8], (True, False, None))
        self.assertEqual(c.call("GET", "/summary", "ops")[1]["risk"], 3 * 95 * 5)
        self.assertEqual(listed(c, "?as_of=2")[1][0][7], None)                # not yet accepted then
        self.assertEqual(listed(c, "?as_of=9")[1][0][5:8], (False, False, 12))
        self.assertEqual(c.call("GET", "/summary?as_of=9", "ops")[1]["risk"], 0)
        self.assertEqual(c.call("GET", "/summary?as_of=2", "ops")[1]["risk"], 3 * 95)

    def test_validation_and_who_may_accept(self):
        c = self.build()
        ok = {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 3}
        self.assertEqual(c.post("/acceptances", "tt2", ok)[1]["error"]["code"], "not_found")
        self.assertEqual(c.post("/acceptances", "ops", {**ok, "deployment_id": "zz"})[0], 404)
        self.assertEqual(c.post("/acceptances", "ops", {**ok, "advisory_id": "ZZ"})[1]["error"]["code"], "not_exposed")
        self.assertEqual(c.post("/acceptances", "ops", {**ok, "deployment_id": "d2"})[1]["error"]["code"], "not_exposed")
        self.assertEqual(c.post("/acceptances", "feed", ok)[0], 403)
        for bad in ({**ok, "until": 2}, {**ok, "until": "x"}, {**ok, "extra": 1}, {"day": 3}, {**ok, "day": -1}):
            self.assertEqual(c.post("/acceptances", "ops", bad)[0], 422, bad)
        self.assertEqual(c.post("/acceptances", "ops", ok, key="a")[0], 201)
        self.assertEqual(c.post("/acceptances", "ops", ok, key="a"), c.post("/acceptances", "ops", ok, key="a"))
        self.assertEqual(c.post("/acceptances", "ops", {**ok, "until": 20}, key="b")[0], 201)
        self.assertEqual(listed(c)[1][0][7], 20)                             # the highest until covering the day

    def test_the_planner_leaves_accepted_exposures_alone(self):
        c = self.build()
        release(c, "plain", "libz", "2.0.0")
        c.post("/acceptances", "ops", {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 2})
        _, plan = c.post("/plans", "ops", {"day": 7, "slots": 3})       # day 7 % 7 = 0 is in d1's windows [0, 3]
        self.assertEqual(plan["plan"]["upgrades"], [])
        _, plan = c.post("/plans", "ops", {"day": 14, "slots": 3})
        self.assertEqual(len(plan["plan"]["upgrades"]), 1)               # no longer accepted on day 14


LEGACY = """
import json, sys
sys.path.insert(0, %r)
from tests.harness import Client
c = Client()
c.reset()
for v in ("1.0.0", "1.1.0"):
    c.post("/releases", "feed", {"package": "libz", "version": v, "day": 0}, key="rel" + v)
c.post("/releases", "feed", {"package": "side", "version": "1.0.0", "day": 0}, key="side")
c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 95, "likelihood": 5, "day": 0,
       "ranges": [{"introduced": None, "fixed": "1.1.0"}]}, key="adv")
c.post("/advisories", "feed", {"advisory_id": "A2", "package": "libz", "severity": 50, "likelihood": 5, "day": 0,
       "ranges": [{"introduced": None, "fixed": "1.0.0"}]}, key="adv2")
def scan(day, *packages, dep="d1"):
    c.post("/deployments/%%s/scans" %% dep, "scan", {"day": day, "packages": [
        {"package": p, "version": v} for p, v in packages]}, key="s%%d%%s" %% (day, dep))
scan(1, ("libz", "1.0.0"))
scan(3, ("libz", "1.0.0"), ("side", "1.0.0"))
c.post("/releases", "feed", {"package": "later", "version": "1.0.0", "day": 5}, key="later")
print(json.dumps(c.call("GET", "/_test/export")[1]))
"""


def legacy_export(stage):
    folder = os.path.join(os.path.dirname(__file__), "..", "..", stage)
    if not os.path.isdir(folder):
        return None
    return json.loads(subprocess.run([sys.executable, "-c", LEGACY % os.path.abspath(folder)], capture_output=True,
                                     text=True, cwd=folder, check=True).stdout)


class ImportedHistoryTest(unittest.TestCase):
    """A late scan rebuilds a deployment's history; what an imported document says was open stays open
    from the day the document says (the old service's scans before the export are not in the document)."""

    def check(self, stage):
        document = legacy_export(stage)
        if document is None:
            self.skipTest("%s sources not present" % stage)
        c = Client()
        self.assertEqual(c.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(c.post("/releases", "feed", {"package": "later", "version": "2.0.0", "day": 6})[0], 201)
        self.assertIn(("d1", "A1", 1, 8), [(r[0], r[1], r[3], r[4]) for r in listed(c)[1]])
        self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 5, "packages": [
            {"package": "libz", "version": "1.0.0"}]})[0], 200)               # late: the sidecar is gone
        for query in ("", "?as_of=5", "?as_of=6", "?as_of=6&known=6"):
            got = [(r[0], r[1], r[3], r[4]) for r in listed(c, query)[1]]
            self.assertIn(("d1", "A1", 1, 8), got, (stage, query))
        self.assertEqual(c.call("GET", "/deployments/d1?as_of=5", "ops")[1]["deployment"]["last_scan_day"], 5)
        self.assertEqual(c.call("GET", "/deployments/d1", "ops")[1]["deployment"]["last_scan_day"], 5)
        self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 4, "packages": []})[1]["error"]["code"],
                         "stale_time")
        # the exposure goes on through another late scan and an export of its own
        self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 6, "packages": [
            {"package": "libz", "version": "1.0.0"}, {"package": "side", "version": "1.0.0"}]})[0], 200)
        self.assertIn(("d1", "A1", 1, 8), [(r[0], r[1], r[3], r[4]) for r in listed(c)[1]])
        mine = c.call("GET", "/_test/export")[1]
        again = Client()
        self.assertEqual(again.call("POST", "/_test/import", body=mine)[0], 204)
        self.assertEqual(again.post("/deployments/d1/scans", "scan", {"day": 6, "packages": [
            {"package": "libz", "version": "1.1.0"}]})[0], 200)                    # fixes it on day 6
        self.assertEqual([(r[1]) for r in listed(again)[1]], [])
        self.assertIn(("d1", "A1", 1, 8), [(r[0], r[1], r[3], r[4]) for r in listed(again, "?as_of=5")[1]])
        c.open()
        self.assertEqual([(r[0], r[1], r[3], r[4]) for r in listed(c, "?as_of=5")[1]][0], ("d1", "A1", 1, 8))

    def test_a_stage_one_backup(self):
        self.check("stage-1")

    def test_a_stage_two_backup(self):
        self.check("stage-2")

    def test_a_stage_three_backup_with_an_exposure_that_closed_before_it(self):
        folder = os.path.join(os.path.dirname(__file__), "..", "..", "stage-3")
        if not os.path.isdir(folder):
            self.skipTest("stage-3 sources not present")
        script = """
import json, sys
sys.path.insert(0, %r)
from tests.harness import Client
c = Client()
c.reset()
for v in ("1.0.0", "1.1.0"):
    c.post("/releases", "feed", {"package": "libz", "version": v, "day": 0}, key="rel" + v)
c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 95, "likelihood": 5, "day": 0,
       "ranges": [{"introduced": None, "fixed": "1.1.0"}]}, key="adv")
def scan(day, version):
    c.post("/deployments/d1/scans", "scan", {"day": day, "packages": [{"package": "libz", "version": version}]}, key="s%%d" %% day)
scan(1, "1.0.0"); scan(4, "1.1.0"); scan(6, "1.0.0")
c.post("/releases", "feed", {"package": "later", "version": "1.0.0", "day": 7}, key="later")
print(json.dumps(c.call("GET", "/_test/export")[1]))
""" % os.path.abspath(folder)
        document = json.loads(subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                                             cwd=folder, check=True).stdout)
        c = Client()
        self.assertEqual(c.call("POST", "/_test/import", body=document)[0], 204)
        c.post("/releases", "feed", {"package": "later", "version": "2.0.0", "day": 8})
        before = {q: listed(c, q)[1] for q in ("", "?as_of=2", "?as_of=5", "?as_of=6", "?as_of=7")}
        self.assertEqual([(r[3]) for r in before[""]], [6])
        self.assertEqual([(r[3]) for r in before["?as_of=2"]], [1])
        self.assertEqual(before["?as_of=5"], [])
        self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 7, "packages": [
            {"package": "libz", "version": "1.0.0"}]})[0], 200)       # late (the document's day), same as before
        self.assertEqual({q: listed(c, q)[1] for q in before}, before)

    def test_a_late_scan_before_the_documents_day_is_refused_after_an_import(self):
        document = legacy_export("stage-2")
        if document is None:
            self.skipTest("stage-2 sources not present")
        c = Client()
        c.call("POST", "/_test/import", body=document)
        self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 4, "packages": []})[1]["error"]["code"], "stale_time")
        self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 5, "packages": []})[0], 200)


CHAIN = """
import json, sys
sys.path.insert(0, %r)
from tests.harness import Client
c = Client()
incoming = sys.stdin.read()
if incoming.strip():
    assert c.call("POST", "/_test/import", body=json.loads(incoming))[0] == 204
else:
    c.reset({"teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
             "deployments": [{"deployment_id": "d%%d" %% i, "team_id": "t1", "criticality": 3, "windows": [0, 3]}
                             for i in (1, 2, 3)], "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
    for v in ("1.0.0", "1.1.0"):
        c.post("/releases", "feed", {"package": "libz", "version": v, "day": 0}, key="rel" + v)
    c.post("/releases", "feed", {"package": "side", "version": "1.0.0", "day": 0}, key="side")
    c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 95, "likelihood": 5, "day": 0,
           "ranges": [{"introduced": None, "fixed": "1.1.0"}]}, key="adv")
    def scan(dep, day, *packages):
        c.post("/deployments/%%s/scans" %% dep, "scan", {"day": day, "packages": [
            {"package": p, "version": v} for p, v in packages]}, key="s%%s%%d" %% (dep, day))
    scan("d1", 1, ("libz", "1.0.0")); scan("d2", 1, ("libz", "1.0.0")); scan("d3", 2, ("libz", "1.0.0"))
    scan("d1", 3, ("libz", "1.0.0"), ("side", "1.0.0")); scan("d2", 4, ("libz", "1.1.0"))
    c.post("/releases", "feed", {"package": "later", "version": "1.0.0", "day": 5}, key="later")
if incoming.strip() and PATCH:       # the library is patched on day 12, and d2 is exposed again on day 8
    def scan2(dep, day, *packages):
        c.post("/deployments/%%s/scans" %% dep, "scan", {"day": day, "packages": [
            {"package": p, "version": v} for p, v in packages]}, key="p%%s%%d" %% (dep, day))
    scan2("d2", 8, ("libz", "1.0.0"))
    scan2("d1", 12, ("libz", "1.1.0"), ("side", "1.0.0"))
print(json.dumps(c.call("GET", "/_test/export")[1]))
"""


def through(stage, document=None, patch=False):
    folder = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", stage))
    if not os.path.isdir(folder):
        raise unittest.SkipTest("%s sources not present" % stage)
    out = subprocess.run([sys.executable, "-c", "PATCH = %r; " % patch + CHAIN % folder], input=json.dumps(document) if document else "",
                         capture_output=True, text=True, cwd=folder, check=True).stdout
    return json.loads(out)


class EveryRouteIntoStageFourTest(unittest.TestCase):
    ROUTES = (("stage-1",), ("stage-2",), ("stage-3",), ("stage-1", "stage-3"), ("stage-2", "stage-3"),
              ("stage-1", "stage-2", "stage-3"))

    def test_late_scan_on_the_documents_day_keeps_what_was_open(self):
        for route in self.ROUTES:
            document = None
            for stage in route:
                document = through(stage, document)
            closed_known = route == ("stage-3",)
            c = Client()
            self.assertEqual(c.call("POST", "/_test/import", body=document)[0], 204, route)
            c.post("/releases", "feed", {"package": "later", "version": "2.0.0", "day": 6})

            def rows(query=""):
                return {(r[0], r[1]): (r[3], r[4]) for r in listed(c, query)[1]}
            want = {("d1", "A1"): (1, 8), ("d3", "A1"): (2, 9)}
            self.assertEqual(rows(), want, route)
            self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 5, "packages": [
                {"package": "libz", "version": "1.0.0"}]})[0], 200, route)
            for query in ("", "?as_of=5", "?as_of=6", "?as_of=6&known=6"):
                self.assertEqual(rows(query), want, (route, query))
            if closed_known:
                self.assertEqual(rows("?as_of=2"), {("d1", "A1"): (1, 8), ("d2", "A1"): (1, 8), ("d3", "A1"): (2, 9)}, route)
                self.assertEqual(rows("?as_of=4"), want, route)
            # a late scan of another deployment, then an export of stage 4 and its re-import
            self.assertEqual(c.post("/deployments/d3/scans", "scan", {"day": 5, "packages": [
                {"package": "libz", "version": "1.0.0"}, {"package": "side", "version": "1.0.0"}]})[0], 200)
            again = Client()
            self.assertEqual(again.call("POST", "/_test/import", body=c.call("GET", "/_test/export")[1])[0], 204, route)
            self.assertEqual({(r[0], r[1]): (r[3], r[4]) for r in listed(again, "?as_of=5")[1]}, want, route)
            self.assertEqual(again.post("/deployments/d1/scans", "scan", {"day": 6, "packages": [
                {"package": "libz", "version": "1.1.0"}]})[0], 200)
            self.assertEqual({(r[0], r[1]) for r in listed(again)[1]}, {("d3", "A1")}, route)
            self.assertEqual({(r[0], r[1]): (r[3], r[4]) for r in listed(again, "?as_of=5")[1]}, want, route)
            self.assertEqual(again.post("/deployments/d1/scans", "scan", {"day": 4, "packages": []},
                                        key="too-late-%d" % len(route))[1]["error"]["code"], "stale_time")


class ClosedBeforeTheLateScanTest(unittest.TestCase):
    """The library is patched on day 12 (the exposure closed), and a late day-12 scan then rebuilds the history:
    what was open on day 9 stays as it was."""
    ROUTES = (("stage-1", "stage-3"), ("stage-2", "stage-3"), ("stage-1", "stage-2", "stage-3"))

    def test_the_closed_exposure_keeps_its_opened_day_through_a_late_scan(self):
        for route in self.ROUTES:
            document = None
            for stage in route:
                document = through(stage, document, patch=stage == "stage-3")
            c = Client()
            self.assertEqual(c.call("POST", "/_test/import", body=document)[0], 204, route)
            c.post("/releases", "feed", {"package": "later", "version": "2.0.0", "day": 13})

            def reads():
                out = {}
                for query in ("", "?as_of=9", "?as_of=12", "?as_of=9&known=12", "?as_of=2"):
                    out[query] = {(r[0], r[1]): (r[3], r[4]) for r in listed(c, query)[1]}
                for query in ("?as_of=9", "?as_of=9&known=12", "?as_of=12"):
                    out["s" + query] = c.call("GET", "/summary" + query, "ops")[1]
                return out
            before = reads()
            self.assertEqual(before["?as_of=9"][("d1", "A1")], (1, 8), route)
            self.assertEqual(before[""].get(("d1", "A1")), None, route)              # closed on day 12
            self.assertEqual(before[""][("d2", "A1")], (8, 15), route)               # a new exposure
            self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 12, "packages": [
                {"package": "libz", "version": "1.1.0"}]})[0], 200, route)          # late: the sidecar is gone
            after = reads()
            self.assertEqual(after, before, route)
            again = Client()
            self.assertEqual(again.call("POST", "/_test/import", body=c.call("GET", "/_test/export")[1])[0], 204, route)
            c = again
            self.assertEqual(reads(), before, route)
            self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 13, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, key="back")[0], 200)
            self.assertEqual(listed(c)[1][0][3], 13, route)                          # exposed again: a new exposure
            self.assertEqual({(r[0], r[1]): r[3] for r in listed(c, "?as_of=9")[1]}[("d1", "A1")], 1, route)


REOPEN = """
import json, sys
sys.path.insert(0, %r)
from tests.harness import Client
c = Client()
incoming = sys.stdin.read()
import itertools
COUNT = itertools.count(1000 if incoming.strip() else 0)
def scan(dep, day, *packages):
    c.post("/deployments/%%s/scans" %% dep, "scan", {"day": day, "packages": [
        {"package": p, "version": v} for p, v in packages]}, key="s%%s-%%d-%%d" %% (dep, day, next(COUNT)))
if incoming.strip():
    assert c.call("POST", "/_test/import", body=json.loads(incoming))[0] == 204
else:
    c.reset({"teams": [{"team_id": "t1", "token": "tt1"}],
             "deployments": [{"deployment_id": "d%%d" %% i, "team_id": "t1", "criticality": 3, "windows": [0, 3]}
                             for i in (1, 2)], "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"})
    for v in ("1.0.0", "1.1.0"):
        c.post("/releases", "feed", {"package": "libz", "version": v, "day": 0}, key="rel" + v)
    c.post("/releases", "feed", {"package": "side", "version": "1.0.0", "day": 0}, key="side")
    c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 95, "likelihood": 5, "day": 0,
           "ranges": [{"introduced": None, "fixed": "1.1.0"}]}, key="adv")
    scan("d1", 1, ("libz", "1.0.0")); scan("d2", 1, ("libz", "1.0.0"))
    scan("d1", 5, ("libz", "1.0.0"), ("side", "1.0.0"))
    if not STEPS_HERE:
        c.post("/releases", "feed", {"package": "later", "version": "1.0.0", "day": 5}, key="later5")
if STEPS_HERE:
    for day, version in STEPS:
        scan("d1", day, ("libz", version), ("side", "1.0.0"))
    c.post("/releases", "feed", {"package": "later7", "version": "1.0.0", "day": 7}, key="later7")
print(json.dumps(c.call("GET", "/_test/export")[1]))
"""


def hop(stage, document, steps, steps_here):
    folder = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", stage))
    if not os.path.isdir(folder):
        raise unittest.SkipTest("%s sources not present" % stage)
    header = "STEPS = %r; STEPS_HERE = %r; " % (steps, steps_here)
    out = subprocess.run([sys.executable, "-c", header + REOPEN % folder], input=json.dumps(document) if document else "",
                         capture_output=True, text=True, cwd=folder, check=True).stdout
    return json.loads(out)


class ReopenedExposureTest(unittest.TestCase):
    """What the imported document says about an exposure that closed and opened again stays what it says
    through a late scan that has the history worked out again: a stretch that opens on the day the
    earlier one closed, or later, is a new exposure."""
    CASES = {
        "same day": ([(5, "1.1.0"), (5, "1.0.0")], 5),
        "next day": ([(5, "1.1.0"), (6, "1.0.0")], 6),
        "two reopenings": ([(5, "1.1.0"), (5, "1.0.0"), (6, "1.1.0"), (7, "1.0.0")], 7),
        "closed and left closed": ([(5, "1.1.0")], None),
    }
    ROUTES = (("stage-1", "stage-3"), ("stage-2", "stage-3"), ("stage-3",))

    def test_the_reopened_exposure_stays_new(self):
        for name, (steps, reopened) in self.CASES.items():
            for route in self.ROUTES:
                label = (name, route)
                document = None
                for position, stage in enumerate(route):
                    last = position == len(route) - 1
                    document = hop(stage, document, steps, last)
                c = Client()
                self.assertEqual(c.call("POST", "/_test/import", body=document)[0], 204, label)
                c.post("/releases", "feed", {"package": "later", "version": "2.0.0", "day": 10})

                def reads():
                    out = {}
                    first = 4 if route == ("stage-3",) else 5          # a stage-1/2 backup has no history before its day
                    for query in ("", "?as_of=%d" % first, "?as_of=5", "?as_of=6", "?as_of=7", "?as_of=7&known=7",
                                  "?as_of=5&known=7"):
                        out[query] = {(r[0], r[1]): (r[3], r[4]) for r in listed(c, query)[1]}
                    for query in ("", "?as_of=%d" % first, "?as_of=7", "?as_of=7&known=7"):
                        out["s" + query] = c.call("GET", "/summary" + query, "ops")[1]
                    return out
                before = reads()
                if route == ("stage-3",):
                    self.assertEqual(before["?as_of=4"][("d1", "A1")], (1, 8), label)
                if reopened is None:
                    self.assertNotIn(("d1", "A1"), before[""], label)
                else:
                    self.assertEqual(before[""][("d1", "A1")], (reopened, reopened + 7), label)
                    self.assertEqual(before["?as_of=7"][("d1", "A1")], (reopened, reopened + 7), label)
                self.assertEqual(before[""][("d2", "A1")], (1, 8), label)
                late = c.post("/deployments/d1/scans", "scan", {"day": 7, "packages": [
                    {"package": "libz", "version": steps[-1][1]}]})
                self.assertEqual(late[0], 200, label)
                self.assertEqual(reads(), before, label)
                again = Client()
                self.assertEqual(again.call("POST", "/_test/import", body=c.call("GET", "/_test/export")[1])[0], 204, label)
                c = again
                self.assertEqual(reads(), before, label)
                self.assertEqual(c.post("/deployments/d1/scans", "scan", {"day": 7, "packages": [
                    {"package": "libz", "version": steps[-1][1]}, {"package": "side", "version": "1.0.0"}]}, key="redo")[0], 200)
                self.assertEqual(reads(), before, label)


class ImportTest(unittest.TestCase):
    SCRIPT = """
import json, sys
sys.path.insert(0, %r)
from tests.harness import Client
from tests.test_stage2 import fresh, release, advisory, scan
c = fresh()
release(c, "plain", "libz", "1.0.0", "1.1.0")
advisory(c, "A1", "plain", "libz", "1.1.0", severity=80, day=1)
scan(c, "d1", ("plain", "libz", "1.0.0"), day=1)
scan(c, "d1", ("plain", "libz", "1.1.0"), day=4)
scan(c, "d2", ("plain", "libz", "1.0.0"), day=5)
first = c.post("/plans", "ops", {"day": 6, "slots": 2}, key="plan6")
print(json.dumps({"export": c.call("GET", "/_test/export")[1], "plan": first}))
"""

    @unittest.skipUnless(os.path.isdir(STAGE_3), "stage-3 sources not present")
    def test_a_stage_three_export_continues_here(self):
        out = subprocess.run([sys.executable, "-c", self.SCRIPT % os.path.abspath(STAGE_3)], capture_output=True,
                             text=True, cwd=STAGE_3, check=True).stdout
        made = json.loads(out)
        c = Client()
        self.assertEqual(c.call("POST", "/_test/import", body=made["export"])[0], 204)
        self.assertEqual(c.post("/plans", "ops", {"day": 6, "slots": 2}, key="plan6"), (201, made["plan"][1]))
        self.assertEqual(scan(c, "d1", ("plain", "libz", "1.0.0"), day=5)[1]["error"]["code"], "stale_time")
        self.assertEqual(scan(c, "d1", ("plain", "libz", "1.0.0"), day=6)[0], 200)
        for query in ("as_of=3&known=5", "as_of=3&known=6"):
            self.assertEqual(c.call("GET", "/exposures?" + query, "ops")[0], 422 if query.endswith("5") else 200)
        _, past = c.call("GET", "/exposures?as_of=3", "ops")
        self.assertEqual([(e["deployment_id"], e["opened_day"], e["accepted_until"]) for e in past["exposures"]],
                         [("d1", 1, None)])                       # stage 3's history is read back
        self.assertEqual(c.call("GET", "/summary?as_of=6&known=6", "ops")[0], 200)
        _, mine = c.call("GET", "/_test/export")
        self.assertEqual(Client().call("POST", "/_test/import", body=mine)[0], 204)
        tampered = json.loads(out)["export"]
        tampered["history"]["closed"] = []
        self.assertEqual(c.call("POST", "/_test/import", body=tampered)[0], 422)


if __name__ == "__main__":
    unittest.main()
