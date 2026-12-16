import copy
import json
import random
import unittest

from tests.harness import RESET, Client
from tests.test_api import advisory, release, scan

WEIRD = [[], {}, [1], {"a": 1}, True, False, None, 1.5, 10 ** 30, -1, 0, "", "x" * 300, "1.0.0", "A1",
         [[]], [{}], {"package": []}, "a/b", "../x"]


class ResetAndExportTest(unittest.TestCase):
    def test_wrong_typed_reset_is_422_and_changes_nothing(self):
        c = Client()
        c.reset()
        release(c, "libz", "1.0.0")
        before = c.call("GET", "/_test/export")
        bad = copy.deepcopy(RESET)
        bad["deployments"][0]["team_id"] = []
        self.assertEqual(c.call("POST", "/_test/reset", body=bad)[0], 422)
        self.assertEqual(c.call("GET", "/_test/export"), before)

    def test_export_before_reset_roundtrips(self):
        c = Client()
        status, doc = c.call("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual(c.call("POST", "/_test/import", body=doc)[0], 204)
        c.reset()
        self.assertEqual(c.call("POST", "/_test/import", body=doc)[0], 204)
        self.assertEqual(c.call("GET", "/summary", "ops")[0], 401)

    def test_altered_documents_are_refused(self):
        c = Client()
        c.reset()
        release(c, "libz", "1.0.0")
        scan(c, "d1", [("libz", "1.0.0")], 1)
        _, doc = c.call("GET", "/_test/export")
        before = c.call("GET", "/deployments/d1", "ops")
        edits = [lambda d: d.update(scans=[]), lambda d: d.update(day=9),
                 lambda d: d["releases"].clear(), lambda d: d.pop("integrity"),
                 lambda d: d.update(integrity="0" * 64), lambda d: d["reset"].update(ops_token="zz")]
        for edit in edits:
            bad = copy.deepcopy(doc)
            edit(bad)
            self.assertEqual(c.call("POST", "/_test/import", body=bad)[0], 422)
            self.assertEqual(c.call("GET", "/deployments/d1", "ops"), before)
        self.assertEqual(c.call("POST", "/_test/import", body=doc)[0], 204)


class SummaryTest(unittest.TestCase):
    def test_incremental_summary_matches_a_full_recount(self):
        rng = random.Random(11)
        c = Client()
        c.reset()
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            release(c, "libz", v)
        day = 0
        for i in range(120):
            day += rng.randint(0, 25)
            kind = rng.choice("sasex")
            if kind == "s":
                scan(c, "d%d" % rng.randint(1, 2), [("libz", rng.choice(["1.0.0", "1.1.0", "2.0.0"]))], day)
            elif kind == "a":
                advisory(c, "A%d" % i, "libz", [{"introduced": None, "fixed": rng.choice(["1.1.0", "2.0.0"])}],
                         rng.choice([5, 45, 75, 95]), day)
            elif kind == "e":
                c.post("/advisories/A%d/exploited" % rng.randint(0, i), "feed", {"day": day})
            else:
                c.post("/deployments/d1/changes", "ops", {"day": day, "criticality": rng.randint(1, 5)})
            state = c.service.state
            expected = [0, 0, 0, 0]
            for dep_id, exps in state.exposures.items():
                for adv_id, (_, fix_by) in exps.items():
                    expected[0] += 1
                    expected[1] += state.day > fix_by
                    expected[2] += state.advisories[adv_id]["exploited_day"] is not None
                    expected[3] += state.weight(dep_id, adv_id, state.day)
            got = c.call("GET", "/summary", "ops")[1]
            self.assertEqual([got["open_exposures"], got["overdue"], got["exploited_open"], got["risk"]], expected)


class FuzzTest(unittest.TestCase):
    """No request, however malformed, may crash the service."""

    def setUp(self):
        self.c = Client()
        self.c.reset()
        release(self.c, "libz", "1.0.0")
        self.c.post("/releases", "feed", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0})
        advisory(self.c, "A1", "libz", [{"introduced": None, "fixed": "2.0.0"}])
        scan(self.c, "d1", [("libz", "1.0.0")], 1)
        self.valid = {
            "/tokens": ("ops", {"team_id": "t1", "token": "n", "day": 1}),
            "/releases": ("feed", {"ecosystem": "crane", "package": "libz", "version": "1:1.0~a-1", "day": 1,
                                   "requires": [{"package": "libq", "range": {"introduced": "1.0", "fixed": None}}]}),
            "/advisories": ("feed", {"advisory_id": "A9", "package": "libz", "severity": 5,
                                     "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                     "likelihood": 5, "day": 1}),
            "/advisories/A1/exploited": ("feed", {"day": 2, "since": 1}),
            "/advisories/A1/amendments": ("feed", {"day": 2, "ranges": [{"introduced": "1.0.0", "fixed": None}],
                                                   "severity": 40}),
            "/advisories/A1/withdrawal": ("feed", {"day": 3}),
            "/acceptances": ("ops", {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 2}),
            "/deployments/d1/scans": ("scan", {"day": 2, "packages": [
                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]}),
            "/deployments/d1/changes": ("ops", {"day": 2, "criticality": 2, "windows": [1]}),
            "/plans": ("ops", {"day": 9, "slots": 3}),
            "/yanks": ("feed", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 2}),
            "/freezes": ("ops", {"deployment_id": "d1", "from": 3, "until": 5, "day": 2}),
        }

    def mutate(self, value, rng):
        if isinstance(value, dict) and value and rng.random() < 0.7:
            key = rng.choice(list(value))
            out = dict(value)
            out[key] = self.mutate(value[key], rng)
            return out
        if isinstance(value, list) and value and rng.random() < 0.7:
            out = list(value)
            out[rng.randrange(len(out))] = self.mutate(out[0], rng)
            return out
        return rng.choice(WEIRD)

    def test_bodies(self):
        rng = random.Random(3)
        for path, (token, body) in self.valid.items():
            for i in range(150):
                bad = self.mutate(body, rng)
                status, _ = self.c.call("POST", path, token, bad, "f%s%d" % (path, i))
                self.assertNotEqual(status, 500, (path, bad))
            for raw in (b"", b"{", b"[]", b"null", b"\xff\xfe", b"[" * 100000, b"1" * 5000):
                status, _ = self.c.call("POST", path, token, None, "r", raw=raw)
                self.assertEqual(status, 422, (path, raw[:10]))

    def test_reset_and_import(self):
        rng = random.Random(4)
        _, doc = self.c.call("GET", "/_test/export")
        for name, body in (("/_test/reset", RESET), ("/_test/import", doc)):
            for _ in range(300):
                bad = self.mutate(body, rng)
                status, _ = self.c.call("POST", name, body=bad)
                self.assertIn(status, (204, 422), (name, bad))
            for raw in (b"", b"{", b"null", b"[1]"):
                self.assertEqual(self.c.call("POST", name, raw=raw)[0], 422)

    def test_queries_and_paths(self):
        for query in ("limit=%s" % w for w in ("1.5", "-1", "1e3", "٣", "9" * 50, "", "[]")):
            self.assertIn(self.c.call("GET", "/exposures?" + query, "ops")[0], (200, 422))
        for query in ("after=%s" % w for w in ("a/b/c", "/", "a/", "/b", "%00/x", "d1/A1", "ü/ü")):
            self.assertNotEqual(self.c.call("GET", "/exposures?" + query, "ops")[0], 500, query)
        for query in ("as_of=1&known=", "as_of=1&known=%00", "known=1", "as_of=0&known=" + "9" * 5000, "as_of=1&known=[]",
                      "as_of=1&known=1&known=2", "as_of=0&known=٣", "as_of=", "as_of=%00", "as_of=[]", "as_of=1&as_of=", "as_of=" + "9" * 5000, "as_of=1%202",
                      "as_of=٣", "limit=1&after=d1/A1&as_of=-0", "ecosystem=", "ecosystem=wren&ecosystem=heron", "ecosystem=%00", "deployment_id=", "deployment_id=d1&deployment_id=d2", "limit=1&limit=2", "x=y"):
            self.assertNotEqual(self.c.call("GET", "/exposures?" + query, "ops")[0], 500, query)
            for path in ("/summary?", "/deployments/d1?"):
                self.assertNotEqual(self.c.call("GET", path + query, "ops")[0], 500, (path, query))
        for path in ("/deployments/%00", "/advisories/%ff", "/deployments//scans", "/nope", "//",
                     "/deployments/" + "x" * 5000):
            for method in ("GET", "POST", "DELETE"):
                self.assertNotEqual(self.c.call(method, path, "ops", {}, "k")[0], 500, path)


if __name__ == "__main__":
    unittest.main()
