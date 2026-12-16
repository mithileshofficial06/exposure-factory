import itertools
import json
import os
import random
import subprocess
import sys
import time
import unittest

from app import versions
from app.model import in_ranges
from app.graph import inside
from tests.harness import RESET, Client
from tests.test_stage2 import fresh, scan, advisory

STAGE_1 = os.path.join(os.path.dirname(__file__), "..", "..", "stage-1")
STAGE_2 = os.path.join(os.path.dirname(__file__), "..", "..", "stage-2")


def release(c, package, version, *requires, eco="wren", day=0):
    return c.post("/releases", "feed", {
        "ecosystem": eco, "package": package, "version": version, "day": day,
        "requires": [{"package": p, "range": {"introduced": i, "fixed": f}} for p, i, f in requires]})


def wren(c, dep, day=0, **running):
    return scan(c, dep, *[("wren", p, v) for p, v in sorted(running.items())], day=day)


class RequirementsTest(unittest.TestCase):
    def test_the_release_shows_what_it_requires(self):
        c = fresh()
        status, body = release(c, "api", "1.0.0", ("libz", "1.0.0", "2.0.0"), ("cli", None, None))
        self.assertEqual(status, 201)
        self.assertEqual(body["release"]["requires"], [
            {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
            {"package": "cli", "range": {"introduced": None, "fixed": None}}])
        self.assertEqual(release(c, "libz", "1.0.0")[1]["release"]["requires"], [])

    def test_invalid_requirements_are_422(self):
        c = fresh()
        ok = {"package": "libz", "range": {"introduced": None, "fixed": None}}
        bad = [[ok, ok], [{"package": "api", "range": ok["range"]}], [{"package": "libz"}],
               [{"package": "libz", "range": {"introduced": "1.0.0"}}], [{"package": "Libz", "range": ok["range"]}],
               [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
               [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0"}}],
               [{"package": "libz", "range": {"introduced": "x", "fixed": None}}],
               [{"package": "libz%d" % i, "range": ok["range"]} for i in range(11)],
               [{**ok, "extra": 1}], "libz", {}, None, 5, [[]], [None]]
        for requires in bad:
            status, _ = c.post("/releases", "feed", {"ecosystem": "wren", "package": "api", "version": "1.0.0",
                                                     "day": 0, "requires": requires})
            self.assertEqual(status, 422, requires)
        ten = [{"package": "libz%d" % i, "range": ok["range"]} for i in range(10)]
        self.assertEqual(c.post("/releases", "feed", {"ecosystem": "wren", "package": "api", "version": "1.0.0",
                                                      "day": 0, "requires": ten})[0], 201)
        self.assertEqual(c.post("/yanks", "feed", {"package": "api", "version": "1.0.0", "day": 0, "requires": []})[0], 422)

    def test_ranges_follow_the_ecosystem(self):
        c = fresh()
        status, _ = release(c, "api", "1.0", ("libz", "0.9", "2.0rc1"), eco="heron")
        self.assertEqual(status, 201)
        self.assertEqual(release(c, "api", "1.1", ("libz", "1.0.0", None), eco="heron")[0], 201)  # 1.0.0 is a heron version
        self.assertEqual(release(c, "api", "1.2", ("libz", "x", None), eco="heron")[0], 422)

    def test_via_names_the_top_level_packages(self):
        c = fresh()
        release(c, "libz", "1.0.0")
        release(c, "libz", "1.1.0")
        release(c, "api", "1.0.0", ("libz", "1.0.0", "2.0.0"))
        release(c, "worker", "1.0.0", ("libz", None, None))
        release(c, "cli", "1.0.0", ("api", None, None))
        advisory(c, "A1", "wren", "libz", "1.1.0")
        wren(c, "d1", api="1.0.0", worker="1.0.0", libz="1.0.0", cli="1.0.0")
        _, body = c.call("GET", "/exposures", "ops")
        self.assertEqual(body["exposures"][0]["via"], ["cli", "worker"])

    def test_via_of_a_top_level_package_is_itself_and_a_cycle_has_none(self):
        c = fresh()
        release(c, "a", "1.0.0", ("b", None, None))
        release(c, "b", "1.0.0", ("a", None, None))
        release(c, "t", "1.0.0")
        advisory(c, "A1", "wren", "a", "2.0.0")
        advisory(c, "A2", "wren", "t", "2.0.0")
        release(c, "a", "2.0.0")
        release(c, "t", "2.0.0")
        wren(c, "d1", a="1.0.0", b="1.0.0", t="1.0.0")
        _, body = c.call("GET", "/exposures", "ops")
        self.assertEqual([(e["package"], e["via"]) for e in body["exposures"]], [("a", []), ("t", ["t"])])

    def test_a_requirement_on_a_package_that_is_not_run_is_still_an_edge_but_never_holds(self):
        c = fresh()
        release(c, "libz", "1.0.0")
        release(c, "libz", "2.0.0")
        release(c, "api", "1.0.0", ("missing", None, None))
        release(c, "api", "2.0.0", ("missing", None, None))
        advisory(c, "A1", "wren", "api", "2.0.0")
        wren(c, "d1", api="1.0.0", libz="1.0.0")
        _, plan = c.post("/plans", "ops", {"day": 0, "slots": 5})
        self.assertEqual(plan["plan"]["upgrades"], [])
        self.assertEqual(c.call("GET", "/exposures", "ops")[1]["exposures"][0]["via"], ["api"])


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.c = c = fresh()
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            release(c, "libz", v)
        release(c, "api", "1.0.0", ("libz", None, "1.1.0"))
        release(c, "worker", "1.0.0", ("libz", None, "1.1.0"))
        release(c, "api", "2.0.0", ("libz", "1.1.0", None))
        release(c, "worker", "2.0.0", ("libz", "1.1.0", "2.0.0"))
        advisory(c, "A1", "wren", "libz", "1.1.0")
        wren(c, "d1", libz="1.0.0", api="1.0.0", worker="1.0.0")

    def plan(self, slots, day=0):
        status, body = self.c.post("/plans", "ops", {"day": day, "slots": slots})
        self.assertEqual(status, 201)
        return sorted((u["package"], u["version"]) for u in body["plan"]["upgrades"])

    def test_the_example_with_three_slots_moves_all_three(self):
        self.assertEqual(self.plan(3), [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])

    def test_with_two_slots_the_plan_is_empty(self):
        self.assertEqual(self.plan(2), [])

    def test_the_bundle_of_two_deployments_shares_its_slots(self):
        wren(self.c, "d2", libz="1.0.0", api="1.0.0", worker="1.0.0")
        self.assertEqual(len(self.c.post("/plans", "ops", {"day": 0, "slots": 3})[1]["plan"]["upgrades"]), 6)


class ManyReleasesTest(unittest.TestCase):
    """A vulnerable library and many clients, each with a long history of releases: the one set that
    closes the exposure moves the library to 1.1.0 and every client to its 2.x line."""

    def build(self, clients, releases_per_package):
        c = fresh()
        for minor in range(releases_per_package):
            release(c, "lib", "1.%d.0" % minor)
        release(c, "lib", "2.0.0")
        advisory(c, "A1", "wren", "lib", "1.1.0")
        running = {"lib": "1.0.0"}
        for n in range(clients):
            name = "client%d" % n
            running[name] = "1.0.0"
            for patch in range(releases_per_package):
                release(c, name, "1.0.%d" % patch, ("lib", None, "1.1.0"))
            for patch in range(releases_per_package // 4):
                release(c, name, "2.0.%d" % patch, ("lib", "1.1.0", "1.2.0"))
                release(c, name, "2.1.%d" % patch, ("lib", "1.5.0", None))
        self.assertEqual(wren(c, "d1", **running)[0], 200)
        return c, running

    def plan(self, c, slots):
        start = time.perf_counter()
        status, body = c.post("/plans", "ops", {"day": 0, "slots": slots})
        self.assertEqual(status, 201)
        return {u["package"]: u["version"] for u in body["plan"]["upgrades"]}, time.perf_counter() - start

    def test_the_bundle_is_found_when_it_fits_and_only_then(self):
        for clients, releases in ((6, 12), (8, 30), (10, 100)):
            c, running = self.build(clients, releases)
            self.assertGreaterEqual(len(c.service.state.releases["wren/lib"]) + sum(
                len(v) for k, v in c.service.state.releases.items() if k != "wren/lib") // clients, releases)
            too_few, seconds = self.plan(c, clients)
            self.assertEqual(too_few, {}, (clients, releases))
            self.assertLess(seconds, 1.0)
            c2, _ = self.build(clients, releases)
            fits, seconds = self.plan(c2, clients + 1)
            self.assertEqual(set(fits), set(running), (clients, releases))
            self.assertLess(seconds, 1.0, (clients, releases))
            state = c2.service.state
            after = {"wren/" + k: versions.parse("wren", v) for k, v in fits.items()}
            self.assertGreaterEqual(after["wren/lib"], versions.parse("wren", "1.1.0"))
            for key, version in after.items():
                for needed, low, high in state.needs(key, version):
                    self.assertTrue(inside(after[needed], low, high), (key, needed))

    def test_a_missing_client_release_leaves_the_exposure_open(self):
        c = fresh()
        for v in ("1.0.0", "1.1.0"):
            release(c, "lib", v)
        for n in range(6):
            release(c, "client%d" % n, "1.0.0", ("lib", None, "1.1.0"))
            if n != 3:
                release(c, "client%d" % n, "2.0.0", ("lib", "1.1.0", None))
        advisory(c, "A1", "wren", "lib", "1.1.0")
        wren(c, "d1", lib="1.0.0", **{"client%d" % n: "1.0.0" for n in range(6)})
        plan, seconds = self.plan(c, 20)
        self.assertEqual(plan, {})
        self.assertLess(seconds, 1.0)


class ConstrainedBundleTest(unittest.TestCase):
    """The library, a shared helper, api, worker and many clients. Clients and the worker have releases that
    constrain the helper (some of them would need the helper moved, which costs a slot and is not needed);
    the only way to close the exposure takes the library, api, worker and every client: clients + 3 slots."""

    def build(self, clients, extra_releases=0, broken_client=None, helper_moves=False):
        c = fresh()
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            release(c, "lib", v)
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            release(c, "helper", v)
        for n in range(extra_releases):
            release(c, "lib", "1.2.%d" % n)
            release(c, "helper", "1.3.%d" % n)
        release(c, "api", "1.0.0", ("lib", None, "1.1.0"))
        release(c, "api", "2.0.0", ("lib", "1.1.0", "2.0.0"), ("helper", "1.0.0", "2.0.0"))
        release(c, "worker", "1.0.0", ("lib", None, "1.1.0"))
        if not helper_moves:
            release(c, "worker", "2.0.0", ("lib", "1.1.0", "2.0.0"), ("helper", "1.0.0", "1.1.0"), ("api", "2.0.0", None))
        release(c, "worker", "2.1.0", ("lib", "1.1.0", "2.0.0"), ("helper", "1.1.0", "2.0.0"), ("api", "2.0.0", None))
        release(c, "worker", "3.0.0", ("lib", "2.0.0", None), ("helper", "2.0.0", None), ("api", "2.0.0", None))
        running = {"lib": "1.0.0", "helper": "1.0.0", "api": "1.0.0", "worker": "1.0.0"}
        for n in range(clients):
            name = "client%02d" % n
            running[name] = "1.0.0"
            release(c, name, "1.0.0", ("lib", None, "1.1.0"), ("helper", "1.0.0", "1.1.0"))
            if n != broken_client:
                if not helper_moves:
                    release(c, name, "2.0.0", ("lib", "1.1.0", "2.0.0"), ("helper", "1.0.0", "2.0.0"))
                release(c, name, "2.1.0", ("lib", "1.1.0", "2.0.0"), ("helper", "1.1.0", "2.0.0"))
            release(c, name, "3.0.0", ("lib", "2.0.0", None), ("helper", "2.0.0", None))
        advisory(c, "A1", "wren", "lib", "1.1.0")
        self.assertEqual(wren(c, "d1", **running)[0], 200)
        return c

    def plan(self, c, slots):
        start = time.perf_counter()
        status, body = c.post("/plans", "ops", {"day": 0, "slots": slots})
        self.assertEqual(status, 201)
        return body["plan"]["upgrades"], time.perf_counter() - start

    def test_the_whole_bundle_or_nothing(self):
        for clients, extra in ((18, 0), (18, 40), (28, 0), (28, 40)):
            c = self.build(clients, extra)
            upgrades, seconds = self.plan(c, clients + 2)
            self.assertEqual(upgrades, [], (clients, extra))
            self.assertLess(seconds, 1.0, (clients, extra))
            c = self.build(clients, extra)
            upgrades, seconds = self.plan(c, clients + 3)
            self.assertLess(seconds, 1.0, (clients, extra))
            moved = {u["package"]: u["version"] for u in upgrades}
            self.assertEqual(len(moved), clients + 3, (clients, extra))
            self.assertNotIn("helper", moved)
            self.assertEqual(moved["api"], "2.0.0")
            self.assertEqual(moved["worker"], "2.0.0")
            self.assertTrue(all(moved["client%02d" % n] == "2.0.0" for n in range(clients)))

    def test_a_helper_that_has_to_move_takes_one_more_slot(self):
        for clients in (18, 28):
            upgrades, seconds = self.plan(self.build(clients, 20, helper_moves=True), clients + 3)
            self.assertEqual(upgrades, [])
            upgrades, seconds = self.plan(self.build(clients, 20, helper_moves=True), clients + 4)
            self.assertLess(seconds, 1.0)
            moved = {u["package"]: u["version"] for u in upgrades}
            self.assertEqual(len(moved), clients + 4)
            self.assertNotEqual(moved["helper"], "1.0.0")

    def test_one_client_without_a_fix_blocks_the_bundle(self):
        c = self.build(18, 0, broken_client=7)
        upgrades, seconds = self.plan(c, 40)
        self.assertEqual(upgrades, [])
        self.assertLess(seconds, 1.0)


class SmallShapesAreExactTest(unittest.TestCase):
    """Rules 3 and 4 against brute force on small, densely linked deployments."""

    def test_random_dense_shapes(self):
        rng = random.Random(77)
        closed = 0
        for _ in range(120):
            c = Client()
            c.reset({**RESET, "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]}]})
            names = ["p%d" % i for i in range(rng.randint(3, 5))]
            vs = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
            for n in names:
                for v in rng.sample(vs, rng.randint(2, 4)):
                    needs = []
                    for m in rng.sample([x for x in names if x != n], rng.randint(0, min(3, len(names) - 1))):
                        low, high = sorted(rng.sample(vs + ["3.0.0"], 2))
                        needs.append((m, rng.choice([None, low]), rng.choice([None, high])))
                    release(c, n, v, *needs)
            c.post("/advisories", "feed", {"advisory_id": "A1", "ecosystem": "wren", "package": names[0], "severity": 50,
                                           "ranges": [{"introduced": None, "fixed": "1.1.0"}], "likelihood": 1, "day": 0})
            state = c.service.state
            running = {}
            for n in names:
                if rng.random() < 0.85:
                    running[n] = state.release_text[("wren/" + n, rng.choice(state.releases["wren/" + n]))]
            if not running:
                continue
            wren(c, "d1", **running)
            slots = rng.randint(1, 5)
            status, body = c.post("/plans", "ops", {"day": 1, "slots": slots})
            self.assertEqual(status, 201)
            helper = RandomRulesTest()
            helper.check(state, 1, slots, body["plan"]["upgrades"])
            closed += bool(body["plan"]["upgrades"])
        self.assertGreater(closed, 5)


def brute_force_sets(state, dep_id, taken_pairs, plan_moves, day):
    """Every set of upgrades of the deployment that rule 3 allows next to `plan_moves`: yields dicts."""
    dep = state.deployments[dep_id]
    running = dep["packages"]
    keys = sorted(k for k in running if k not in plan_moves)
    choices = []
    for key in keys:
        newer = [v for v in state.releases[key] if v > running[key] and (key, v) not in state.yanked]
        choices.append([None] + newer)
    for combo in itertools.product(*choices):
        added = {k: v for k, v in zip(keys, combo) if v is not None}
        if not added:
            continue
        moves = {**plan_moves, **added}
        after = {**running, **moves}
        ok = True
        for key, version in after.items():
            for needed, low, high in state.needs(key, version):
                if (key in moves or needed in moves) and (needed not in after or not inside(after[needed], low, high)):
                    ok = False
        if ok:
            yield added


class RandomRulesTest(unittest.TestCase):
    """Rules 3 and 4 with requirements, against a brute force that follows the job's wording."""

    def test_random_plans(self):
        rng = random.Random(21)
        nonempty = bundles = 0
        for round_ in range(70):
            c = Client()
            c.reset({**RESET, "deployments": [
                {"deployment_id": "d%d" % i, "team_id": "t1", "criticality": rng.randint(1, 5),
                 "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(3)]})
            names = ["p%d" % i for i in range(4)]
            versions_of = {n: ["1.0.0", "1.1.0", "2.0.0", "2.1.0"][:rng.randint(2, 4)] for n in names}
            for n in names:
                for v in versions_of[n]:
                    others = [m for m in names if m != n]
                    needs = []
                    for m in rng.sample(others, rng.choice([0, 0, 1, 2])):
                        low, high = sorted(rng.sample(["1.0.0", "1.1.0", "2.0.0", "2.1.0", "3.0.0"], 2))
                        needs.append((m, rng.choice([None, low]), rng.choice([None, high])))
                    release(c, n, v, *needs)
            for i in range(rng.randint(1, 4)):
                package = rng.choice(names)
                c.post("/advisories", "feed", {
                    "advisory_id": "A%d" % i, "ecosystem": "wren", "package": package, "severity": rng.choice([0, 30, 80]),
                    "ranges": [{"introduced": rng.choice([None, "1.0.0"]), "fixed": rng.choice(["1.1.0", "2.0.0", "2.1.0"])}],
                    "likelihood": 10, "day": 0})
            for d in range(3):
                running = {n: rng.choice(versions_of[n]) for n in rng.sample(names, rng.randint(2, 4))}
                wren(c, "d%d" % d, **running)
            for _ in range(rng.randint(0, 1)):
                package = rng.choice(names)
                c.post("/yanks", "feed", {"ecosystem": "wren", "package": package,
                                          "version": rng.choice(versions_of[package]), "day": 0})
            slots = rng.randint(1, 6)
            status, body = c.post("/plans", "ops", {"day": 1, "slots": slots})
            self.assertEqual(status, 201)
            state = c.service.state
            nonempty += bool(body["plan"]["upgrades"])
            bundles += any(len([u for u in body["plan"]["upgrades"] if u["deployment_id"] == "d%d" % d]) > 1 for d in range(3))
            self.check(state, 1, slots, body["plan"]["upgrades"])
        self.assertGreater(nonempty, 20)

    def check(self, state, day, slots, upgrades):
        moves, units = {}, set()
        for up in upgrades:
            key = "wren/" + up["package"]
            version = versions.parse("wren", up["version"])
            moves.setdefault(up["deployment_id"], {})[key] = version
            units.add((key, version))
        self.assertLessEqual(len(units), slots)
        for dep_id, mine in moves.items():
            dep = state.deployments[dep_id]
            running = dep["packages"]
            for key, version in mine.items():
                self.assertGreater(version, running[key])
                self.assertNotIn((key, version), state.yanked)
            after = {**running, **mine}
            for key, version in after.items():
                for needed, low, high in state.needs(key, version):
                    if key in mine or needed in mine:
                        self.assertTrue(needed in after and inside(after[needed], low, high), (dep_id, key, needed))
        if len(units) >= slots:
            return
        for dep_id in state.exposures:
            plan_moves = moves.get(dep_id, {})
            for added in brute_force_sets(state, dep_id, set(), plan_moves, day):
                fresh = {(k, v) for k, v in added.items()} - units
                if len(units) + len(fresh) > slots:
                    continue
                for adv_id in state.exposures[dep_id]:
                    advisory = state.advisories[adv_id]
                    package = advisory["package"]
                    if package in added and not in_ranges(added[package], advisory["ranges"]):
                        self.fail("rule 4: %s could close %s with %s" % (dep_id, adv_id, added))


class HistoryTest(unittest.TestCase):
    def build(self):
        c = fresh()
        release(c, "libz", "1.0.0")
        release(c, "libz", "1.1.0")
        release(c, "api", "1.0.0", ("libz", None, None))
        wren(c, "d1", day=0, libz="1.0.0", api="1.0.0")
        advisory(c, "A1", "wren", "libz", "1.1.0", severity=80, day=1)   # the exposure opens with it, on day 1
        c.post("/advisories/A1/exploited", "feed", {"day": 3})
        c.post("/deployments/d1/changes", "ops", {"day": 4, "criticality": 5, "windows": [2]})
        wren(c, "d1", day=6, libz="1.1.0", api="1.0.0")          # closes it on day 6
        release(c, "libz", "1.2.0", day=9)
        return c

    def test_reading_exposures_and_summary_as_they_stood(self):
        c = self.build()
        for day, want in ((0, []), (1, ["d1"]), (5, ["d1"]), (6, []), (9, [])):
            _, body = c.call("GET", "/exposures?as_of=%d" % day, "ops")
            self.assertEqual([e["deployment_id"] for e in body["exposures"]], want, day)
        _, past = c.call("GET", "/exposures?as_of=2", "ops")
        self.assertEqual((past["exposures"][0]["exploited"], past["exposures"][0]["via"]), (False, ["api"]))
        _, past = c.call("GET", "/exposures?as_of=5", "ops")
        self.assertEqual(past["exposures"][0]["exploited"], True)
        self.assertEqual(c.call("GET", "/summary?as_of=2", "ops")[1], {
            "day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 80})
        self.assertEqual(c.call("GET", "/summary?as_of=3", "ops")[1]["risk"], 3 * 80 * 10)
        self.assertEqual(c.call("GET", "/summary?as_of=5", "ops")[1]["risk"], 5 * 80 * 10)
        self.assertEqual(c.call("GET", "/summary?as_of=9", "ops")[1], c.call("GET", "/summary", "ops")[1])

    def test_a_version_seen_then_is_the_one_shown(self):
        c = self.build()
        wren(c, "d1", day=9, libz="1.0.0", api="1.0.0")    # exposed again on day 9, a new exposure
        _, now = c.call("GET", "/exposures", "ops")
        self.assertEqual(now["exposures"][0]["opened_day"], 9)
        _, then = c.call("GET", "/exposures?as_of=5", "ops")
        self.assertEqual((then["exposures"][0]["opened_day"], then["exposures"][0]["version"]), (1, "1.0.0"))

    def test_a_deployment_as_it_stood(self):
        c = self.build()
        for day, crit, windows, last in ((0, 3, [0, 1, 2, 3, 4, 5, 6], 0), (3, 3, [0, 1, 2, 3, 4, 5, 6], 0),
                                        (4, 5, [2], 0), (6, 5, [2], 6)):
            got = c.call("GET", "/deployments/d1?as_of=%d" % day, "ops")[1]["deployment"]
            self.assertEqual((got["criticality"], got["windows"], got["last_scan_day"]), (crit, windows, last), day)
        self.assertEqual(c.call("GET", "/deployments/d1?as_of=5", "ops")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        self.assertEqual(c.call("GET", "/deployments/d2?as_of=5", "ops")[1]["deployment"]["last_scan_day"], None)
        self.assertEqual(c.call("GET", "/deployments/d2?as_of=5", "ops")[1]["deployment"]["packages"], [])

    def test_as_of_is_validated(self):
        c = self.build()
        for bad in ("-1", "10", "x", "1.5", "", "01", "%2B1", "1e1", "99999999999999999999"):
            for path in ("/exposures", "/summary", "/deployments/d1"):
                self.assertEqual(c.call("GET", "%s?as_of=%s" % (path, bad), "ops")[0], 422, (path, bad))
        self.assertEqual(c.call("GET", "/exposures?as_of=1&as_of=2", "ops")[0], 422)
        self.assertEqual(c.call("GET", "/exposures?limit=0&as_of=x", "ops")[0], 422)
        self.assertEqual(c.call("GET", "/exposures?as_of=2&deployment_id=nope", "ops")[0], 404)
        self.assertEqual(c.call("GET", "/exposures?as_of=2&ecosystem=wren", "tt1")[0], 200)
        self.assertEqual(c.call("GET", "/exposures?as_of=5&ecosystem=crane", "ops")[1]["exposures"], [])
        self.assertEqual(c.call("GET", "/summary?as_of=5", "tt1")[0], 403)

    def test_an_export_is_never_stale(self):
        c = self.build()
        first = c.call("GET", "/_test/export")
        self.assertEqual(c.call("GET", "/_test/export"), first)
        c.post("/releases", "feed", {"ecosystem": "wren", "package": "libz", "version": "9.0.0", "day": 12})
        second = c.call("GET", "/_test/export")
        self.assertNotEqual(second, first)
        c.post("/releases", "feed", {"ecosystem": "wren", "package": "libz", "version": "9.0.0", "day": 13}, key="same")
        refused = c.call("GET", "/_test/export")        # a refusal is remembered too
        self.assertNotEqual(refused, second)
        c.open()
        self.assertEqual(c.call("GET", "/_test/export"), refused)
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=refused[1])[0], 204)
        self.assertEqual(other.call("GET", "/_test/export"), refused)

    def test_a_warm_export_is_ready_after_a_quiet_moment_and_never_stale(self):
        import app.service as service_module
        service_module.WARM_AFTER = 0.05
        c = self.build()
        c.service.start_warmer()
        c.post("/releases", "feed", {"ecosystem": "wren", "package": "libz", "version": "8.0.0", "day": 20})
        for _ in range(100):
            time.sleep(0.05)
            cache = c.service.state.export_cache
            if cache is not None and cache[0] == c.service.state.revision:
                break
        self.assertEqual(c.service.state.export_cache[0], c.service.state.revision)
        self.assertIn("8.0.0", json.dumps(c.call("GET", "/_test/export")[1]))
        for n in range(5):                  # writes racing the warmer: every export shows the last write
            c.post("/releases", "feed", {"ecosystem": "wren", "package": "libz", "version": "8.%d.0" % (n + 1), "day": 21})
            self.assertIn("8.%d.0" % (n + 1), json.dumps(c.call("GET", "/_test/export")[1]))
            time.sleep(0.06)

    def test_the_past_survives_a_restart_and_an_export(self):
        c = self.build()
        reads = ["/exposures?as_of=%d" % d for d in range(10)] + ["/summary?as_of=%d" % d for d in range(10)] \
            + ["/deployments/d1?as_of=%d" % d for d in range(10)]
        before = [c.call("GET", r, "ops") for r in reads]
        c.open()
        self.assertEqual([c.call("GET", r, "ops") for r in reads], before)
        _, doc = c.call("GET", "/_test/export")
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=doc)[0], 204)
        self.assertEqual([other.call("GET", r, "ops") for r in reads], before)
        doc["history"]["closed"] = []
        self.assertEqual(Client().call("POST", "/_test/import", body=doc)[0], 422)

    def test_days_of_any_size_stay_exact(self):
        for exponent in (31, 40, 400):
            big = 10 ** exponent
            c = fresh()
            release(c, "libz", "1.0.0", day=big)
            release(c, "libz", "1.1.0", day=big)
            advisory(c, "A1", "wren", "libz", "1.1.0", day=big)
            wren(c, "d1", day=big, libz="1.0.0")
            self.assertEqual(c.call("GET", "/summary", "ops")[1]["day"], big)
            for path in ("/summary", "/exposures", "/deployments/d1"):
                self.assertEqual(c.call("GET", "%s?as_of=%d" % (path, big), "ops")[0], 200, (path, exponent))
                self.assertEqual(c.call("GET", "%s?as_of=%d" % (path, big + 1), "ops")[0], 422)
                self.assertEqual(c.call("GET", "%s?as_of=%d" % (path, big - 1), "ops")[0], 200)
            _, summary = c.call("GET", "/summary?as_of=%d" % (big - 1), "ops")
            self.assertEqual(summary["day"], big - 1)
            self.assertEqual(c.post("/freezes", "ops", {"deployment_id": "d1", "from": big, "until": big * 2, "day": big})[0], 201)
            wren(c, "d1", day=big + 5, libz="1.1.0")
            _, exposures = c.call("GET", "/exposures?as_of=%d" % (big + 1), "ops")
            self.assertEqual(exposures["exposures"][0]["opened_day"], big)
            self.assertEqual(c.call("GET", "/exposures?after=d1/A0&limit=500", "ops")[0], 200)
            self.assertEqual(c.call("GET", "/exposures?limit=%d" % 10 ** 30, "ops")[0], 422)

    def test_large_days_stay_exact(self):
        big = 9007199254740993
        c = fresh()
        release(c, "libz", "1.0.0", day=big)
        release(c, "libz", "1.1.0", day=big)
        advisory(c, "A1", "wren", "libz", "1.1.0", day=big)
        wren(c, "d1", day=big, libz="1.0.0")
        wren(c, "d1", day=big + 2, libz="1.1.0")
        self.assertEqual(c.call("GET", "/exposures?as_of=%d" % (big + 1), "ops")[1]["exposures"][0]["opened_day"], big)
        self.assertEqual(c.call("GET", "/summary?as_of=%d" % (big + 1), "ops")[1]["day"], big + 1)


@unittest.skipUnless(os.path.isdir(STAGE_2), "stage-2 sources not present")
class StageTwoImportTest(unittest.TestCase):
    SCRIPT = """
import json, sys
sys.path.insert(0, %r)
from tests.harness import Client
from tests.test_stage2 import fresh, release, advisory, scan
c = fresh()
release(c, "heron", "libz", "1.0", "2.0", "2.1")
advisory(c, "A1", "heron", "libz", "2.0", day=1)
scan(c, "d1", ("heron", "libz", "1.0.0"), day=1)
c.post("/yanks", "feed", {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 2})
c.post("/freezes", "ops", {"deployment_id": "d2", "from": 2, "until": 5, "day": 2})
first = c.post("/plans", "ops", {"day": 3, "slots": 2}, key="plan3")
print(json.dumps({"export": c.call("GET", "/_test/export")[1], "plan": first}))
"""

    def test_a_stage_two_export_continues_here(self):
        out = subprocess.run([sys.executable, "-c", self.SCRIPT % os.path.abspath(STAGE_2)], capture_output=True,
                             text=True, cwd=STAGE_2, check=True).stdout
        made = json.loads(out)
        c = Client()
        self.assertEqual(c.call("POST", "/_test/import", body=made["export"])[0], 204)
        self.assertEqual(c.post("/plans", "ops", {"day": 3, "slots": 2}, key="plan3"), (201, made["plan"][1]))
        _, now = c.call("GET", "/exposures", "ops")
        self.assertEqual([(e["version"], e["via"], e["opened_day"]) for e in now["exposures"]], [("1.0.0", ["libz"], 1)])
        for bad in (0, 1, 2):
            self.assertEqual(c.call("GET", "/summary?as_of=%d" % bad, "ops")[0], 200 if bad >= 3 else 422)
        self.assertEqual(c.call("GET", "/summary?as_of=3", "ops")[1]["open_exposures"], 1)
        c.post("/deployments/d1/scans", "scan", {"day": 5, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "2.0"}]}, key="s5")
        self.assertEqual(c.call("GET", "/summary?as_of=4", "ops")[1]["open_exposures"], 1)
        self.assertEqual(c.call("GET", "/summary?as_of=5", "ops")[1]["open_exposures"], 0)
        self.assertEqual(c.call("GET", "/deployments/d1?as_of=4", "ops")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        _, mine = c.call("GET", "/_test/export")
        other = Client()
        self.assertEqual(other.call("POST", "/_test/import", body=mine)[0], 204)
        self.assertEqual(other.call("GET", "/summary?as_of=3", "ops")[0], 200)
        self.assertEqual(other.call("GET", "/summary?as_of=2", "ops")[0], 422)


@unittest.skipUnless(os.path.isdir(STAGE_1), "stage-1 sources not present")
class StageOneImportTest(unittest.TestCase):
    SCRIPT = """
import json, sys
sys.path.insert(0, %r)
from tests.harness import Client
c = Client()
c.reset()
for v in ("1.0.0", "1.1.0"):
    c.post("/releases", "feed", {"package": "libz", "version": v, "day": 0}, key="rel" + v)
c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 5, "day": 1,
       "ranges": [{"introduced": None, "fixed": "1.1.0"}]}, key="adv")
c.post("/deployments/d1/scans", "scan", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, key="scan")
print(json.dumps({"export": c.call("GET", "/_test/export")[1],
                  "advisory": c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 75,
                  "likelihood": 5, "day": 1, "ranges": [{"introduced": None, "fixed": "1.1.0"}]}, key="adv")}))
"""

    def test_a_stage_one_export_continues_here(self):
        out = subprocess.run([sys.executable, "-c", self.SCRIPT % os.path.abspath(STAGE_1)], capture_output=True,
                             text=True, cwd=STAGE_1, check=True).stdout
        made = json.loads(out)
        c = Client()
        self.assertEqual(c.call("POST", "/_test/import", body=made["export"])[0], 204)
        replay = c.post("/advisories", "feed", {"advisory_id": "A1", "package": "libz", "severity": 75,
                                                "likelihood": 5, "day": 1, "ranges": [{"introduced": None, "fixed": "1.1.0"}]},
                        key="adv")
        self.assertEqual(replay, (201, made["advisory"][1]))
        _, now = c.call("GET", "/exposures", "ops")
        self.assertEqual([(e["ecosystem"], e["via"]) for e in now["exposures"]], [("plain", ["libz"])])
        self.assertEqual(c.call("GET", "/summary?as_of=0", "ops")[0], 422)
        self.assertEqual(c.call("GET", "/summary?as_of=1", "ops")[1]["open_exposures"], 1)


if __name__ == "__main__":
    unittest.main()
