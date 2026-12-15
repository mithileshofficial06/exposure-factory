"""Chooses the upgrades of a plan.

A pair is a deployment running a package. A pair that is in its window, not frozen
and has an open exposure that some newer release (not yanked) closes can be upgraded.
The value of upgrading it to a release is the weight it removes minus the weight of
exposures the release opens, projected over HORIZON days (overdue x5 and exploited x10
are looked ahead).

A plan has `slots` slots. A plain package upgrade takes a slot on its own; the upgrades of
one other package to one version share a slot. So the plan is built from *items*:
a plain pair, or a (package, version) target that any number of deployments can ride on.
Items are taken best first by lazy greedy search on marginal gain, in two phases:
first only what lowers the loss, then, while slots remain, whatever else closes an
exposure, least harmful first (rule 4). Upper bounds keep the first phase cheap when
slots are few.
"""
import heapq
from bisect import bisect_right

from .model import fix_window, in_ranges
from .packages import split_key

HORIZON = 21
MAX_FACTOR = 5 * HORIZON  # largest value of HORIZON + 4 * days_late

PAIR_BOUND, PACKAGE_BOUND, PAIR, TARGET = 0, 1, 2, 3  # kinds of heap entry


def multiplier(advisory):
    return 10 if advisory["exploited_day"] is not None else 1


def lateness_factor(fix_by, day):
    late = day + HORIZON - 1 - fix_by
    return HORIZON + 4 * (0 if late < 0 else HORIZON if late > HORIZON else late)


class PackageIndex:
    """Releases of one package that may be installed, and which advisories hold for each."""

    def __init__(self, state, package):
        self.versions = [v for v in state.releases.get(package, ()) if (package, v) not in state.yanked]
        advisories = [state.advisories[a] for a in state.advisories_by_package.get(package, ())]
        self.profiles = [frozenset(a["advisory_id"] for a in advisories if in_ranges(v, a["ranges"]))
                         for v in self.versions]
        self.options_cache = {}

    def profile_of(self, state, package, version):
        index = bisect_right(self.versions, version) - 1
        if index >= 0 and self.versions[index] == version:
            return self.profiles[index]
        return frozenset(a for a in state.advisories_by_package.get(package, ())
                         if in_ranges(version, state.advisories[a]["ranges"]))

    def options(self, state, package, version):
        """(profile, [(target, closed ids, opened ids)]) newest target first, closing ones only."""
        cached = self.options_cache.get(version)
        if cached is None:
            current = self.profile_of(state, package, version)
            seen, found = set(), []
            for index in range(len(self.versions) - 1, bisect_right(self.versions, version) - 1, -1):
                profile = self.profiles[index]
                if profile in seen:
                    continue
                seen.add(profile)
                if current - profile:
                    found.append((self.versions[index], tuple(sorted(current - profile)),
                                  tuple(sorted(profile - current))))
            cached = self.options_cache[version] = (current, found)
        return cached


def _package_index(state, package):
    stamp = (len(state.releases.get(package, ())), len(state.advisories_by_package.get(package, ())),
             state.yank_count.get(package, 0))
    cached = state.target_cache.get(package)
    if cached is None or cached[0] != stamp:
        cached = state.target_cache[package] = (stamp, PackageIndex(state, package))
    return cached[1]


def _bound(state, dep, package, version):
    """Upper bound of the pair's best score (possibly 0); None when no release closes anything."""
    key = (version, state.package_rev.get(package, 0), dep["criticality"])
    entry = state.pair_cache.get((dep["deployment_id"], package))
    if entry is None or entry[0] != key:
        profile, found = _package_index(state, package).options(state, package, version)
        total = 0
        for adv_id in profile:
            advisory = state.advisories[adv_id]
            total += advisory["severity"] * multiplier(advisory)
        bound = MAX_FACTOR * dep["criticality"] * total if found else None
        entry = state.pair_cache[(dep["deployment_id"], package)] = (key, bound)
    return entry[1]


class _Scorer:
    """Scores the upgrade of a pair to each target that closes something."""

    def __init__(self, state, day):
        self.state, self.day, self.opened_cost = state, day, {}

    def scores(self, dep_id, package):
        """[(target, score)] for the pair, newest target first."""
        state, day = self.state, self.day
        dep = state.deployments[dep_id]
        profile, found = _package_index(state, package).options(state, package, dep["packages"][package])
        crit = dep["criticality"]
        exposures = state.exposures[dep_id]
        value = {}
        for adv_id in profile:
            advisory = state.advisories[adv_id]
            value[adv_id] = (crit * advisory["severity"] * multiplier(advisory)
                             * lateness_factor(exposures[adv_id][1], day))
        out = []
        for target, closed, opened in found:
            score = sum(value[a] for a in closed)
            for adv_id in opened:
                score -= crit * self._opened_cost(adv_id)
            out.append((target, score))
        return out

    def _opened_cost(self, adv_id):
        cost = self.opened_cost.get(adv_id)
        if cost is None:
            advisory = self.state.advisories[adv_id]
            cost = self.opened_cost[adv_id] = (
                advisory["severity"] * multiplier(advisory)
                * lateness_factor(self.day + fix_window(advisory["severity"]), self.day))
        return cost


class _SharedPackage:
    """A non-plain package: deployments upgraded to one version share the slot."""

    def __init__(self, scorer, package, deps):
        self.package = package
        self.scores = {}        # target -> {dep_id: score}
        for dep_id in deps:
            for target, score in scorer.scores(dep_id, package):
                self.scores.setdefault(target, {})[dep_id] = score
        self.assigned = {}      # dep_id -> (target, score)
        self.refs = {}          # target -> deployments assigned to it

    def gain(self, target, forced):
        """Marginal gain of taking `target`; 0 (or less) when it adds nothing worth taking."""
        total, fresh = 0, False
        for dep_id, score in self.scores[target].items():
            current = self.assigned.get(dep_id)
            if current is None:
                if forced or score > 0:
                    total += score
                    fresh = True
            elif score > current[1]:
                total += score - current[1]
                fresh = fresh or not forced
        return total if fresh else None

    def take(self, target, forced):
        for dep_id, score in self.scores[target].items():
            current = self.assigned.get(dep_id)
            if current is None:
                if forced or score > 0:
                    self._assign(dep_id, target, score)
            elif score > current[1]:
                self._release(dep_id, current[0])
                self._assign(dep_id, target, score)

    def ride(self):
        """Free riders: deployments that can still join a version the plan already takes."""
        for dep_id in {d for t in self.refs for d in self.scores[t]} - set(self.assigned):
            options = [(self.scores[t][dep_id], t) for t in self.refs if dep_id in self.scores[t]]
            if options:
                score, target = max(options, key=lambda o: (o[0], o[1]))
                self._assign(dep_id, target, score)

    def slots(self):
        return len(self.refs)

    def _assign(self, dep_id, target, score):
        self.assigned[dep_id] = (target, score)
        self.refs[target] = self.refs.get(target, 0) + 1

    def _release(self, dep_id, target):
        self.refs[target] -= 1
        if not self.refs[target]:
            del self.refs[target]


class _Plan:
    def __init__(self, state, day, slots):
        self.state, self.day, self.limit = state, day, slots
        self.scorer = _Scorer(state, day)
        self.pairs = {}      # plain pair -> (dep_id, package, target) taken
        self.shared = {}     # package -> _SharedPackage
        self.deps = {}       # package -> eligible deployment ids

    def used(self):
        return len(self.pairs) + sum(p.slots() for p in self.shared.values())

    def full(self):
        return self.used() >= self.limit

    def package(self, package):
        if package not in self.shared:
            self.shared[package] = _SharedPackage(self.scorer, package, self.deps[package])
        return self.shared[package]

    def upgrades(self):
        out = [(d, p, t) for d, p, t in self.pairs.values()]
        for package, shared in self.shared.items():
            out += [(dep_id, package, target) for dep_id, (target, _) in shared.assigned.items()]
        return sorted(out, key=lambda u: (u[0], split_key(u[1])))


def _eligible(state, day):
    """package -> [(bound, dep_id)] of the pairs that may be upgraded on `day`."""
    weekday, found = day % 7, {}
    for dep_id in state.exposures:
        dep = state.deployments[dep_id]
        if weekday not in dep["windows"] or state.is_frozen(dep, day):
            continue
        for package, version in dep["packages"].items():
            bound = _bound(state, dep, package, version)
            if bound is not None:
                found.setdefault(package, []).append((bound, dep_id))
    return found


def _seed_bounds(plan, eligible):
    heap = []
    for package, entries in eligible.items():
        plan.deps[package] = [dep_id for _, dep_id in entries]
        if package.startswith("plain/"):
            heap += [(-bound, package, PAIR_BOUND, dep_id) for bound, dep_id in entries]
        else:
            heap.append((-sum(b for b, _ in entries), package, PACKAGE_BOUND, ""))
    heapq.heapify(heap)
    return heap


def _first_phase(plan, eligible):
    """Take what lowers the loss. Pairs and packages are looked at in the order of their upper bounds."""
    heap = _seed_bounds(plan, eligible)
    while heap and not plan.full() and heap[0][0] < 0:
        entry = heapq.heappop(heap)
        package, kind, second = entry[1:4]
        if kind == PAIR_BOUND:
            target, score = max(plan.scorer.scores(second, package), key=lambda s: s[1])
            if score > 0:
                heapq.heappush(heap, (-score, package, PAIR, second, target))
        elif kind == PACKAGE_BOUND:
            _push_targets(plan, heap, package, forced=False)
        elif kind == PAIR:
            plan.pairs[(package, second)] = (second, package, entry[4])
        elif _recheck(plan, heap, entry, forced=False):
            plan.shared[package].take(second, False)


def _push_targets(plan, heap, package, forced):
    shared = plan.package(package)
    for target in shared.scores:
        gain = shared.gain(target, forced)
        if gain is not None and (forced or gain > 0):
            heapq.heappush(heap, (-gain, package, TARGET, target))


def _recheck(plan, heap, entry, forced):
    """True when the target's marginal gain is still what the entry says (so it is the best left)."""
    package, target = entry[1], entry[3]
    gain = plan.shared[package].gain(target, forced)
    if gain is None or (gain <= 0 and not forced):
        return False
    if -gain == entry[0]:
        return True
    heapq.heappush(heap, (-gain, package, TARGET, target))
    return False


def _second_phase(plan, eligible):
    """Slots remain: any upgrade that still closes an exposure fills them, least harmful first."""
    heap = []
    for package, entries in eligible.items():
        if package.startswith("plain/"):
            for _, dep_id in entries:
                if (package, dep_id) not in plan.pairs:
                    target, score = max(plan.scorer.scores(dep_id, package), key=lambda s: s[1])
                    heap.append((-score, package, PAIR, dep_id, target))
        else:
            _push_targets(plan, heap, package, forced=True)
    heapq.heapify(heap)
    while heap and not plan.full():
        entry = heapq.heappop(heap)
        package, kind, second = entry[1:4]
        if kind == PAIR:
            plan.pairs[(package, second)] = (second, package, entry[4])
        elif _recheck(plan, heap, entry, forced=True):
            plan.shared[package].take(second, True)


def plan_upgrades(state, day, slots):
    """List of (deployment_id, package key, version key) for a plan on `day`."""
    if slots == 0:
        return []
    eligible = _eligible(state, day)
    plan = _Plan(state, day, slots)
    _first_phase(plan, eligible)
    if not plan.full():
        _second_phase(plan, eligible)
    if not plan.full():
        for shared in plan.shared.values():
            shared.ride()
    return plan.upgrades()
