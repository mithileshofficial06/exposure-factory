"""Chooses the upgrades of a plan.

Every (deployment, package) pair that has an open exposure and a closing release
gets its best target: the newer release that removes the most weight, projected
over HORIZON days (overdue x5 and exploited x10 are looked ahead; likelihood
counts as the chance of exploit), minus the weight of exposures the target
would open itself. Pairs are taken best first until the slots run out, so fewer
than `slots` upgrades are made only when no pair has a closing target left.

Pairs are examined in the order of a cheap upper bound of their score and the
search stops once no remaining pair can beat the slots already chosen, so a plan
costs little when `slots` is small.
"""
import heapq
from bisect import bisect_right

from .model import fix_window, in_ranges

HORIZON = 21
MAX_FACTOR = 5 * HORIZON  # largest value of HORIZON + 4 * days_late


def multiplier(advisory):
    return 10000 if advisory["exploited_day"] is not None else 1000 + 9 * advisory["likelihood"]


def lateness_factor(fix_by, day):
    late = day + HORIZON - 1 - fix_by
    return HORIZON + 4 * (0 if late < 0 else HORIZON if late > HORIZON else late)


class PackageIndex:
    """Release profiles of one package: which advisories hold for each version."""

    def __init__(self, state, package):
        self.versions = state.releases.get(package, [])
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
    stamp = (len(state.releases.get(package, ())), len(state.advisories_by_package.get(package, ())))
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


def _best(state, dep_id, dep, package, version, day, opened_cost):
    profile, found = _package_index(state, package).options(state, package, version)
    crit = dep["criticality"]
    exposures = state.exposures[dep_id]
    value = {}
    for adv_id in profile:
        advisory = state.advisories[adv_id]
        value[adv_id] = (crit * advisory["severity"] * multiplier(advisory)
                         * lateness_factor(exposures[adv_id][1], day))
    best = None
    for target, closed, opened in found:
        score = sum(value[a] for a in closed)
        for adv_id in opened:
            cost = opened_cost.get(adv_id)
            if cost is None:
                advisory = state.advisories[adv_id]
                cost = opened_cost[adv_id] = (advisory["severity"] * multiplier(advisory) * lateness_factor(
                    day + fix_window(advisory["severity"]), day))
            score -= crit * cost
        if best is None or score > best[0]:
            best = (score, target)
    return best


def plan_upgrades(state, day, slots):
    """List of (deployment_id, package, version) for a plan on `day`."""
    if slots == 0:
        return []
    weekday = day % 7
    pairs = []
    for dep_id in state.exposures:
        dep = state.deployments[dep_id]
        if weekday not in dep["windows"]:
            continue
        for package, version in dep["packages"].items():
            bound = _bound(state, dep, package, version)
            if bound is not None:
                pairs.append((bound, dep_id, package))
    pairs.sort(key=lambda p: -p[0])
    chosen, kth, opened_cost = [], [], {}
    for bound, dep_id, package in pairs:
        if len(kth) == slots and bound < kth[0]:
            break
        dep = state.deployments[dep_id]
        score, target = _best(state, dep_id, dep, package, dep["packages"][package], day, opened_cost)
        chosen.append((-score, dep_id, package, target))
        heapq.heappush(kth, score)
        if len(kth) > slots:
            heapq.heappop(kth)
    chosen.sort(key=lambda c: c[:3])
    return [(dep_id, package, target) for _, dep_id, package, target in chosen[:slots]]
