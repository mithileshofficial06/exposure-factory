"""Chooses the upgrades of a plan.

Each (deployment, package) pair that has an open exposure gets its best target:
a released newer version that closes at least one exposure, scored by the weight
it removes minus the weight of exposures the target itself would open, both
projected over HORIZON days (overdue x5 and exploited x10 are looked ahead; an
unexploited advisory counts its likelihood towards being exploited). Pairs are
taken best first until the slots run out, so fewer than `slots` upgrades are made
only when no pair has a closing target left.
"""
from bisect import bisect_right

from .model import fix_window, in_ranges

HORIZON = 21


def projected_loss(criticality, severity, exploited, likelihood, fix_by, day):
    multiplier = 10000 if exploited else 1000 + 9 * likelihood
    late = max(0, HORIZON - max(0, fix_by - day + 1))
    return criticality * severity * multiplier * (HORIZON - late + 5 * late)


class _PackageTargets:
    """Distinct exposure profiles of a package's versions, newest version first."""

    def __init__(self, state, package):
        self.versions = state.releases.get(package, [])
        advisories = [state.advisories[a] for a in state.advisories_by_package.get(package, ())]
        self._suffix = [()] * (len(self.versions) + 1)
        seen = {}
        for index in range(len(self.versions) - 1, -1, -1):
            version = self.versions[index]
            profile = frozenset(a["advisory_id"] for a in advisories
                                if in_ranges(version, a["ranges"]))
            seen.setdefault(profile, version)  # first seen is the newest; dict keeps that order
            self._suffix[index] = tuple(seen.items())

    def newer_than(self, version):
        return self._suffix[bisect_right(self.versions, version)]


def _targets_for(state, package):
    """Cached per package until a release or advisory of that package is added."""
    stamp = (len(state.releases.get(package, ())), len(state.advisories_by_package.get(package, ())))
    cached = state.target_cache.get(package)
    if cached is None or cached[0] != stamp:
        cached = state.target_cache[package] = (stamp, _PackageTargets(state, package))
    return cached[1]


def _best_target(state, targets, current, open_values, criticality, day):
    best = None
    for profile, version in targets.newer_than(current):
        closed = open_values.keys() - profile
        if not closed:
            continue
        score = sum(open_values[a] for a in closed)
        for adv_id in profile - open_values.keys():
            advisory = state.advisories[adv_id]
            score -= projected_loss(
                criticality, advisory["severity"], advisory["exploited_day"] is not None,
                advisory["likelihood"], day + fix_window(advisory["severity"]), day)
        if best is None or score > best[0]:
            best = (score, version)
    return best


def plan_upgrades(state, day, slots):
    """List of (deployment_id, package, version) for a plan on `day`."""
    if slots == 0:
        return []
    weekday = day % 7
    targets = {}
    candidates = []
    for dep_id, exposures in state.exposures.items():
        dep = state.deployments[dep_id]
        if weekday not in dep["windows"]:
            continue
        by_package = {}
        for adv_id, (_, fix_by) in exposures.items():
            advisory = state.advisories[adv_id]
            value = projected_loss(dep["criticality"], advisory["severity"],
                                   advisory["exploited_day"] is not None,
                                   advisory["likelihood"], fix_by, day)
            by_package.setdefault(advisory["package"], {})[adv_id] = value
        for package, open_values in by_package.items():
            if package not in targets:
                targets[package] = _targets_for(state, package)
            best = _best_target(state, targets[package], dep["packages"][package],
                                open_values, dep["criticality"], day)
            if best is not None:
                candidates.append((-best[0], dep_id, package, best[1]))
    candidates.sort(key=lambda c: c[:3])
    return [(dep_id, package, version) for _, dep_id, package, version in candidates[:slots]]
