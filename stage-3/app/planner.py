"""Chooses the upgrades of a plan.

The unit of choice is an *alternative*: a set of upgrades of one deployment that rule 3
allows (every requirement of an upgraded package and every requirement on one still holds
once they are carried out together) and that closes an open exposure. Alternatives are found
by a search that mends a broken requirement by moving the required package into its range
or the requiring package to a newer release, and is exact: it finds a set whenever one fits.

An alternative is worth the weight it removes minus the weight of exposures its releases
open, projected over HORIZON days (overdue x5 and exploited x10 are looked ahead). It costs
slots: a plain upgrade takes one on its own, the upgrades of one other package to one version
share one. Alternatives are taken best first by value per slot, where the price of a slot
other deployments could share is divided among them (greedy search, first phase: only what
lowers the loss). Slots left over are then filled with whatever else closes an exposure,
until no set of upgrades of any deployment that fits is left (rule 4).
"""
import heapq
from bisect import bisect_right

from .graph import inside
from .model import fix_window, in_ranges
from .packages import sort_key, split_key

HORIZON = 21
TRIES = 6                 # versions tried for a target group when looking for good alternatives
NODES = 400               # search nodes spent on one such try
EXHAUSTIVE_NODES = 20000  # search nodes allowed when proving that no set fits (rule 4)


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
        self.advisories = state.advisories_by_package.get(package, ())
        self.groups_cache = {}

    def profile_of(self, state, version):
        index = bisect_right(self.versions, version) - 1
        if index >= 0 and self.versions[index] == version:
            return self.profiles[index]
        return frozenset(a for a in self.advisories if in_ranges(version, state.advisories[a]["ranges"]))

    def newer(self, version):
        """Installable releases newer than `version`, newest first."""
        return self.versions[bisect_right(self.versions, version):][::-1]

    def groups(self, state, version):
        """[(profile, [releases newest first])] of releases newer than `version` that close at
        least one exposure of a deployment running it; the group with the newest release first."""
        cached = self.groups_cache.get(version)
        if cached is None:
            current = self.profile_of(state, version)
            groups = {}
            for target in self.newer(version):
                profile = self.profile_of(state, target)
                if current - profile:
                    groups.setdefault(profile, []).append(target)
            cached = self.groups_cache[version] = list(groups.items())
        return cached


def _package_index(state, package):
    stamp = (len(state.releases.get(package, ())), len(state.advisories_by_package.get(package, ())),
             state.yank_count.get(package, 0))
    cached = state.target_cache.get(package)
    if cached is None or cached[0] != stamp:
        cached = state.target_cache[package] = (stamp, PackageIndex(state, package))
    return cached[1]


class _Scorer:
    def __init__(self, state, day):
        self.state, self.day, self.opened_cost = state, day, {}

    def move_gain(self, dep_id, package, version):
        """Weight removed minus weight opened by moving the package to `version`."""
        state = self.state
        dep = state.deployments[dep_id]
        index = _package_index(state, package)
        current = index.profile_of(state, dep["packages"][package])
        crit, exposures, gain = dep["criticality"], state.exposures[dep_id], 0
        for adv_id in current - index.profile_of(state, version):
            advisory = state.advisories[adv_id]
            gain += (crit * advisory["severity"] * multiplier(advisory)
                     * lateness_factor(exposures[adv_id][1], self.day))
        for adv_id in index.profile_of(state, version) - current:
            gain -= crit * self._opened_cost(adv_id)
        return gain

    def _opened_cost(self, adv_id):
        cost = self.opened_cost.get(adv_id)
        if cost is None:
            advisory = self.state.advisories[adv_id]
            cost = self.opened_cost[adv_id] = (
                advisory["severity"] * multiplier(advisory)
                * lateness_factor(self.day + fix_window(advisory["severity"]), self.day))
        return cost


class _Deployment:
    """One deployment on the plan's day: what it runs, who requires whom, and what the plan
    already upgrades on it."""

    def __init__(self, state, dep_id):
        self.state, self.dep_id = state, dep_id
        self.running = state.deployments[dep_id]["packages"]
        self.moves = {}
        self.reverse = {}      # package -> [(requiring package, low, high)] at the running versions
        for key, version in self.running.items():
            for dep_key, low, high in state.needs(key, version):
                self.reverse.setdefault(dep_key, []).append((key, low, high))
        self.failed = None     # (epoch, slots left) of the last exhaustive search that found nothing
        self._newer = {}

    def newer(self, package):
        """Releases the deployment may move `package` to, newest first."""
        if package not in self._newer:
            index = _package_index(self.state, package)
            self._newer[package] = index.newer(self.running[package]) if package in self.running else []
        return self._newer[package]

    def broken(self, chosen):
        """The first requirement that does not hold once `chosen` joins the plan's upgrades of
        this deployment, as (requiring package, required package, low, high), or None."""
        moves = {**self.moves, **chosen}
        running, needs = self.running, self.state.needs
        for key in sorted(moves):
            for dep_key, low, high in needs(key, moves[key]):
                version = moves.get(dep_key, running.get(dep_key))
                if version is None or not inside(version, low, high):
                    return key, dep_key, low, high
        for dep_key in sorted(moves):
            for holder, low, high in self.reverse.get(dep_key, ()):
                if holder not in moves and not inside(moves[dep_key], low, high):
                    return holder, dep_key, low, high
        return None

    def signature(self, package, version):
        """What decides whether a search from `package` -> `version` can succeed."""
        needs = self.state.needs(package, version)
        return needs, tuple(inside(version, low, high) for _, low, high in self.reverse.get(package, ()))


class _Alternative:
    __slots__ = ("dep_id", "moves", "gain", "units", "dead", "key")

    def __init__(self, dep_id, moves, gain, units):
        self.dep_id, self.moves, self.gain, self.units, self.dead = dep_id, moves, gain, units, False
        self.key = (dep_id, tuple(sorted(moves.items())))


class _Plan:
    def __init__(self, state, day, slots):
        self.state, self.day, self.limit = state, day, slots
        self.scorer = _Scorer(state, day)
        self.taken = set()
        self.epoch = 0           # grows when a slot other deployments could share is taken
        self.deployments = {}

    def unit(self, dep_id, package, version):
        return ("p", dep_id, package) if package.startswith("plain/") else ("s", package, version)

    def units(self, dep_id, moves):
        return frozenset(self.unit(dep_id, package, version) for package, version in moves.items())

    def left(self):
        return self.limit - len(self.taken)

    def full(self):
        return len(self.taken) >= self.limit

    def take(self, alternative):
        ctx = self.deployments[alternative.dep_id]
        ctx.moves.update(alternative.moves)
        fresh = alternative.units - self.taken
        self.taken |= fresh
        if any(unit[0] == "s" for unit in fresh):
            self.epoch += 1
        return fresh

    # ---- the search ----------------------------------------------------
    def find_set(self, ctx, package, version, budget):
        """Moves (a dict) that include `package` -> `version`, are allowed together with what the
        plan already does to the deployment, and fit the slots left; or None."""
        seen, spent, left = set(), [0], self.left()

        def search(chosen):
            signature = frozenset(chosen.items())
            if signature in seen or spent[0] >= budget:
                return None
            seen.add(signature)
            spent[0] += 1
            if len(self.units(ctx.dep_id, chosen) - self.taken) > left:
                return None
            problem = ctx.broken(chosen)
            if problem is None:
                return dict(chosen)
            holder, required, low, high = problem
            if required not in chosen and required not in ctx.moves:
                for target in ctx.newer(required):
                    if inside(target, low, high):
                        found = search({**chosen, required: target})
                        if found:
                            return found
            if holder not in chosen and holder not in ctx.moves:
                for target in ctx.newer(holder):
                    found = search({**chosen, holder: target})
                    if found:
                        return found
            return None

        return search({package: version})

    def alternatives(self, ctx, exhaustive):
        """Alternatives for the deployment that fit the slots left, at most one for each group of
        releases of an exposed package that close the same exposures."""
        state, found = self.state, []
        exposed = {state.advisories[adv]["package"] for adv in state.exposures.get(ctx.dep_id, ())}
        budget = EXHAUSTIVE_NODES if exhaustive else NODES
        for package in sorted(exposed - set(ctx.moves), key=sort_key):
            refuted = set()
            for _, targets in _package_index(state, package).groups(state, ctx.running[package]):
                for target in (targets if exhaustive else targets[:TRIES]):
                    signature = (ctx.signature(package, target), self.unit(ctx.dep_id, package, target) in self.taken)
                    if signature in refuted:
                        continue
                    moves = self.find_set(ctx, package, target, budget)
                    if moves:
                        gain = sum(self.scorer.move_gain(ctx.dep_id, p, v) for p, v in moves.items())
                        found.append(_Alternative(ctx.dep_id, moves, gain, self.units(ctx.dep_id, moves)))
                        break
                    refuted.add(signature)
        return found

    # ---- phases ---------------------------------------------------------
    def eligible(self):
        state, weekday = self.state, self.day % 7
        for dep_id in state.exposures:
            dep = state.deployments[dep_id]
            if weekday in dep["windows"] and not state.is_frozen(dep, self.day):
                self.deployments[dep_id] = _Deployment(state, dep_id)

    def first_phase(self):
        """Take, best first, the alternatives that lower the loss."""
        alive, heap, sharers, by_unit = {}, [], {}, {}

        def price(alt):
            """Slots it still costs, the price of a shareable slot divided among the deployments
            that could use it."""
            return sum(1.0 / len(sharers[u]) for u in alt.units - self.taken)

        def push(alt):
            cost = len(alt.units - self.taken)
            if cost > self.left() or alt.gain <= 0:
                return
            value = alt.gain / price(alt) if cost else float("inf")
            heapq.heappush(heap, (-value, -alt.gain, alt.key, cost, price(alt), id(alt)))
            keep[id(alt)] = alt

        keep = {}

        def add(alt):
            alive.setdefault(alt.dep_id, []).append(alt)
            for unit in alt.units:
                sharers.setdefault(unit, {}).setdefault(alt.dep_id, 0)
                sharers[unit][alt.dep_id] += 1
                by_unit.setdefault(unit, []).append(alt)

        def retire(dep_id):
            for alt in alive.pop(dep_id, ()):
                alt.dead = True
                for unit in alt.units:
                    sharers[unit][dep_id] -= 1
                    if not sharers[unit][dep_id]:
                        del sharers[unit][dep_id]

        def generate(ctx):
            for alt in self.alternatives(ctx, False):
                if alt.gain > 0:
                    add(alt)
                    push(alt)

        for ctx in list(self.deployments.values()):
            generate(ctx)
        while heap:
            _, _, _, cost, was, ident = heapq.heappop(heap)
            alt = keep[ident]
            if alt.dead:
                continue
            now = len(alt.units - self.taken)
            if now != cost or now > self.left():
                continue
            if cost and abs(price(alt) - was) > 1e-9:
                push(alt)          # its price changed since it was queued
                continue
            fresh = self.take(alt)
            retire(alt.dep_id)
            for unit in fresh:
                for other in by_unit.get(unit, ()):
                    if not other.dead:
                        push(other)
            generate(self.deployments[alt.dep_id])

    def close_out(self):
        """Rule 4: while slots are left, add any set of upgrades of a deployment that fits and
        closes an exposure, the least harmful first."""
        progress = True
        while progress and not self.full():
            progress = False
            for ctx in self.deployments.values():
                while not self.full():
                    if ctx.failed is not None and ctx.failed[0] == self.epoch and self.left() <= ctx.failed[1]:
                        break
                    found = self.alternatives(ctx, True)
                    if not found:
                        ctx.failed = (self.epoch, self.left())
                        break
                    self.take(max(found, key=lambda alt: (alt.gain, -len(alt.units - self.taken), alt.key)))
                    progress = True

    def upgrades(self):
        out = [(dep_id, package, version) for dep_id, ctx in self.deployments.items()
               for package, version in ctx.moves.items()]
        return sorted(out, key=lambda u: (u[0], split_key(u[1])))


def plan_upgrades(state, day, slots):
    """List of (deployment_id, package key, version key) for a plan on `day`."""
    if slots == 0:
        return []
    plan = _Plan(state, day, slots)
    plan.eligible()
    plan.first_phase()
    if not plan.full():
        plan.close_out()
    return plan.upgrades()
