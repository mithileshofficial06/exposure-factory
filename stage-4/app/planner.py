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
import time
from bisect import bisect_right

from .graph import inside
from .rules import fix_window, in_ranges
from .packages import sort_key, split_key

HORIZON = 21
TRIES = 3                 # versions tried for a target group when looking for good alternatives
NODES = 200                # search nodes spent on one such try
PLAN_SECONDS = 0.2        # time the first phase may spend searching for bundles in a whole plan
EXHAUSTIVE_NODES = 5000000  # search nodes allowed when proving that no set fits (rule 4); a safety net, never reached by the tests


def multiplier(advisory):
    return 10 if advisory["exploited_day"] is not None else 1


def lateness_factor(fix_by, day):
    late = day + HORIZON - 1 - fix_by
    return HORIZON + 4 * (0 if late < 0 else HORIZON if late > HORIZON else late)


class PackageIndex:
    """Releases of one package that may be installed, and which advisories hold for each."""

    def __init__(self, state, package):
        self.versions = [v for v in state.releases.get(package, ()) if (package, v) not in state.yanked]
        self.advisories = [a for a in state.advisories_by_package.get(package, ())
                           if state.advisories[a]["withdrawn_day"] is None]
        live = [state.advisories[a] for a in self.advisories]
        self.profiles = [frozenset(a["advisory_id"] for a in live if in_ranges(v, a["ranges"]))
                         for v in self.versions]
        self.groups_cache = {}

    def profile_of(self, state, version):
        index = bisect_right(self.versions, version) - 1
        if index >= 0 and self.versions[index] == version:
            return self.profiles[index]
        return frozenset(a for a in self.advisories if in_ranges(version, state.advisories[a]["ranges"]))

    def newer(self, version):
        """Installable releases newer than `version`, newest first."""
        return self.versions[bisect_right(self.versions, version):][::-1]

    def groups(self, state, version, accepted=frozenset()):
        """[(profile, [releases newest first])] of releases newer than `version` that close at
        least one exposure of a deployment running it (not counting the advisories in `accepted`);
        the group with the newest release first."""
        cached = self.groups_cache.get((version, accepted))
        if cached is None:
            current = self.profile_of(state, version) - accepted
            groups = {}
            for target in self.newer(version):
                profile = self.profile_of(state, target) - accepted
                if current - profile:
                    groups.setdefault(profile, []).append(target)
            cached = self.groups_cache[(version, accepted)] = list(groups.items())
        return cached


def _package_index(state, package):
    stamp = (len(state.releases.get(package, ())), state.advisory_rev.get(package, 0),
             state.yank_count.get(package, 0))
    cached = state.target_cache.get(package)
    if cached is None or cached[0] != stamp:
        cached = state.target_cache[package] = (stamp, PackageIndex(state, package))
    return cached[1]


class _Scorer:
    def __init__(self, state, day):
        self.state, self.day, self.opened_cost, self.values = state, day, {}, {}
        self.accepted = {}      # dep_id -> {package -> frozenset of advisories accepted on the plan's day}

    def accepted_ids(self, dep_id):
        self.accepted_of(dep_id, "")
        return {a for group in self.accepted[dep_id].values() for a in group}

    def accepted_of(self, dep_id, package):
        """The advisories of the package that the deployment has accepted the risk of on the plan's day."""
        by_package = self.accepted.get(dep_id)
        if by_package is None:
            by_package = {}
            state = self.state
            for adv_id in state.accepted_by_dep.get(dep_id, ()):
                if state.accepted_now(dep_id, adv_id, self.day) is not None:
                    by_package.setdefault(state.advisories[adv_id]["package"], set()).add(adv_id)
            by_package = self.accepted[dep_id] = {p: frozenset(a) for p, a in by_package.items()}
        return by_package.get(package, frozenset())

    def move_gain(self, dep_id, package, version):
        """Weight removed minus weight opened by moving the package to `version`."""
        index = _package_index(self.state, package)
        skip = self.accepted_of(dep_id, package)
        current = index.profile_of(self.state, self.state.deployments[dep_id]["packages"][package]) - skip
        return self.profile_gain(dep_id, current, index.profile_of(self.state, version) - skip)

    def profile_gain(self, dep_id, current, target):
        """The same, given the advisories that hold for the running release and for the target."""
        gain, crit = 0, self.state.deployments[dep_id]["criticality"]
        for adv_id in current - target:
            gain += self._value(dep_id, adv_id, crit)
        for adv_id in target - current:
            gain -= crit * self._opened_cost(adv_id)
        return gain

    def _value(self, dep_id, adv_id, crit):
        value = self.values.get((dep_id, adv_id))
        if value is None:
            advisory = self.state.advisories[adv_id]
            value = self.values[(dep_id, adv_id)] = (
                crit * advisory["severity"] * multiplier(advisory)
                * lateness_factor(self.state.exposures[dep_id][adv_id][1], self.day))
        return value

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
        self.requires = state.release_requires
        self.moves = {}
        self.reverse = {}      # package -> [(requiring package, low, high)] at the running versions
        for key, version in self.running.items():
            for dep_key, low, high in state.needs(key, version):
                self.reverse.setdefault(dep_key, []).append((key, low, high))
        self.failed = None     # (epoch, slots left) of the last exhaustive search that found nothing
        self.open_packages = None   # packages with an exposure that is not accepted on the plan's day (set by the plan)
        self._newer = {}
        self._classes = {}
        self._links = None
        self._component = {}

    def newer(self, package):
        """Releases the deployment may move `package` to, newest first."""
        if package not in self._newer:
            index = _package_index(self.state, package)
            self._newer[package] = index.newer(self.running[package]) if package in self.running else []
        return self._newer[package]

    def component(self, package):
        """The running packages that a search starting at `package` could move: those linked to it
        through the requirements of any release, directly or through other running packages."""
        if package not in self._component:
            links, running = self.state.requirement_links, self.running
            seen, stack = {package}, [package]
            while stack:
                for other in links.get(stack.pop(), ()):
                    if other in running and other not in seen:
                        seen.add(other)
                        stack.append(other)
            for member in seen:
                self._component[member] = seen
        return self._component[package]

    def broken(self, chosen):
        """The first requirement that does not hold once `chosen` joins the plan's upgrades of
        this deployment, as (requiring package, required package, low, high), or None."""
        moves = {**self.moves, **chosen} if self.moves else chosen
        running, requires = self.running, self.requires
        for key, version in moves.items():
            for dep_key, low, high in requires.get((key, version), ()):
                have = moves.get(dep_key) or running.get(dep_key)
                if have is None or (low is not None and have < low) or (high is not None and have >= high):
                    return key, dep_key, low, high
        for dep_key, version in moves.items():
            for holder, low, high in self.reverse.get(dep_key, ()):
                if holder not in moves and ((low is not None and version < low)
                                            or (high is not None and version >= high)):
                    return holder, dep_key, low, high
        return None

    def violations(self, chosen):
        """Every requirement that does not hold once `chosen` joins the plan's upgrades of this
        deployment, as (requiring package, required package, low, high)."""
        moves = {**self.moves, **chosen} if self.moves else chosen
        running, requires, found = self.running, self.requires, []
        for key, version in moves.items():
            for dep_key, low, high in requires.get((key, version), ()):
                have = moves.get(dep_key) or running.get(dep_key)
                if have is None or (low is not None and have < low) or (high is not None and have >= high):
                    found.append((key, dep_key, low, high))
        for dep_key, version in moves.items():
            for holder, low, high in self.reverse.get(dep_key, ()):
                if holder not in moves and ((low is not None and version < low)
                                            or (high is not None and version >= high)):
                    found.append((holder, dep_key, low, high))
        return found

    def links(self):
        """package -> running packages whose requirements it can meet in some choice of releases
        (the release it runs or any newer one), in either direction."""
        if self._links is None:
            links = {key: set() for key in self.running}
            for key in self.running:
                for members in [[self.running[key]]] + self.classes(key):
                    for dep_key, _, _ in self.state.needs(key, members[0]):
                        if dep_key in self.running:
                            links[key].add(dep_key)
                            links[dep_key].add(key)
            self._links = links
        return self._links

    def components(self, fixed, seeds):
        """Groups of packages not in `fixed` that are linked to one another through packages not in
        `fixed`, for the groups that hold a seed."""
        links, seen, groups = self.links(), set(), []
        for seed in seeds:
            if seed in seen:
                continue
            group, stack = {seed}, [seed]
            while stack:
                for other in links[stack.pop()]:
                    if other not in fixed and other not in group:
                        group.add(other)
                        stack.append(other)
            seen |= group
            groups.append(frozenset(group))
        return groups

    def hub(self, component, fixed):
        """The package of a component linked to the most others, when that is more than one."""
        links = self.links()
        best, degree = None, 1
        for package in sorted(component):
            count = sum(1 for other in links[package] if other in component)
            if count > degree:
                best, degree = package, count
        return best

    def classes(self, package):
        """The releases the deployment may move `package` to, grouped so that releases of one group
        are interchangeable for a search (see `signature`): [[release, ...] newest first, ...]."""
        if package not in self._classes:
            groups = {}
            for version in self.newer(package):
                groups.setdefault(self.signature(package, version), []).append(version)
            self._classes[package] = list(groups.values())
        return self._classes[package]

    def signature(self, package, version):
        """Two releases with the same signature behave the same in a search: they require the same
        and lie in the same stretch between the bounds of the ranges anything requires of the package."""
        bounds = self.state.requirement_bounds.get(package, ())
        return self.state.needs(package, version), bisect_right(bounds, version)


class _Alternative:
    __slots__ = ("dep_id", "moves", "gain", "units", "dead", "key")

    def __init__(self, dep_id, moves, gain, units):
        self.dep_id, self.moves, self.gain, self.units, self.dead = dep_id, moves, gain, units, False
        self.key = (dep_id, tuple(sorted(moves.items())))


class _Exhausted(Exception):
    """The safety limit on search nodes was reached."""


class _Search:
    """One search for a set of upgrades of a deployment (see `_Plan.find_set`): a constraint solver.

    Variables are the packages the deployment runs; a package either stays or moves to one of the
    classes of releases newer than the one it runs (releases of a class are interchangeable). A
    requirement that does not hold must be mended by moving the required package into its range or
    the requiring package to another release. The cost of a set is the slots its upgrades take;
    upgrades of different packages never share a slot, so costs add up.

    `solve` finds the cheapest completion of a partial choice. Packages already settled (moved,
    or fixed to stay) cut the problem apart: what is left falls into components of packages that
    can still affect one another, and components are solved one by one and their costs added.
    A component that is still connected is split by settling its best-connected package first, so
    a library with many clients, or clients that share a helper, takes time linear in the clients."""

    def __init__(self, plan, ctx, budget):
        self.plan, self.ctx, self.budget = plan, ctx, budget
        self.memo, self.spent, self.left = {}, 0, plan.left()

    def run(self, package, version):
        cost = self.plan.price(self.ctx.dep_id, package, version)
        if cost > self.left:
            return None
        try:
            found = self.solve({package: version}, frozenset(), None)
        except _Exhausted:
            return None
        if found is None or cost + found[0] > self.left:
            return None
        return {**found[1], package: version}

    def solve(self, assign, stays, scope):
        """(extra slots, moves) of the cheapest way to settle every requirement broken in `scope`
        (None: everywhere), or None when there is none that fits the slots left."""
        key = (frozenset(assign.items()), stays, scope)
        if key in self.memo:
            return self.memo[key]
        self.spent += 1
        if self.spent > self.budget:
            raise _Exhausted()
        found = self.memo[key] = self.compute(assign, stays, scope)
        return found

    def compute(self, assign, stays, scope):
        ctx = self.ctx
        fixed = set(ctx.moves) | set(assign) | stays
        items = []
        for holder, required, low, high in ctx.violations(assign):
            involved = {p for p in (holder, required) if p not in fixed and p in ctx.running}
            if not involved:
                return None      # both sides are settled and the requirement does not hold
            if scope is not None and not involved & scope:
                continue
            ways = self.ways(fixed, holder, required, low, high)
            if not ways:
                return None
            items.append((involved, ways))
        if not items:
            return 0, {}
        components = ctx.components(fixed, set().union(*(involved for involved, _ in items)))
        wanted = [c for c in components if any(involved & c for involved, _ in items)]
        if len(wanted) > 1:
            return self.combine(assign, stays, wanted)
        component = wanted[0]
        hub = ctx.hub(component, fixed) if len({p for involved, _ in items for p in involved}) > 1 else None
        if hub is not None:
            return self.branch_on_package(assign, stays, component, hub)
        return self.branch_on_violation(assign, stays, component, items)

    def combine(self, assign, stays, components):
        total, moves = 0, {}
        for component in components:
            found = self.solve(assign, stays, component)
            if found is None:
                return None
            total += found[0]
            moves.update(found[1])
            if total > self.left:
                return None
        return total, moves

    def branch_on_package(self, assign, stays, component, hub):
        """Settle one package: leave it as it is, or move it to each class of releases."""
        best = self.solve(assign, stays | {hub}, component)
        for members in self.ctx.classes(hub):
            version, price = self.cheapest(hub, members)
            if price > self.left:
                continue
            found = self.solve({**assign, hub: version}, stays, component)
            if found is not None and (best is None or found[0] + price < best[0]):
                best = found[0] + price, {**found[1], hub: version}
        return best

    def branch_on_violation(self, assign, stays, component, items):
        best_ways = min((ways for _, ways in items), key=len)
        best = None
        for package, version, price in best_ways:
            found = self.solve({**assign, package: version}, stays, component)
            if found is not None and (best is None or found[0] + price < best[0]):
                best = found[0] + price, {**found[1], package: version}
        return best

    def ways(self, fixed, holder, required, low, high):
        """(package, release, slots) that could mend one broken requirement."""
        ctx, ways = self.ctx, []
        if required not in fixed and required in ctx.running:
            for members in ctx.classes(required):
                if inside(members[0], low, high):
                    self.offer(ways, required, members)
        if holder not in fixed:
            for members in ctx.classes(holder):
                self.offer(ways, holder, members)
        return ways

    def offer(self, ways, package, members):
        version, price = self.cheapest(package, members)
        if price <= self.left:
            ways.append((package, version, price))

    def cheapest(self, package, members):
        """The release of an interchangeable group that costs the fewest new slots."""
        plan, dep_id = self.plan, self.ctx.dep_id
        pick, price = members[0], plan.price(dep_id, package, members[0])
        if price and not package.startswith("plain/"):
            for version in members:
                if not plan.price(dep_id, package, version):
                    return version, 0
        return pick, price


class _Plan:
    def __init__(self, state, day, slots):
        self.state, self.day, self.limit = state, day, slots
        self.scorer = _Scorer(state, day)
        self.taken = set()
        self.deadline = time.perf_counter() + PLAN_SECONDS
        self.epoch = 0           # grows when a slot other deployments could share is taken
        self.deployments = {}

    def unit(self, dep_id, package, version):
        return ("p", dep_id, package) if package.startswith("plain/") else ("s", package, version)

    def price(self, dep_id, package, version):
        """Slots the upgrade takes on top of what the plan has taken: 0 or 1."""
        return int(self.unit(dep_id, package, version) not in self.taken)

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
        if budget < EXHAUSTIVE_NODES and self.out_of_time():     # first phase: a time limit for the whole plan
            return None
        return _Search(self, ctx, budget).run(package, version)

    def out_of_time(self):
        return time.perf_counter() > self.deadline

    def cached_search(self, ctx, package, version, budget):
        """`find_set`, remembering from plan to plan what it found for a deployment that has not
        changed, as long as the plan has not yet changed anything for it (and nothing is taken)."""
        if ctx.moves or self.taken:
            return self.find_set(ctx, package, version, budget)
        state, dep_id = self.state, ctx.dep_id
        members = ctx.component(package)
        stamp = (len(state.deployments[dep_id]["scan_log"]), len(members),
                 sum(state.package_rev.get(member, 0) for member in members))
        held = state.search_cache.get(dep_id)
        if held is None or held[0] != stamp[0]:
            held = state.search_cache[dep_id] = (stamp[0], {})
        key, left = (package, version, budget), self.left()
        known = held[1].get(key)
        if known is not None and known[0] == stamp:
            _, moves, spent = known
            if moves is None and left <= spent:
                return None
            if moves is not None and len(moves) <= left:
                return dict(moves)
        moves = self.find_set(ctx, package, version, budget)
        if moves is not None or budget >= EXHAUSTIVE_NODES or not self.out_of_time():
            held[1][key] = (stamp, moves, left)     # (not when the plan's own budget cut the search short)
        return moves

    def alternatives(self, ctx, exhaustive, only=None):
        """Alternatives for the deployment that fit the slots left, at most one for each group of
        releases of an exposed package that close the same exposures (of the packages in `only`, if given)."""
        state, found, dep_id = self.state, [], ctx.dep_id
        exposed = ctx.open_packages
        budget = EXHAUSTIVE_NODES if exhaustive else NODES
        left, taken, unit, move_gain = self.left(), self.taken, self.unit, self.scorer.move_gain
        for package in sorted(exposed - set(ctx.moves), key=sort_key):
            if only is not None and package not in only:
                continue
            refuted = set()
            index = _package_index(state, package)
            skip = self.scorer.accepted_of(dep_id, package)
            current = index.profile_of(state, ctx.running[package]) - skip
            for profile, targets in index.groups(state, ctx.running[package], skip):
                single_gain = None
                for target in (targets if exhaustive else targets[:TRIES]):
                    start = unit(dep_id, package, target)
                    free = start in taken
                    if not free and left < 1:
                        continue
                    if ctx.broken({package: target}) is None:     # the common case: one upgrade is allowed
                        if single_gain is None:
                            single_gain = self.scorer.profile_gain(dep_id, current, profile)
                        moves = {package: target}
                        gain = single_gain
                    else:
                        signature = (ctx.signature(package, target), free)
                        if signature in refuted:
                            continue
                        moves = self.cached_search(ctx, package, target, budget)
                        if not moves:
                            refuted.add(signature)
                            continue
                        gain = sum(move_gain(dep_id, p, v) for p, v in moves.items())
                    found.append(_Alternative(dep_id, moves, gain, self.units(dep_id, moves)))
                    break
        return found

    # ---- phases ---------------------------------------------------------
    def eligible(self):
        state, weekday = self.state, self.day % 7
        for dep_id, exposures in state.exposures.items():
            dep = state.deployments[dep_id]
            if weekday in dep["windows"] and not state.is_frozen(dep, self.day):
                skip = self.scorer.accepted_ids(dep_id) if dep_id in state.accepted_by_dep else ()
                open_packages = {state.advisories[adv]["package"] for adv in exposures if adv not in skip}
                if open_packages:
                    ctx = self.deployments[dep_id] = _Deployment(state, dep_id)
                    ctx.open_packages = open_packages

    def potential(self, ctx):
        """What the deployment's exposures are worth at most: the best gain each exposed package could
        give, summed. The first phase looks at the deployments in this order, so that if its time
        runs out it is the least valuable ones that go unsearched for bundles."""
        state, total = self.state, 0
        for package in ctx.open_packages:
            index = _package_index(state, package)
            skip = self.scorer.accepted_of(ctx.dep_id, package)
            current = index.profile_of(state, ctx.running[package]) - skip
            total += max((self.scorer.profile_gain(ctx.dep_id, current, profile)
                          for profile, _ in index.groups(state, ctx.running[package], skip)), default=0)
        return total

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

        def retire(dep_id, packages):
            """Drop the deployment's alternatives that touch `packages`; return those that stay."""
            stay = []
            for alt in alive.pop(dep_id, ()):
                if packages.isdisjoint(alt.moves):
                    stay.append(alt)
                    continue
                alt.dead = True
                for unit in alt.units:
                    sharers[unit][dep_id] -= 1
                    if not sharers[unit][dep_id]:
                        del sharers[unit][dep_id]
            if stay:
                alive[dep_id] = stay

        def generate(ctx, only=None):
            for alt in self.alternatives(ctx, False, only):
                if alt.gain > 0:
                    add(alt)
                    push(alt)

        for ctx in sorted(self.deployments.values(), key=self.potential, reverse=True):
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
            ctx = self.deployments[alt.dep_id]
            touched = set().union(*(ctx.component(package) for package in alt.moves))
            retire(alt.dep_id, touched)
            for unit in fresh:
                for other in by_unit.get(unit, ()):
                    if not other.dead:
                        push(other)
            generate(ctx, touched)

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
