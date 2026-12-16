"""The job's starting policy (stage 4: open exposures accepted on the plan's day are left off the list), as a planner, to measure the quarter's loss against."""
from app.graph import inside
from app.model import State
from app.rules import in_ranges
from app.packages import split_key
from app.planner import _Deployment, _Plan


def starting_policy(state: State, day, slots):
    plan = _Plan(state, day, slots)
    plan.eligible()
    rows = sorted(((-state.weight(dep_id, adv_id, day), dep_id, adv_id)
                   for dep_id in plan.deployments for adv_id in state.exposures[dep_id]
                   if state.accepted_now(dep_id, adv_id, day) is None))
    while True:
        if _walk(plan, state, rows):
            continue
        if not _smallest_set(plan, state, rows):
            break
    return plan.upgrades()


def _closing(state, advisory, ctx, package):
    """Releases the deployment could move to that close the advisory's exposure, oldest first."""
    return [v for v in state.releases[package] if v > ctx.running[package]
            and (package, v) not in state.yanked and not in_ranges(v, advisory["ranges"])]


def _units(plan, ctx, moves):
    return len(plan.units(ctx.dep_id, moves) - plan.taken)


def _walk(plan, state, rows):
    for _, dep_id, adv_id in rows:
        ctx, advisory = plan.deployments[dep_id], state.advisories[adv_id]
        package = advisory["package"]
        if package in ctx.moves:
            continue
        for version in _closing(state, advisory, ctx, package):
            if ctx.broken({package: version}) is None and _units(plan, ctx, {package: version}) <= plan.left():
                _add(plan, ctx, {package: version})
                return True
    return False


def _smallest_set(plan, state, rows):
    for _, dep_id, adv_id in rows:
        ctx, advisory = plan.deployments[dep_id], state.advisories[adv_id]
        package = advisory["package"]
        if package in ctx.moves:
            continue
        for size in range(2, 7):
            for version in _closing(state, advisory, ctx, package):
                found = _grow(plan, ctx, {package: version}, size)
                if found:
                    _add(plan, ctx, found)
                    return True
    return False


def _grow(plan, ctx, chosen, size):
    """A set of exactly `size` moves, from `chosen`, that rule 3 allows, or None."""
    if _units(plan, ctx, chosen) > plan.left():
        return None
    problem = ctx.broken(chosen)
    if problem is None:
        return dict(chosen) if len(chosen) == size else None
    if len(chosen) >= size:
        return None
    holder, required, low, high = problem
    options = []
    if required not in chosen and required not in ctx.moves:
        options += [(required, v) for v in ctx.newer(required) if inside(v, low, high)]
    if holder not in chosen and holder not in ctx.moves:
        options += [(holder, v) for v in ctx.newer(holder)]
    for package, version in options:
        found = _grow(plan, ctx, {**chosen, package: version}, size)
        if found:
            return found
    return None


def _add(plan, ctx, moves):
    from app.planner import _Alternative
    plan.take(_Alternative(ctx.dep_id, moves, 0, plan.units(ctx.dep_id, moves)))
