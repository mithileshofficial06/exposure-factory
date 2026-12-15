"""The job's starting policy (stage 2), as a planner, to measure the quarter's loss against."""
from app.model import in_ranges, State
from app.packages import split_key
from app.planner import plan_upgrades  # noqa: F401  (same signature)


def starting_policy(state: State, day, slots):
    rows = []
    for dep_id, exposures in state.exposures.items():
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"] or state.is_frozen(dep, day):
            continue
        for adv_id in exposures:
            advisory = state.advisories[adv_id]
            package = advisory["package"]
            rows.append((-state.weight(dep_id, adv_id, day), dep_id, adv_id, package))
    rows.sort(key=lambda r: r[:3])
    taken, chosen = set(), []
    for _, dep_id, adv_id, package in rows:
        if (dep_id, package) in taken:
            continue
        advisory = state.advisories[adv_id]
        running = state.deployments[dep_id]["packages"][package]
        for version in state.releases[package]:
            if version <= running or (package, version) in state.yanked or in_ranges(version, advisory["ranges"]):
                continue
            cost = _slots(chosen, package, version)
            if cost > slots:
                continue
            taken.add((dep_id, package))
            chosen.append((dep_id, package, version))
            break
    return sorted(chosen, key=lambda u: (u[0], split_key(u[1])))


def _slots(chosen, package, version):
    """Slots the plan takes once (package, version) is added."""
    used = {(p, v) if not p.startswith("plain/") else (p, v, d) for d, p, v in chosen}
    used.add((package, version) if not package.startswith("plain/") else (package, version, len(chosen)))
    return len(used)
