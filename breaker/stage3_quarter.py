"""Compare the Stage 3 planner with the job's starting policy."""
import argparse
from copy import deepcopy
from pathlib import Path
import sys

from world_adapter import Adapter


def baseline(state, day, slots):
    available = {}
    for dep_id, exps in state.exposures.items():
        dep = state.deployments[dep_id]
        if day % 7 in dep["windows"] and not any(lo <= day <= hi for lo, hi in dep["freezes"]):
            available[dep_id] = dep["packages"]
    ranked = sorted((-state.weight(dep, adv, day), dep, adv)
                    for dep in available for adv in state.exposures[dep])
    moves = {dep_id: {} for dep_id in available}
    slots_used = set()
    newer = {}
    closers = {}

    def slot(dep, package, version):
        return (dep, package) if package.startswith("plain/") else (package, version)

    def versions(dep, package):
        index = dep, package
        if index not in newer:
            current = available[dep].get(package)
            newer[index] = [v for v in state.releases.get(package, [])
                            if current is not None and v > current and (package, v) not in state.yanked]
        return newer[index]

    def holds(version, lo, hi):
        return version is not None and (lo is None or version >= lo) and (hi is None or version < hi)

    def closing(dep, adv):
        if (dep, adv) not in closers:
            a = state.advisories[adv]
            closers[dep, adv] = [
                v for v in versions(dep, a["package"])
                if not any(holds(v, lo, hi) for lo, hi in a["ranges"])
            ]
        return closers[dep, adv]

    def problem(dep, extra):
        additions = moves[dep] | extra
        executed = available[dep] | additions
        for owner, version in executed.items():
            for required, lo, hi in state.release_requires.get((owner, version), ()):
                if owner in additions or required in additions:
                    if not holds(executed.get(required), lo, hi):
                        return owner, required, lo, hi
        return None

    def fits(dep, extra):
        return len(slots_used | {slot(dep, p, v) for p, v in extra.items()}) <= slots

    def add(dep, extra):
        moves[dep].update(extra)
        slots_used.update(slot(dep, p, v) for p, v in extra.items())

    def one():
        for _, dep, advisory in ranked:
            package = state.advisories[advisory]["package"]
            if package in moves[dep]:
                continue
            for v in closing(dep, advisory):
                extra = {package: v}
                if fits(dep, extra) and problem(dep, extra) is None:
                    add(dep, extra)
                    return True
        return False

    def bundle():
        for _, dep, advisory in ranked:
            package = state.advisories[advisory]["package"]
            targets = closing(dep, advisory)
            if package in moves[dep] or not targets:
                continue
            eligible = set(available[dep]) - moves[dep].keys()

            def search(extra, cap, seen):
                key = frozenset(extra.items())
                if key in seen or not fits(dep, extra):
                    return None
                seen.add(key)
                broken = problem(dep, extra)
                if broken is None:
                    return extra
                if len(extra) == cap:
                    return None
                owner, required, lo, hi = broken
                if required in eligible and required not in extra:
                    for version in versions(dep, required):
                        if holds(version, lo, hi):
                            found = search(extra | {required: version}, cap, seen)
                            if found:
                                return found
                if owner in eligible and owner not in extra:
                    for version in versions(dep, owner):
                        found = search(extra | {owner: version}, cap, seen)
                        if found:
                            return found
                return None

            for cap in range(2, len(eligible) + 1):
                seen = set()
                for v in targets:
                    found = search({package: v}, cap, seen)
                    if found:
                        add(dep, found)
                        return True
        return False

    while one() or bundle():
        pass
    return [(d, p, v) for d, chosen in moves.items() for p, v in chosen.items()]


def main(args):
    sys.path[:0] = [str(args.kit), str(args.product)]
    import world_3
    from app.planner import plan_upgrades
    from app.service import Service

    for profile in args.profiles:
        quarter = world_3.make_quarter(args.seed, profile=profile)
        scores = []
        for planner in (plan_upgrades, baseline):
            obj = world_3.World(deepcopy(quarter), Adapter(Service, planner))
            result = obj.play()
            world_3.audit(obj, days=[0, 45, 89])
            scores.append(result.loss)
        actual, reference = scores
        print(f"profile={profile} seed={args.seed} candidate={actual} baseline={reference} "
              f"reduction={1 - actual / reference:.2%}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--kit", type=Path, required=True)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=43)
    parser.add_argument("--profiles", nargs="+", default=["standard", "shared", "staggered"])
    main(parser.parse_args())
