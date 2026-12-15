"""Independent Stage 2 quarter comparison using the supplied world model."""
import argparse
from copy import deepcopy
from pathlib import Path
import sys

def main(args):
    sys.path[:0] = [str(args.kit), str(args.product)]
    import world_2
    from world_1 import weight
    from app.planner import plan_upgrades
    from app.service import Service
    from world_adapter import Adapter

    def baseline(state, day, slots):
        rows = []
        for deployment, exposures in state.exposures.items():
            dep = state.deployments[deployment]
            if day % 7 not in dep["windows"] or any(a <= day <= b for a, b in dep["freezes"]):
                continue
            for advisory_id, (_, deadline) in exposures.items():
                adv = state.advisories[advisory_id]
                loss = weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, deadline)
                rows.append((-loss, deployment, advisory_id))
        taken, groups, upgrades = set(), set(), []
        for _, deployment, advisory_id in sorted(rows):
            adv = state.advisories[advisory_id]
            package = adv["package"]
            ecosystem = package.split("/")[0]
            pair = deployment, package
            if pair in taken:
                continue
            before = state.deployments[deployment]["texts"][package]
            before_key = world_2.order(ecosystem, before)
            targets = sorted(
                (world_2.order(ecosystem, state.release_text[package, key]), key)
                for key in state.releases[package] if (package, key) not in state.yanked
            )
            for version_key, storage_key in targets:
                group = pair if ecosystem == "plain" else (package, version_key)
                version = state.release_text[package, storage_key]
                if version_key <= before_key or world_2.inside(ecosystem, version, adv["range_text"]):
                    continue
                if group not in groups and len(groups) == slots:
                    continue
                groups.add(group)
                taken.add(pair)
                upgrades.append((deployment, package, storage_key))
                break
        return upgrades

    total, reference = 0, 0
    for seed in args.seeds:
        quarter = world_2.make_quarter(seed)
        scores = []
        for planner in (plan_upgrades, baseline):
            world = world_2.World(deepcopy(quarter), Adapter(Service, planner))
            result = world.play()
            world_2.audit(world)
            assert result.days == 90
            scores.append(result.loss)
        actual, normal = scores
        total += actual
        reference += normal
        print(f"seed={seed} candidate={actual} baseline={normal} reduction={1-actual/normal:.2%}", flush=True)
    print(f"total candidate={total} baseline={reference} reduction={1-total/reference:.2%}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--kit", type=Path, required=True)
    parser.add_argument("--product", type=Path, required=True)
    parser.add_argument("--seeds", type=int, nargs="+", default=[17, 43, 71])
    main(parser.parse_args())
