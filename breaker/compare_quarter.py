"""Compare exact Stage 1 planner revisions and the section 14 policy."""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
from urllib.parse import urlencode


class NoDiskJournal:
    """Keep measurement focused on plan decisions; the service still handles requests."""

    def read(self):
        return ()

    def append(self, record):
        pass

    def restart_with(self, record):
        pass

    def wait_durable(self):
        pass


class Adapter:
    def __init__(self, service, planner):
        self.service = service(NoDiskJournal(), planner)

    def call(self, method, path, body=None, token=None, key=None):
        headers = {"authorization": f"Bearer {token}", "idempotency-key": key}
        raw = json.dumps(body).encode() if body is not None else b""
        return self.service.handle(method, path, headers, raw)

    def reset(self, body):
        assert self.call("POST", "/_test/reset", body)[0] == 204

    def post(self, path, token, body, key):
        return self.call("POST", path, body, token, key)

    def get(self, path, token, **params):
        query = "?" + urlencode(params) if params else ""
        status, body = self.call("GET", path + query, token=token)
        assert status == 200, (status, body)
        return body


def baseline(state, day, slots):
    rows = []
    for deployment_id, exposures in state.exposures.items():
        deployment = state.deployments[deployment_id]
        if day % 7 not in deployment["windows"]:
            continue
        for advisory_id, (_, deadline) in exposures.items():
            advisory = state.advisories[advisory_id]
            package = advisory["package"]
            current = deployment["packages"][package]
            for version in state.releases[package]:
                if version <= current:
                    continue
                if not all((low is not None and version < low) or
                           (high is not None and version >= high)
                           for low, high in advisory["ranges"]):
                    continue
                risk = (deployment["criticality"] * advisory["severity"]
                        * (10 if advisory["exploited_day"] is not None
                           and advisory["exploited_day"] <= day else 1)
                        * (5 if day > deadline else 1))
                rows.append((-risk, deployment_id, advisory_id, package, version))
                break

    chosen = {}
    for _, deployment, _, package, version in sorted(rows):
        if len(chosen) == slots:
            break
        chosen.setdefault((deployment, package), version)
    return [(deployment, package, version) for (deployment, package), version in chosen.items()]


def load_previous_planner(path):
    # Both revisions have identical model and service code.
    spec = importlib.util.spec_from_file_location("app.previous_planner", path / "app" / "planner.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.plan_upgrades


def worlds(world, seed):
    chosen = world.make_quarter(seed)
    values = [adv["likelihood"] for day in chosen["days"] for adv in day["advisories"]]
    flat_rate = round(sum(values) / len(values))
    compute_exploit_day = world.exploit_day
    try:
        # Preserve the generator's random draws and timing distribution. Change
        # only the probability, using the seed's mean likelihood for every advisory.
        world.exploit_day = lambda key, adv, probability, day: compute_exploit_day(
            key, adv, flat_rate, day)
        flat = world.make_quarter(seed)
    finally:
        world.exploit_day = compute_exploit_day

    def without_flags(quarter):
        return {**quarter, "days": [
            {k: v for k, v in d.items() if k != "exploited"} for d in quarter["days"]
        ]}

    assert without_flags(chosen) == without_flags(flat)
    return (("likelihood", chosen), ("constant", flat)), flat_rate


def main(args):
    sys.path[:0] = [str(args.kit), str(args.candidate)]
    import world_1
    from app.planner import plan_upgrades
    from app.service import Service

    previous = load_previous_planner(args.fallback)
    policies = (("candidate", plan_upgrades), ("accepted", previous), ("baseline", baseline))
    totals = {}
    for seed in args.seeds:
        quarters, flat_rate = worlds(world_1, seed)
        for mode, quarter in quarters:
            result = {}
            for name, planner in policies:
                player = world_1.World(deepcopy(quarter), Adapter(Service, planner))
                played = player.play()
                assert played.days == 90
                result[name] = played.loss
            totals.setdefault(mode, []).append(result)
            print(json.dumps(dict(seed=seed, mode=mode, flat_rate=flat_rate,
                                  flags=sum(len(day["exploited"]) for day in quarter["days"]),
                                  **result)), flush=True)
    for mode, rows in totals.items():
        sums = {name: sum(row[name] for row in rows) for name, _ in policies}
        print(json.dumps(dict(mode=mode, **sums,
                              candidate_vs_accepted=sums["candidate"] / sums["accepted"] - 1,
                              candidate_vs_baseline=sums["candidate"] / sums["baseline"] - 1,
                              accepted_vs_baseline=sums["accepted"] / sums["baseline"] - 1)),
              flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--kit", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--fallback", type=Path, required=True)
    parser.add_argument("--seeds", nargs="+", type=int, default=[17, 43, 71])
    main(parser.parse_args())
