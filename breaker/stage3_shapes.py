"""Independent small plain-ecosystem planner oracle checks."""
import argparse
import random
import sys

from stage2_api import scan
import stage3_light as fixture
from world_adapter import Adapter


def main(args):
    sys.path.insert(0, args.product)
    from app.planner import plan_upgrades
    from app.service import Service

    api = Adapter(Service, plan_upgrades)

    def send(path, body=None, token=None, key=None, want=200):
        status, result = api.call("GET" if body is None else "POST", path, body, token, key)
        assert status == want, (path, status, want, result)
        return result

    fixture.send = send
    packages = ("lib", "api", "worker", "helper", "root")
    versions = (fixture.OLD, "2.0.0", "3.0.0")
    bounds = ((None, "2.0.0"), ("2.0.0", None), ("2.0.0", "3.0.0"),
              ("3.0.0", None), (None, None))
    for seed in range(args.cases):
        rng = random.Random(81 + seed)
        catalog = {}
        for package in packages:
            other = tuple(p for p in packages if p != package)
            for v in versions:
                deps = rng.sample(other, rng.randrange(3))
                choices = bounds if v != fixture.OLD else (bounds[0], bounds[-1])
                catalog[package, v] = [fixture.requirement(p, rng.choice(choices)) for p in deps]
        fixture.publish(catalog)
        running = dict.fromkeys(packages, fixture.OLD)
        scan(send, "d1", fixture.installed(running))
        for day, slots in enumerate((1, 2, 3, 5), start=1):
            moves = fixture.plan(day, slots)
            fixture.check(catalog, running, moves, slots)
    print(f"{4 * args.cases} plain plans passed an independent exhaustive oracle")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--product", required=True)
    parser.add_argument("--cases", default=24, type=int)
    main(parser.parse_args())
