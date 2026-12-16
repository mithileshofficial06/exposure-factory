"""Quarter simulation: this planner against the job's baseline policy; also plan timing at full volume."""
import random
import sys
import time

from app.model import in_ranges
from tests.harness import RESET, Client

V = ["%d.%d.%d" % (a, b, 0) for a in range(1, 6) for b in range(0, 6)]


def baseline(state, day, slots):
    weekday, rows = day % 7, []
    for dep_id, exps in state.exposures.items():
        dep = state.deployments[dep_id]
        if weekday not in dep["windows"]:
            continue
        for adv_id in exps:
            adv = state.advisories[adv_id]
            cur = dep["packages"][adv["package"]]
            target = next((v for v in state.releases[adv["package"]]
                           if v > cur and not in_ranges(v, adv["ranges"])), None)
            if target:
                rows.append((-state.weight(dep_id, adv_id, day), dep_id, adv_id, target))
    rows.sort(key=lambda r: r[:3])
    taken, out = set(), []
    for _, dep_id, adv_id, target in rows:
        if len(out) == slots:
            break
        key = (dep_id, state.advisories[adv_id]["package"])
        if key not in taken:
            taken.add(key)
            out.append((dep_id, key[1], target))
    return out


def quarter(planner, seed, ndep=300, npkg=100, nadv=600, slots=15):
    rng = random.Random(seed)
    c = Client(planner=planner)
    c.reset({**RESET, "teams": [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)],
             "deployments": [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20),
                              "criticality": rng.randint(1, 5),
                              "windows": rng.sample(range(7), rng.randint(2, 5))} for i in range(ndep)]})
    pk = ["p%02d" % i for i in range(npkg)]
    for p in pk:
        for v in rng.sample(V, 30):
            c.post("/releases", "feed", {"package": p, "version": v, "day": 0})
    for i in range(ndep):
        pkgs = rng.sample(pk, 30)
        c.post("/deployments/d%03d/scans" % i, "scan", {"day": 0, "packages": [
            {"package": p, "version": rng.choice(c.service.state.releases[p]) and
             "%d.%d.%d" % rng.choice(c.service.state.releases[p][:12])} for p in pkgs]})
    st, loss, worst = c.service.state, 0, 0.0
    exploited = list(range(nadv))
    rng.shuffle(exploited)
    for day in range(1, 91):
        for _ in range(nadv // 90 + 1):
            if len(st.advisories) < nadv:
                lo, hi = sorted(rng.sample(V, 2))
                i = len(st.advisories)
                c.post("/advisories", "feed", {"advisory_id": "A%03d" % i, "package": rng.choice(pk),
                       "ranges": [{"introduced": rng.choice([None, lo]), "fixed": hi}],
                       "severity": rng.randint(10, 100), "likelihood": rng.randint(0, 1000), "day": day})
        if day % 9 == 0:
            for _ in range(3):
                a = "A%03d" % rng.randrange(max(1, len(st.advisories)))
                c.post("/advisories/%s/exploited" % a, "feed", {"day": day})
        t = time.perf_counter()
        status, body = c.post("/plans", "ops", {"day": day, "slots": slots})
        worst = max(worst, time.perf_counter() - t)
        assert status == 201, body
        for up in body["plan"]["upgrades"]:  # teams carry the upgrade out; scanner reports
            dep = st.deployments[up["deployment_id"]]
            pkgs = {p: "%d.%d.%d" % v for p, v in dep["packages"].items()}
            pkgs[up["package"]] = up["version"]
            c.post("/deployments/%s/scans" % up["deployment_id"], "scan",
                   {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs.items()]})
        loss += st.summary()["risk"]
    return loss, worst


if __name__ == "__main__":
    from app.planner import plan_upgrades
    for seed in range(int(sys.argv[1]) if len(sys.argv) > 1 else 3):
        mine, slow = quarter(plan_upgrades, seed)
        base, _ = quarter(baseline, seed)
        print("seed %d: loss mine %d baseline %d (%.1f%%) slowest plan %.3fs" % (
            seed, mine, base, 100 * (mine - base) / max(base, 1), slow))
