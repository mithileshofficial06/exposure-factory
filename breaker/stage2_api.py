"""Independent Stage 2 API probe, using genuine Stage 1 and Stage 2 HTTP servers."""
import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError

CFG = {
    "teams": [{"team_id": "a", "token": "team-a"}, {"team_id": "b", "token": "team-b"}],
    "deployments": [
        {"deployment_id": name, "team_id": team, "criticality": 3, "windows": list(range(7))}
        for name, team in (("d1", "a"), ("d2", "a"), ("d3", "b"))
    ],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


def client(port, timeout=5):
    def call(path, body=None, token=None, key=None, want=200):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if key:
            headers["Idempotency-Key"] = key
        req = Request(f"http://127.0.0.1:{port}" + path,
                      data=json.dumps(body).encode() if body is not None else None, headers=headers)
        try:
            res = urlopen(req, timeout=timeout)
        except HTTPError as err:
            res = err
        with res:
            raw = res.read()
            assert res.status == want, (path, res.status, want, raw[:300])
        return json.loads(raw) if raw else None
    return call


def release(send, ecosystem, package, version, key, day=0, want=201):
    row = dict(package=package, version=version, day=day)
    if ecosystem:
        row["ecosystem"] = ecosystem
    return send("/releases", row, "feed", key, want)


def ranges(send, ecosystem, package, advisory, fixed, day=0):
    row = dict(package=package, advisory_id=advisory, ranges=[dict(introduced=None, fixed=fixed)],
               severity=90, likelihood=30, day=day)
    if ecosystem:
        row["ecosystem"] = ecosystem
    return send("/advisories", row, "feed", "adv-" + advisory, 201)


def scan(send, dep, packages, day=0):
    return send(f"/deployments/{dep}/scans", dict(day=day, packages=packages), "scan", f"scan-{dep}-{day}")


def stage1_transfer(send, old):
    old("/_test/reset", CFG, want=204)
    first = release(old, None, "legacy", "1.0.0", "release")
    release(old, None, "legacy", "2.0.0", "fixed")
    ranges(old, None, "legacy", "leg", "2.0.0")
    scan(old, "d1", [{"package": "legacy", "version": "1.0.0"}])
    original = old("/plans", {"day": 1, "slots": 1}, "ops", "legacy-plan", 201)
    refused = release(old, None, "legacy", "1.0.0", "refused", day=1, want=409)
    backup = old("/_test/export")
    assert backup["format"] == "exposure-state-1"
    send("/_test/import", backup, want=204)
    assert release(send, None, "legacy", "1.0.0", "release") == first
    assert release(send, None, "legacy", "1.0.0", "refused", day=1, want=409) == refused
    assert send("/plans", {"day": 1, "slots": 1}, "ops", "legacy-plan", 201) == original
    assert send("/exposures?ecosystem=plain", token="ops")["exposures"][0]["ecosystem"] == "plain"
    assert send("/summary", token="ops") == old("/summary", token="ops")
    print("genuine Stage 1 export, old success and refusal replays, and plain views passed")


def ecosystem(send):
    send("/_test/reset", CFG, want=204)
    for i, v in enumerate(("2.0.0-z", "2.0.0-3", "2.0.0-11", "2.0.0+build")):
        release(send, "wren", "lib", v, f"w{i}")
    release(send, "wren", "lib", "2.0.0+other", "alias", want=409)
    release(send, "crane", "lib", "1.00a-000", "crane-first")
    release(send, "crane", "lib", "0:1.0a0-0", "crane-equal", want=409)
    release(send, "heron", "lib", "0!2.0.0rc1", "heron-first")
    release(send, "heron", "lib", "2rc1", "heron-equal", want=409)
    ranges(send, "wren", "lib", "w", "2.0.0-3")
    for d in ("d1", "d2", "d3"):
        scan(send, d, [dict(ecosystem="wren", package="lib", version="2.0.0-z+scan")])
    found = send("/exposures?ecosystem=wren", token="ops")["exposures"]
    assert len(found) == 3 and all(row["version"] == "2.0.0-z+scan" for row in found)
    yank = dict(ecosystem="wren", package="lib", version="2.0.0+alias", day=1)
    assert send("/yanks", yank, "feed", "yank")["yank"]["version"] == "2.0.0+build"
    yank["version"] = "2.0.0-11+alias"
    send("/yanks", yank, "feed", "yank11")
    freeze = {"deployment_id": "d2", "from": 2, "until": 3, "day": 1}
    send("/freezes", freeze, "team-a", "freeze", 201)
    send("/freezes", dict(freeze, deployment_id="d3"), "team-a", "foreign", 404)
    scan(send, "d3", [dict(ecosystem="wren", package="lib", version="2.0.0+reported")], day=1)
    for day, deps in ((2, ["d1"]), (3, ["d1"]), (4, ["d1", "d2"])):
        plan = send("/plans", {"day": day, "slots": 1}, "ops", f"plan-{day}", 201)["plan"]
        assert [(u["deployment_id"], u["version"]) for u in plan["upgrades"]] == [
            (dep, "2.0.0-3") for dep in deps], plan
    print("version aliases, wren ordering, yanked scan, shared slot and inclusive freeze passed")


if __name__ == "__main__":
    stage1_transfer(client(8080), client(8081))
    ecosystem(client(8080))
