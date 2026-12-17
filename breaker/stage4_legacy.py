"""Verify real frozen service backups across all three migration paths."""
from stage2_api import CFG, client, ranges, release, scan


def migration(stage, port, ecosystem):
    new = client(8080)
    old = client(port)
    old("/_test/reset", CFG, want=204)
    first = release(old, ecosystem, "lib", "1.0.0", "initial")
    release(old, ecosystem, "lib", "2.0.0", "patched")
    release(old, ecosystem, "sidecar", "1.0.0", "sidecar")
    ranges(old, ecosystem, "lib", "old", "2.0.0")
    installed = {"package": "lib", "version": "1.0.0"}
    via = ["lib"]
    packages = [installed]
    if ecosystem:
        installed["ecosystem"] = ecosystem
    if stage == 3:
        via = ["app"]
        old("/releases", {"ecosystem": ecosystem, "package": "app", "version": "1.0.0", "day": 0,
                          "requires": [{"package": "lib", "range": {"introduced": None, "fixed": None}}]},
            "feed", "dependent", 201)
        packages.append(dict(installed, package="app"))
    scan(old, "d1", packages, day=1)
    scan(old, "d1", [*packages, dict(installed, package="sidecar")], day=3)
    before = old("/plans", {"day": 5, "slots": 1}, "ops", "old-plan", 201)
    export = old("/_test/export")
    assert export["format"] == f"exposure-state-{stage}"
    new("/_test/import", export, want=204)
    assert release(new, ecosystem, "lib", "1.0.0", "initial") == first
    assert new("/plans", {"day": 5, "slots": 1}, "ops", "old-plan", 201) == before
    if stage == 3:
        assert new("/summary?as_of=1", token="ops") == old("/summary?as_of=1", token="ops")
    else:
        new("/summary?as_of=4", token="ops", want=422)
    new("/summary?as_of=1&known=4", token="ops", want=422)
    assert new("/summary?as_of=5&known=5", token="ops") == old("/summary", token="ops")
    exposure = new("/exposures?as_of=5&known=5", token="ops")["exposures"][0]
    assert exposure["ecosystem"] == (ecosystem or "plain") and exposure["via"] == via
    assert exposure["accepted_until"] is None
    reply = new("/deployments/d1/scans", {"day": 4, "packages": []},
                "scan", "pre-migration", want=409)
    assert reply["error"]["code"] == "stale_time"
    assert new("/deployments/d1?as_of=5", token="ops")["deployment"]["last_scan_day"] == 3
    print(f"Stage {stage} backup, replay, historical view, and migration boundaries passed")
    release(new, ecosystem, "clock", "1.0.0", "advance", day=6)
    scan(new, "d1", packages, day=5)
    current = new("/exposures", token="ops")["exposures"][0]
    after = new("/exposures?as_of=5", token="ops")["exposures"][0]
    print(f"Stage {stage} after late scan: imported opened={exposure['opened_day']}, "
          f"live opened={current['opened_day']}, as_of=5 opened={after['opened_day']}")
    assert current == exposure and after == exposure, (stage, exposure, current, after)


if __name__ == "__main__":
    import sys
    failed = []
    for stage, port, ecosystem in ((1, 8081, None), (2, 8082, "wren"), (3, 8083, "wren")):
        if len(sys.argv) > 1 and str(stage) not in sys.argv[1:]:
            continue
        try:
            migration(stage, port, ecosystem)
        except AssertionError as err:
            print("FAIL", err)
            failed.append(stage)
    assert not failed, failed
