"""Verify real frozen service backups across all three migration paths."""
from stage2_api import CFG, client, ranges, release, scan
from time import monotonic, sleep
from urllib.error import URLError


def wait_for_health(port):
    deadline = monotonic() + 60
    while True:
        try:
            client(port)("/health")
            return
        except URLError:
            if monotonic() >= deadline:
                raise
            sleep(0.2)


def migration(stage, port, ecosystem, *, variant=False, through=None):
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
    if variant:
        scan(old, "d2", [installed], day=1)
        scan(old, "d3", [installed], day=2)
        scan(old, "d2", [], day=3)
    scan(old, "d1", [*packages, dict(installed, package="sidecar")], day=3)
    before = old("/plans", {"day": 5, "slots": 1}, "ops", "old-plan", 201)
    export = old("/_test/export")
    assert export["format"] == f"exposure-state-{stage}"
    if through is not None:
        through("/_test/import", export, want=204)
        export = through("/_test/export")
        assert export["format"] == "exposure-state-3"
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
    if variant:
        before = new("/exposures", token="ops")["exposures"]
        assert [(x["deployment_id"], x["opened_day"]) for x in before] == [("d1", 1), ("d3", 2)]
        stage4 = new("/_test/export")
        new("/_test/reset", CFG, want=204)
        new("/_test/import", stage4, want=204)
        assert new("/exposures", token="ops")["exposures"] == before
    release(new, ecosystem, "clock", "1.0.0", "advance", day=6)
    scan(new, "d1", packages, day=5)
    live_rows = new("/exposures", token="ops")["exposures"]
    as_of_rows = new("/exposures?as_of=5", token="ops")["exposures"]
    current, after = live_rows[0], as_of_rows[0]
    hop = " through Stage 3" if through else ""
    print(f"Stage {stage}{hop} after late scan: imported opened={exposure['opened_day']}, "
          f"live opened={current['opened_day']}, as_of=5 opened={after['opened_day']}")
    assert current == exposure and after == exposure, (stage, exposure, current, after)
    if variant:
        assert live_rows == as_of_rows == before


def closed_overlap(stage, port, ecosystem):
    old, middle, new = client(port), client(8083), client(8080)
    old("/_test/reset", CFG, want=204)
    for package, version in (("lib", "1.0.0"), ("lib", "2.0.0"), ("sidecar", "1.0.0")):
        release(old, ecosystem, package, version, package + version)
    ranges(old, ecosystem, "lib", "old", "2.0.0")
    installed = {"package": "lib", "version": "1.0.0"}
    if ecosystem:
        installed["ecosystem"] = ecosystem
    patched = dict(installed, version="2.0.0")
    sidecar = dict(installed, package="sidecar")
    scan(old, "d1", [installed], day=1)
    scan(old, "d1", [installed, sidecar], day=3)
    old("/plans", {"day": 5, "slots": 0}, "ops", "day-five", 201)
    middle("/_test/import", old("/_test/export"), want=204)
    scan(middle, "d1", [patched, sidecar], day=12)
    new("/_test/import", middle("/_test/export"), want=204)
    before = new("/exposures?as_of=9", token="ops")["exposures"][0]
    before_risk = new("/summary?as_of=9", token="ops")["risk"]
    assert (before["opened_day"], before["fix_by"], before_risk) == (1, 8, 1350)
    release(new, ecosystem, "clock", "1.0.0", "day-thirteen", day=13)
    new("/deployments/d1/scans", {"day": 12, "packages": [patched]}, "scan", "sidecar-removed")
    assert new("/exposures", token="ops")["exposures"] == []
    as_known = new("/exposures?as_of=9&known=12", token="ops")["exposures"][0]
    assert as_known == before
    after = new("/exposures?as_of=9", token="ops")["exposures"][0]
    after_risk = new("/summary?as_of=9", token="ops")["risk"]
    actual = (after["opened_day"], after["fix_by"], after_risk)
    print(f"Closed Stage {stage} through Stage 3: day-9 opening, fix-by and risk={actual}")
    assert actual == (1, 8, 1350), (stage, actual)


def reopen_after_import(stage, port, ecosystem, reopen_day):
    old, middle, new = client(port), client(8083), client(8080)
    old("/_test/reset", CFG, want=204)
    for package, version in (("lib", "1.0.0"), ("lib", "2.0.0"), ("sidecar", "1.0.0")):
        release(old, ecosystem, package, version, package + version)
    ranges(old, ecosystem, "lib", "old", "2.0.0")
    vulnerable = {"package": "lib", "version": "1.0.0"}
    if ecosystem:
        vulnerable["ecosystem"] = ecosystem
    patched = dict(vulnerable, version="2.0.0")
    sidecar = dict(vulnerable, package="sidecar")
    scan(old, "d1", [vulnerable], day=1)
    scan(old, "d1", [vulnerable, sidecar], day=5)
    middle("/_test/import", old("/_test/export"), want=204)
    middle("/deployments/d1/scans", {"day": 5, "packages": [patched, sidecar]}, "scan", "close")
    assert middle("/exposures", token="ops")["exposures"] == []
    middle("/deployments/d1/scans", {"day": reopen_day, "packages": [vulnerable, sidecar]},
           "scan", "reopen")
    middle("/plans", {"day": 7, "slots": 0}, "ops", "day-seven", 201)
    new("/_test/import", middle("/_test/export"), want=204)
    backup = new("/_test/export")
    new("/_test/reset", CFG, want=204)
    new("/_test/import", backup, want=204)
    query = "/exposures?as_of=7"
    fields = ("opened_day", "fix_by")
    expected = (reopen_day, reopen_day + 7)
    before = new(query, token="ops")["exposures"][0]
    assert tuple(before[field] for field in fields) == expected
    release(new, ecosystem, "clock", "1.0.0", "day-ten", day=10)
    new("/deployments/d1/scans", {"day": 7, "packages": [vulnerable]}, "scan", "sidecar-removed")
    known = new(query + "&known=7", token="ops")["exposures"][0]
    assert known == before
    live = new("/exposures", token="ops")["exposures"][0]
    historic = new(query, token="ops")["exposures"][0]
    risk = new("/summary", token="ops")["risk"]
    actual = (tuple(live[field] for field in fields), tuple(historic[field] for field in fields), risk)
    print(f"Stage {stage} through Stage 3, reopened on day {reopen_day}: "
          f"expected opened/fix-by={expected}, live={actual[0]}, as_of=7={actual[1]}, risk={risk}")
    assert actual == (expected, expected, 270), actual


if __name__ == "__main__":
    import sys
    failed = []
    wait_for_health(8080)
    for stage, port, ecosystem in ((1, 8081, None), (2, 8082, "wren"), (3, 8083, "wren")):
        if len(sys.argv) > 1 and str(stage) not in sys.argv[1:]:
            continue
        wait_for_health(port)
        try:
            migration(stage, port, ecosystem)
            migration(stage, port, ecosystem, variant=True)
        except AssertionError as err:
            print("FAIL", err)
            failed.append(stage)
    if len(sys.argv) == 1:
        for stage, port, ecosystem in ((1, 8081, None), (2, 8082, "wren")):
            try:
                migration(stage, port, ecosystem, through=client(8083))
            except AssertionError as err:
                print(f"FAIL nested Stage {stage} through Stage 3", err)
                failed.append(f"{stage}-through-3")
            try:
                closed_overlap(stage, port, ecosystem)
            except AssertionError as err:
                print(f"FAIL closed Stage {stage} through Stage 3", err)
                failed.append(f"{stage}-through-3-closed")
            for reopen_day in (5, 6):
                try:
                    reopen_after_import(stage, port, ecosystem, reopen_day)
                except AssertionError as err:
                    print(f"FAIL reopened Stage {stage} through Stage 3 on day {reopen_day}", err)
                    failed.append(f"{stage}-through-3-reopened-day-{reopen_day}")
    assert not failed, failed
