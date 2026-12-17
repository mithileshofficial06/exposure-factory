"""Generate genuine frozen-stage exports and verify Stage 3 migration."""
from stage2_api import CFG, client, ranges, release, scan

new = client(8080)

for stage, port, ecosystem in ((1, 8081, None), (2, 8082, "wren")):
    old = client(port)
    old("/_test/reset", CFG, want=204)
    first = release(old, ecosystem, "lib", "1.0.0", "initial")
    release(old, ecosystem, "lib", "2.0.0", "patched")
    ranges(old, ecosystem, "lib", "old", "2.0.0")
    installed = {"package": "lib", "version": "1.0.0"}
    if ecosystem:
        installed["ecosystem"] = ecosystem
    scan(old, "d1", [installed], day=1)
    before = old("/plans", {"day": 5, "slots": 1}, "ops", "old-plan", 201)
    export = old("/_test/export")
    assert export["format"] == f"exposure-state-{stage}"
    new("/_test/import", export, want=204)
    assert release(new, ecosystem, "lib", "1.0.0", "initial") == first
    assert new("/plans", {"day": 5, "slots": 1}, "ops", "old-plan", 201) == before
    assert new("/summary?as_of=4", token="ops", want=422)["error"]["code"] == "validation_failed"
    assert new("/summary?as_of=5", token="ops") == old("/summary", token="ops")
    exposure = new("/exposures?as_of=5", token="ops")["exposures"][0]
    assert exposure["ecosystem"] == (ecosystem or "plain") and exposure["via"] == ["lib"]
    assert new("/deployments/d1?as_of=5", token="ops")["deployment"]["last_scan_day"] == 1
    print(f"Stage {stage} export, replay and earliest as_of day passed")
