"""Independent Stage 4 timeline and response checks."""
from stage2_api import CFG, client, ranges, release


def timeline(send):
    send("/_test/reset", CFG, want=204)
    for version in ("1.0.0", "2.0.0"):
        release(send, None, "lib", version, version)

    def scan(day, version, key, want=200):
        body = {"day": day, "packages": [{"package": "lib", "version": version}]}
        return send("/deployments/d1/scans", body, "scan", key, want)

    def exposure(day=None, known=None):
        query = "" if day is None else f"?as_of={day}"
        if known is not None:
            query += f"&known={known}"
        return send("/exposures" + query, token="ops")["exposures"]

    def advisory(route, body, key, want=200):
        return send("/advisories/a/" + route, body, "feed", key, want)

    scan(1, "1.0.0", "original")
    ranges(send, None, "lib", "a", "2.0.0", 1)
    advisory("amendments", {"day": 8, "severity": 60}, "softer")
    assert exposure(7)[0]["fix_by"] == 8
    assert exposure(8)[0]["fix_by"] == 91
    scan(9, "2.0.0", "close")
    scan(9, "1.0.0", "reopen")
    assert exposure(9)[0]["opened_day"] == 9
    send("/plans", {"day": 15, "slots": 0}, "ops", "cutoff-plan", 201)
    assert scan(0, "2.0.0", "too-old", 409)["error"]["code"] == "stale_time"
    scan(1, "2.0.0", "late-day-one")
    assert exposure(8) == []
    assert exposure(8, 14)[0]["fix_by"] == 91
    assert exposure(8, 15) == []
    assert exposure(9)[0]["opened_day"] == 9
    assert send("/deployments/d1", token="ops")["deployment"]["last_scan_day"] == 9
    assert advisory("exploited", {"day": 15, "since": 0}, "too-early", 409)["error"]["code"] == "before_publication"
    advisory("exploited", {"day": 15, "since": 9}, "late-flag")
    assert exposure(9)[0]["exploited"] is True
    assert exposure(9, 14)[0]["exploited"] is False
    assert exposure(9, 15)[0]["exploited"] is True
    advisory("amendments", {"day": 16, "severity": 90}, "stricter")
    assert exposure()[0]["fix_by"] == 16
    assert exposure(15)[0]["fix_by"] == 99
    accept = {"deployment_id": "d1", "advisory_id": "a", "until": 19, "day": 17}
    send("/acceptances", accept, "team-b", "foreign", 404)
    send("/acceptances", dict(accept, advisory_id="missing"), "team-a", "missing", 409)
    answer = send("/acceptances", accept, "team-a", "accept", 201)
    send("/acceptances", dict(accept, until=18), "ops", "shorter", 201)
    assert exposure()[0]["accepted_until"] == 19 and exposure()[0]["overdue"] is False
    assert send("/summary", token="ops")["risk"] == 0
    send("/plans", {"day": 19, "slots": 1}, "ops", "accepted-plan", 201)
    assert exposure(19)[0]["accepted_until"] == 19
    plan = send("/plans", {"day": 20, "slots": 1}, "ops", "expired-plan", 201)
    assert [u["version"] for u in plan["plan"]["upgrades"]] == ["2.0.0"]
    assert exposure()[0]["accepted_until"] is None and exposure()[0]["overdue"] is True
    assert send("/summary", token="ops")["risk"] == 13500
    advisory("withdrawal", {"day": 21}, "withdraw")
    assert exposure() == [] and exposure(20)[0]["overdue"] is True
    for kind, body in (("withdrawal", {}), ("amendments", {"severity": 10}), ("exploited", {})):
        assert advisory(kind, dict(body, day=21), "withdrawn-" + kind, 409)["error"]["code"] == "withdrawn"
    assert send("/acceptances", accept, "team-a", "accept", 201) == answer
    print("PASS timeline, fix-by, cutoff triggered by a plan, late scan and flag, acceptance and withdrawal")


def cutoffs(send):
    day = 12
    cases = [
        ("/releases", "feed", 201, {"package": "clock", "version": "1.0.0"}),
        ("/advisories", "feed", 201,
         {"package": "clock", "advisory_id": "b", "severity": 90, "likelihood": 30,
          "ranges": [{"introduced": None, "fixed": None}]}),
        ("/advisories/a/amendments", "feed", 200, {"severity": 40}),
        ("/advisories/a/withdrawal", "feed", 200, {}),
        ("/advisories/a/exploited", "feed", 200, {}),
        ("/deployments/d1/scans", "scan", 200, {"packages": []}),
        ("/deployments/d1/changes", "ops", 200, {"criticality": 2}),
        ("/plans", "ops", 201, {"slots": 0}),
        ("/tokens", "ops", 200, {"team_id": "a", "role": "team", "token": "rotated"}),
        ("/yanks", "feed", 200, {"package": "lib", "version": "1.0.0"}),
        ("/freezes", "team-a", 201, {"deployment_id": "d1", "from": day, "until": day}),
        ("/acceptances", "team-a", 201, {"deployment_id": "d1", "advisory_id": "a", "until": day}),
    ]
    for path, role, status, body in cases:
        send("/_test/reset", CFG, want=204)
        release(send, None, "lib", "1.0.0", "initial")
        ranges(send, None, "lib", "a", "2.0.0", 1)
        send("/deployments/d1/scans", {"day": 1, "packages": [{"package": "lib", "version": "1.0.0"}]},
             "scan", "initial-scan")
        send(path, dict(body, day=day), role, "advance", status)
        release(send, None, "lib", "1.0.0", "refused-future", day=13, want=409)
        send("/deployments/d1/scans", {"day": 5, "packages": []}, "scan", "late")
        older = send("/summary?as_of=5&known=11", token="ops")
        exact = send("/summary?as_of=5&known=12", token="ops")
        assert older["open_exposures"] == 1 and exact["open_exposures"] == 0, (path, older, exact)
    print(f"PASS all {len(cases)} accepted write kinds establish the known cutoff")


def range_amendments(send):
    send("/_test/reset", CFG, want=204)
    release(send, "wren", "lib", "1.0.0", "initial")
    ranges(send, "wren", "lib", "a", "2.0.0", 1)
    send("/deployments/d1/scans",
         {"day": 1, "packages": [{"ecosystem": "wren", "package": "lib", "version": "1.0.0+scan"}]},
         "scan", "initial-scan")
    path = "/advisories/a/amendments"
    send(path, {"day": 4, "ranges": [{"introduced": "2.0.0", "fixed": None}]}, "feed", "exclude")
    assert send("/exposures", token="ops")["exposures"] == []
    send(path, {"day": 4, "ranges": [{"introduced": None, "fixed": "2.0.0"}]}, "feed", "include")
    first = send("/exposures?as_of=3&known=4", token="ops")["exposures"][0]
    reopened = send("/exposures?as_of=4&known=4", token="ops")["exposures"][0]
    assert (first["opened_day"], first["fix_by"]) == (1, 8)
    assert (reopened["opened_day"], reopened["fix_by"], reopened["version"]) == (4, 11, "1.0.0+scan")
    print("PASS same-day range amendments close and reopen an exposure")


if __name__ == "__main__":
    send = client(8080)
    timeline(send)
    cutoffs(send)
    range_amendments(send)
