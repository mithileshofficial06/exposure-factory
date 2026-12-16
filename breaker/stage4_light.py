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


if __name__ == "__main__":
    timeline(client(8080))
