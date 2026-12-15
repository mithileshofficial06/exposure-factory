"""Check rule 4 for one closable severity-zero exposure."""
import sys

from probe_stage1 import config, http

assert http("POST", "/_test/reset", config())[0] == 204
for v in ("1.0.0", "2.0.0"):
    body = {"package": "lib", "version": v, "day": 0}
    assert http("POST", "/releases", body, "feed", "release-" + v)[0] == 201

advisory = {"advisory_id": "zero", "package": "lib", "ranges": [
    {"introduced": None, "fixed": "2.0.0"}], "severity": 0, "likelihood": 0, "day": 0}
assert http("POST", "/advisories", advisory, "feed", "advisory")[0] == 201
scan = {"day": 0, "packages": [{"package": "lib", "version": "1.0.0"}]}
assert http("POST", "/deployments/d000/scans", scan, "scan", "installed")[0] == 200
status, exposure, _ = http("GET", "/exposures", token="ops")
assert status == 200 and len(exposure["exposures"]) == 1
status, actual, _ = http("POST", "/plans", {"day": 0, "slots": 1}, "ops", "plan")
expected = {"plan": {"day": 0, "slots": 1, "upgrades": [
    {"deployment_id": "d000", "package": "lib", "version": "2.0.0"}]}}
print("actual", status, actual)
print("expected", 201, expected)
sys.exit(0 if status == 201 and actual == expected else 1)

