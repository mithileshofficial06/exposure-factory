import copy
from conftest import CFG
from helpers import *


def test_export_on_fresh_service(server):
    """GET /_test/export returns a JSON document (also before any reset)."""
    bind(server.url)
    s, j = call("GET", "/_test/export")
    assert s == 200 and j is not None


def test_reset_wrong_types_give_422_not_crash(env):
    """A malformed body, a missing field, a wrong type ... is 422 validation_failed and changes nothing."""
    expect(release("libz", "1.0.0", 3), 201)
    junk = [[], {}, [1], {"a": 1}, 5, True, None, 1.5]
    for v in junk:
        for path in (("teams", 0, "team_id"), ("teams", 0, "token"), ("deployments", 0, "team_id"),
                     ("deployments", 0, "deployment_id"), ("deployments", 0, "windows"), ("deployments", 0, "criticality")):
            c = copy.deepcopy(CFG)
            c[path[0]][path[1]][path[2]] = v
            if c == CFG or (path[2] == 'windows' and v == [1]) or (path[2] == 'criticality' and v == 5 and v is not True):
                continue
            s, j = call("POST", "/_test/reset", body=c)
            assert s == 422 and j["error"]["code"] == "validation_failed", (path, v, s, j)
        for k in ("feed_token", "scanner_token", "ops_token"):
            c = copy.deepcopy(CFG); c[k] = v
            expect(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    c = copy.deepcopy(CFG); c["deployments"][0]["windows"] = [[0]]
    expect(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    c = copy.deepcopy(CFG); c["teams"] = [[]]
    expect(call("POST", "/_test/reset", body=c), 422, "validation_failed")
    expect(release("libz", "1.0.0", 3), 409, "already_released")
