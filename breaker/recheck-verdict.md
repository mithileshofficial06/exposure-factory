# Stage 1 repair verdict

**ACCEPT** revision `3e84759c3018d6aee5bfa36616e62e06dbe8b37e` in the
independent recheck. The examiner separately reported a main-exam failure for
release-flood latency. The results below cover the isolated setup.

- The zero-severity probe returned the one eligible upgrade from lib 1.0.0 to
  lib 2.0.0.
- Three release floods each returned 3,000 correct HTTP 201 responses at 50
  concurrent clients using persistent HTTP connections. There were no responses
  over one second. Peak times by run were 0.176, 0.228, and 0.126 seconds.
- In the original mixed workload, all 150 requests met their expected statuses
  and the one-second limit. The peaks were 0.561, 0.396, and 0.327 seconds.
- The checked plan replay, deployment scan and summary matched after two
  forced restarts and a valid backup transfer. Full export took 0.556 seconds
  and import 0.825 seconds. The checkpoint digest was
  `85348b103144a6aaa6d709926e31c6f75c76480aec367ccaed12074b5f04c813`.
- Thirty further rounds with 49 release requests and one concurrent reset
  returned the expected responses within their respective limits.

Build the exact revision and start it offline with Docker constraints:

```powershell
docker build --network none --pull=false -t exposure-breaker-s1:3e84759 stage-1
docker run -d --name exposure-breaker-heavy-3e84759 --network none --cpus 2 --memory 3g exposure-breaker-s1:3e84759
$p = (Resolve-Path breaker).Path
docker run --rm --network container:exposure-breaker-heavy-3e84759 --mount "type=bind,source=$p,target=/probe,readonly" exposure-breaker-s1:3e84759 python -u /probe/recheck_rule4.py
docker run --rm --network container:exposure-breaker-heavy-3e84759 --mount "type=bind,source=$p,target=/probe,readonly" exposure-breaker-s1:3e84759 python -u /probe/recheck_journal.py flood
Get-Content breaker/probe_stage1.py | docker run --rm -i --network container:exposure-breaker-heavy-3e84759 exposure-breaker-s1:3e84759 python -u - mixed
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-heavy-3e84759 python -u - checkpoint
docker kill -s KILL exposure-breaker-heavy-3e84759
docker start exposure-breaker-heavy-3e84759
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-heavy-3e84759 python -u - checkpoint
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-heavy-3e84759 python -u - roundtrip
docker kill -s KILL exposure-breaker-heavy-3e84759
docker start exposure-breaker-heavy-3e84759
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-heavy-3e84759 python -u - checkpoint
docker run --rm --network container:exposure-breaker-heavy-3e84759 --mount "type=bind,source=$p,target=/probe,readonly" exposure-breaker-s1:3e84759 python -u /probe/recheck_journal.py reset-overlap
docker rm -f -v exposure-breaker-heavy-3e84759
docker image rm exposure-breaker-s1:3e84759
```

The load-generating processes share the service's isolated network namespace
and run in a separate container with its own CPU accounting.

## DESIGN

API only. No screen is present.
