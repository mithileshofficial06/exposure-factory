# Stage 1 independent review

The HTTP probes use the exact Stage 1 image, with networking disabled and Docker
limits of 2 CPUs and 3 GiB. Run the light probe against a fresh container to include
the pre-reset export case.

```powershell
docker build --network none --pull=false -t exposure-breaker-s1:1e686ba stage-1
docker run -d --name exposure-breaker-s1 --network none --cpus 2 --memory 3g exposure-breaker-s1:1e686ba
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-s1 python - light
Get-Content breaker/probe_stage1.py | docker run --rm -i --network container:exposure-breaker-s1 exposure-breaker-s1:1e686ba python -u - mixed
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-s1 python - checkpoint
docker kill -s KILL exposure-breaker-s1
docker start exposure-breaker-s1
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-s1 python - checkpoint
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-s1 python - roundtrip
docker kill -s KILL exposure-breaker-s1
docker start exposure-breaker-s1
Get-Content breaker/probe_stage1.py | docker exec -i exposure-breaker-s1 python - checkpoint
docker rm -f -v exposure-breaker-s1
docker image rm exposure-breaker-s1:1e686ba
```

For the quarter comparison, pass the challenge kit directory containing
`world_1.py`. The same generated quarter is replayed through the submitted
planner and an independent implementation of section 14. The in-process comparison
measures loss and excludes HTTP transport time. The mixed probe separately
measures latency over HTTP.

```powershell
python breaker/probe_stage1.py quarter --kit <kit-test-directory> --product stage-1
```

The mutation runner takes the product folder and a checkout of exam commit
`26d9fb2`. It writes each mutation into a separate disposable copy and runs the
sealed exam against that copy until the first failure.

```powershell
python breaker/measure_exam.py stage-1 <exam-worktree>
```

