# Stage 1 repair verdict

**REJECT** revision `910111c6cb02004f1aba6069a73ab6b2a047e29b`.

Rule 4 says, "A plan makes fewer than `slots` upgrades only when no further
upgrade allowed by 3 would close an open exposure." Release lib 1.0.0 and 2.0.0,
publish an advisory of severity 0 fixed at 2.0.0, and scan 1.0.0 into a deployment
whose windows include day 0. Ask for one slot on day 0. The response was 201
with an empty upgrades list. The available 2.0.0 upgrade closes the exposure.
The planner uses a bound of zero for both a closable severity-zero exposure and
a package without a closing target, then excludes both before scoring.

Fresh export returned 200. The malformed reset and incomplete snapshot returned
422. The installed package remained present. A valid full backup replayed the
checked summary, plan and deployment after two forced restarts.

The original mixed workload passed with the HTTP client outside the service
container's cgroup. The 150 requests were split into three 50-request batches.
The peaks were 0.386 s, 0.307 s, and 0.394 s; none exceeded one second. The
service was limited to 2 vCPU and 3 GiB with networking disabled. The original
probe seeds releases at 16 in flight, and did not independently repeat the
examiner's 50-in-flight release-only test. Full export took 0.538 s and import
took 0.884 s. The checkpoint digest remained
`85348b103144a6aaa6d709926e31c6f75c76480aec367ccaed12074b5f04c813`.

## DESIGN

API only. No screen is present.
