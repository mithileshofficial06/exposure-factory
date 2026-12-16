# Stage 3 repair verdict

**REJECT** revision `61e8d6d27a0d4b7938aa7a19117789856ad94925`.
Examiner reported 158 passing tests on exam `1628b89`.

## Reproduced blockers

- Rule 4 says, "A plan's upgrades take fewer than slots slots only when no set
  of upgrades of one deployment, which rule 3 allows to be added to the plan
  together, would close an open exposure." The separate-container
  `stage3_recheck.py worst 18` probe creates a plain library, 20 clients,
  a helper, 64 releases, one exposure and one eligible deployment. It requests
  21 slots. The endpoint returned HTTP 201 with an empty plan after 10.082 s.
  The library at 1.1.0 and all clients at 2.0.0 form a legal 21-upgrade set.
  Scanning those versions closed the exposure. The newest API release cannot
  satisfy the worker's lower-version range. The older API release fits.
- Section 2 sets a "per-request timeout 1 s" for plans. The same request took
  10.082 s with an isolated client and server constrained to 2 vCPU and 3 GiB.
  The 12-client case took 0.193 s and returned all 13 required upgrades.

## Repaired cases

The original exam example and prior 71-release reproduction passed. The
ordinary variants with 8, 10 and 12 clients (103, 135 and 167 releases) used
all 9, 11 and 13 available slots. Exact as_of queries at 10^31, 10^40 and
10^400 passed on summary, exposures and deployment. The following day was
refused. The normal chain/cycle history matched the reference.

## DESIGN

The product diff covers planner logic and historical query validation. The
dashboard source matches the previously reviewed Stage 3 dashboard. That
browser check covered keyboard use, long-value wrapping at 1280 and 390 px,
and the bundled IBM Plex Mono typeface.

## Largest shared quarter and transfer

Seed 43 completed all 180 days and 17,573 audited calls through a separate
client container. All calls in the quarter and audit met their applicable
limits. The slowest normal request was a scan at 0.994 s. The slowest plan
took 0.292 s. Quarter loss was 207,338,680.

The 48,800,544-byte export took 1.530 s at the end of the run. Repeated
exports of the same recovered state took 1.080, 0.834 and 0.945 s. The first
two timings over 1 s exceed the ordinary request deadline. The import took
9.540 s and returned 204. The historical checkpoint matched before export,
after import and after SIGKILL:
`8415118758477ed4fa7e3cdddd5203fbd8edcfd6ba082b4773e9385c4e9d84b8`.
A checkpoint attempted immediately after Docker start reached the process
before it was listening. The retry after readiness passed.

## Reproduction

Use the exact revision and an offline service container. Share its isolated
network namespace with the client, which runs in a separate container.
`stage3_recheck.py worst 10 18` runs both the compatible and the missed
cases. `stage3_largest.py run` plays the largest shared quarter with the
simulator mounted at `/kit`. Its `checkpoint` mode reads the same past days
after restart.

## Plan quality

All three matched 90-day profiles on seed 43 passed the kit world audit.
The starting policy uses an independently implemented walk and smallest
compatible bundle search.

| Profile | Revision loss | Starting-policy loss | Reduction |
| --- | ---: | ---: | ---: |
| Standard | 69,369,331 | 205,287,517 | 66.21% |
| Shared | 74,332,872 | 323,070,121 | 76.99% |
| Staggered | 68,345,159 | 313,407,135 | 78.19% |

All three losses match the preceding revision on the same fixtures. Run
`python breaker/stage3_quarter.py --kit <simulator-directory> --product stage-3`
with the kit dependencies to reproduce.
