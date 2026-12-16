# Stage 3 independent verdict

**REJECT** revision `533e4ff199c00e3141e7abbefa85e25564c811a8`. Examiner
reported 156 passing tests at exam revision `8e1f3c3`.

## Blocking findings

1. Rule 4 says, "A plan's upgrades take fewer than slots slots only when no
   set of upgrades of one deployment, which rule 3 allows to be added to the
   plan together, would close an open exposure." Run `stage3_light.py light`.
   The fixture scans one plain deployment running lib and six clients at
   1.0.0, publishes a library advisory fixed at 1.1.0, and requests seven slots.
   The plan returns 201 and no upgrades. Upgrading lib to 1.1.0 and all six
   clients to 2.0.0 uses exactly seven slots, holds every relevant requirement,
   and closes the exposure. The planner caps its exhaustive search at 20,000
   nodes. The fixture has 71 releases and fits the published volume limits.
2. The historical read contract accepts `as_of` as "an integer from 0 to the
   highest accepted day." Publish a release on day 10^31 and read
   `GET /summary`. It records that exact day. Send that same integer as
   `as_of` to `GET /summary`. This returns 422 validation_failed. The
   query parser caps the string at 31 digits.

The job's small bundle example passed independent enumeration: with two slots
there is no feasible closing set and the plan is empty. With three slots,
the valid plan moves lib to 1.1.0 and both clients to 2.0.0. The larger
counterexample has a checked constructive witness.

## DESIGN

The dashboard reads as a purpose-built exposure ledger. IBM Plex Mono loaded
locally, and the long package and version wrapped at 1280 and 390 px. The
keyboard controls, visible focus, idle, loading, refusal, empty and filter
states worked, including a filter change during loading. The rendering has
no purple, gradients, rounded corners, emoji or stock font substitutions.

## Recovery and largest quarter

The supplied world model ran the largest shared profile at seed 43, 180
days, against an offline Docker service with 2 vCPU and 3 GiB. The HTTP
client used a separate container sharing the isolated network namespace.
No requests exceeded their applicable limits in 17,573 audited requests.
The reset took 4.492 s against its 10 s limit, and all ordinary requests
met 1 s. The 48,800,544-byte export took 0.912 s and import took 6.337 s.
The historical hash was unchanged after transfer and SIGKILL:
`8415118758477ed4fa7e3cdddd5203fbd8edcfd6ba082b4773e9385c4e9d84b8`.

The smaller fixture's exact history also persisted across restart and a
backup round trip. It includes a root reaching a cycle over an unmet
requirement and a later rootless cycle, exploit onset, changed criticality,
and exposure closure. Genuine frozen Stage 1 and Stage 2 exports preserved
historical replay and the imported-day floor.

## Exam measurement

Exam `8e1f3c3` caught all three mutations in separate disposable copies.
The failing assertions were `test_via_chains_and_top_level`,
`test_as_of_exposures_and_summary`, and `test_plan_example_bundle`.

## Plan quality

The supplied world model validated plan rules and reported exposure state
under each policy. The independent starting policy uses the Stage 3 walk,
dependency checks, and increasing-size bundle search. It compares matching
90-day input worlds on seed 43. Simulations use the service pipeline with an
in-memory journal. The timed HTTP run above uses the durable stack.

| Profile | Stage 3 loss | Starting-policy loss | Reduction |
| --- | ---: | ---: | ---: |
| Standard | 69,369,331 | 205,287,517 | 66.21% |
| Shared | 74,332,872 | 323,070,121 | 76.99% |
| Staggered | 68,345,159 | 313,407,135 | 78.19% |

The measured range sits within the builder's reported 63% to 80%.

Run `python breaker/stage3_quarter.py --kit <simulator-directory> --product stage-3`
with the kit dependencies installed. The large HTTP probe
`breaker/stage3_largest.py run` uses the same simulator directory mounted at
`/kit`, with the probe mounted at `/probe` and the client sharing the offline
service container's network namespace. Use `checkpoint` after restart to
read the same past days.
