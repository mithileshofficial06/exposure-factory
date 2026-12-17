# Stage 3 fourth repair verdict

**ACCEPT** the independent recheck of 60f49f9.

Revision `60f49f90335001192fc5ec314a4718fefa091b72`. Examiner reported
159 passing tests on exam `1e92d47` with its 3 s full-size limit.

The separate-container constraint cases returned legal closing bundles.
The former 20-client failure returned all 21 upgrades in 0.009 s. The
12-client and 28-client cases returned all 13 and 29 upgrades in 0.006 and
0.026 s. Actual post-plan scans verified closure. The small independent
oracle passed all 96 cases. Historical days and the reference checkpoint
passed the light recheck.

## Design

The Stage 3 HTML and bundled fonts match the previously browser-checked
revision. Earlier desktop and phone checks are recorded on breaker/stage-3.

## Timed setup

The simulator used the largest shared profile with seed 43 in an offline
2-vCPU, 3-GiB Docker service. The client ran in a separate container on the
service's isolated network namespace. The immediate export was requested
after receiving the final plan response and before parsing it, sending any
audit request or taking a pause. The probe checks that export contains
the final plan. The cache test compares acknowledgements to exported
idempotency entries during concurrent writes and exports.

Run `stage3_largest.py run` with the simulator mounted at `/kit`,
`stage3_cache.py full` against the resulting fleet, and
`stage3_recheck.py worst 10 18 26` for the solver fixtures.

## Full quarter and cache

The 180-day simulator and audit completed with 17,513 requests and no
applicable deadline breaches. The plan peak was 0.521 s. The client initiated
the immediate export from the final plan response handler with a measured
pre-request gap of 0.004 ms. It took 0.525 s for 48,480,979 bytes. The final
plan was in the snapshot. Warm repeats took 0.141, 0.142 and 0.145 s.
Import returned 204 in 7.378 s. The first export after import took 0.151 s and
matched the original bytes.

Six rounds overlapped a write with export around the warmer's interval.
All exported states included the preceding acknowledged key. An export
after each overlapping write always included the new key. Peaks were
0.496 s for the concurrent export, 0.239 s for the write, and 0.209 s for
the export after the write.

The history checkpoint matched after transfer and SIGKILL:
`c8331dfdf6246a1d860c376bfef4ed6bcc9e3293b9dca6ddee93563336054cb3`.

## Plan quality

Seed 43, matched 90-day inputs. The candidate ran on 60f49f9. Starting-policy
numbers are the independently measured values from d30085e for the identical
inputs and policy implementation. The simulator audited each candidate run.

| Profile | Candidate loss | Starting-policy loss | Lower than starting policy | Change vs 3475947 |
| --- | ---: | ---: | ---: | ---: |
| Standard | 70,741,481 | 205,287,517 | 65.54% | 1.82% |
| Shared | 74,591,587 | 323,070,121 | 76.91% | -2.70% |
| Staggered | 67,919,798 | 313,407,135 | 78.33% | -1.54% |

At 180 days, the largest shared loss was 207,848,484, down 4.61% from
217,885,262 on 3475947 and 0.25% above 61e8d6d on the same input schedule.
