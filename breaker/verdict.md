# Stage 4 review of c37f020

**REJECT — wrong result** on `c37f02040cad2cf2e5789724deb039a3eb22dccf`. The examiner reported 187 passing tests on `d863fe7`.

The job says “Requests are ordered by day, and requests with the same day by the order the service accepted them” and “An exposure of a deployment to an advisory runs from the moment rule 2 starts to hold until the moment it stops.”

1. In Stage 1 or 2, scan a vulnerable library on day 1 and add an unrelated sidecar on day 5. Import the day-5 backup into Stage 3.
2. On day 5, scan the patched library to close the exposure, then scan the vulnerable version again to reopen it. Export on day 7. Import into Stage 4 and round-trip through a Stage 4 export and import. At this point, the exposure correctly shows opening day 5 and fix-by day 12.
3. Advance to day 10 and submit a late day-7 scan that removes only the sidecar. The live and `as_of=7` views should keep days 5 and 12. They show days 1 and 8, and live risk rises incorrectly from 270 to 1,350. The `known=7` view preserves the reopening.

Run `stage4_legacy.py` without a stage filter for both legacy starting points. All five prior migration routes pass, including the two closed-history probes. Reopening on day 6 passes as well. The failed case merges two distinct exposure intervals at the same day boundary.

The separate-container interrupted profile ran 180 days on seed 43. All 21,510 simulation and audit requests met their deadlines. The slowest plan took 0.467 s. The first export began 0.004 ms after the final plan response and took 0.587 s for 42,790,185 bytes. Warm repeats took 0.176, 0.180 and 0.111 s. Import returned 204 in 3.899 s. Historical and `known` checkpoint hashes matched after transfer and SIGKILL. The full interrupted run's loss was 313,495,510.

## Plan quality

The candidate reruns used the same 90-day seed-43 inputs as the previously measured independent starting policy. The candidate ran in two batches after the strict timing checks.

| Profile | Candidate loss | Starting-policy loss | Reduction |
| --- | ---: | ---: | ---: |
| Standard | 88,089,443 | 224,784,931 | 60.81% |
| Shared | 91,985,666 | 342,191,581 | 73.12% |
| Staggered | 87,800,262 | 334,558,764 | 73.76% |
| Interrupted | 112,652,800 | 363,930,791 | 69.05% |

## DESIGN

The dashboard source and assets match the Stage 4 dashboard that passed Chromium checks at 1280 and 390 px, including long-value wrapping, keyboard focus, local IBM Plex Mono, and idle, loading, refusal, empty and filter states.
