# Stage 4 review of ba87366

**REJECT** `ba87366d2b9cd7a669753fa819d6528c01e3c0a8`. The examiner reported 183 passing tests on `be52223`.

Stage 4 says “An exposure of a deployment to an advisory runs from the moment rule 2 starts to hold until the moment it stops” and “the quarter continues from where the export left it.”

1. In Stage 1 or 2, scan a vulnerable library on day 1 and add an unrelated sidecar on day 3. Export on day 5.
2. Import that backup into the frozen Stage 3 service and export again. Import the Stage 3 document into Stage 4.
3. Advance to day 6 and submit a day-5 scan that removes only the sidecar. The continuously exposed library should keep opening day 1 and fix-by day 8. The live and day-5 views return opening day 3 and fix-by day 10.

The final two cases in `stage4_legacy.py` reproduce both paths with genuine exports. Direct exports from Stages 1, 2 and 3 pass. So do the variants with three deployments, an exposure closed before the export, a late scan dated on the document's day, and a Stage 4 backup round-trip before that scan.

The separate-container interrupted profile ran 180 days on seed 43. All 21,527 simulation and audit requests met their deadlines. The slowest plan took 0.474 s. The first export started 0.002 ms after the final plan response and took 0.792 s for 42,112,436 bytes. The three warm exports took 0.195, 0.154 and 0.275 s. Import returned 204 in 5.122 s. The historical and `known` checkpoint matched after transfer and SIGKILL. The full interrupted run's loss was 322,875,309.

## Plan quality

Candidate runs used the same 90-day seed-43 inputs as the previously measured independent starting policy. The candidate processes ran in two batches after the strict timing checks.

| Profile | Candidate loss | Starting-policy loss | Reduction |
| --- | ---: | ---: | ---: |
| Standard | 88,623,164 | 224,784,931 | 60.57% |
| Shared | 91,979,296 | 342,191,581 | 73.12% |
| Staggered | 89,358,417 | 334,558,764 | 73.29% |
| Interrupted | 111,604,076 | 363,930,791 | 69.33% |

## DESIGN

Dashboard markup and assets match the previously reviewed Stage 4 dashboard, where Chromium verified layout at 1280 and 390 px, long-value wrapping, keyboard focus, local IBM Plex Mono, and idle, loading, refusal, empty and filter states.
