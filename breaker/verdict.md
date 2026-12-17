# Stage 4 review of 2e2a9b7

**REJECT** `2e2a9b73a9ba248586024e4b26aed5be8eb3dce9`. The examiner reported 185 passing tests on `ea7fb47`.

The job says “A deployment runs, at a moment, what its last scan up to that moment reported” and “An exposure of a deployment to an advisory runs from the moment rule 2 starts to hold until the moment it stops.” In both closed-exposure migration variants, a day-12 scan changes day-9 history.

1. In Stage 1 or 2, scan the vulnerable library on day 1 and add an unrelated sidecar on day 3. Transfer the day-5 export into Stage 3.
2. Scan the patched library on day 12 with the sidecar still installed. Transfer the Stage 3 export into Stage 4. At `as_of=9`, the opened day, deadline and risk correctly read 1, 8 and 1,350.
3. Advance to day 13 and submit a late day-12 scan that removes only the sidecar. The day-9 values should stay 1, 8 and 1,350. They become 3, 10 and 270. The live exposure remains closed and `as_of=9&known=12` still reports the original values.

Run `stage4_legacy.py` without a stage filter to reproduce both paths. All five previously reported direct and chained migration cases pass while the target exposure is still open, including the three-deployment and Stage 4 backup round-trip variants.

The Stage 3 export preserves the exposure on days 1 through 11. Its earliest retained scan is dated day 3. The late-scan rebuild derives a closed interval from day 3 and drops the imported interval because the two overlap.

The separate-container interrupted profile ran 180 days on seed 43. All 21,581 simulation and audit requests met their deadlines. The slowest plan took 0.456 s. The first export began 0.004 ms after the final plan response and took 0.658 s for 42,430,412 bytes. The warm exports took 0.207, 0.185 and 0.149 s. Import returned 204 in 4.729 s. Historical and `known` checkpoint hashes matched after transfer and SIGKILL. The full interrupted run's loss was 324,025,215.

## Plan quality

The candidate reruns used the same 90-day seed-43 inputs as the previously measured independent starting policy. The candidate ran in two batches after the strict timing checks.

| Profile | Candidate loss | Starting-policy loss | Reduction |
| --- | ---: | ---: | ---: |
| Standard | 88,762,825 | 224,784,931 | 60.51% |
| Shared | 91,444,319 | 342,191,581 | 73.28% |
| Staggered | 89,422,908 | 334,558,764 | 73.27% |
| Interrupted | 111,708,138 | 363,930,791 | 69.31% |

## DESIGN

The dashboard markup and assets match the Stage 4 dashboard that passed Chromium checks for layout at 1280 and 390 px, long-value wrapping, keyboard focus, local IBM Plex Mono, and idle, loading, refusal, empty and filter states.
