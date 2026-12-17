# Stage 4 review of a255e00

The examiner reported 189 passing tests on `e20549d` against `a255e0042c81a9083c20a9aa2daffe6a5ff5b651`.

**ACCEPT.** No remaining issue was found in the independent recheck.

All five legacy paths passed. The two same-day reopening cases retained opening day 5 and fix-by day 12 in the live and day-7 views after the late scan, with day-10 risk 270. The `known=7` view agreed. Both closed-history cases preserved day-9 opening day 1, fix-by day 8 and risk 1,350. The next-day controls, three-deployment variants and Stage 4 round-trip also passed.

Timeline probes passed for all 12 write kinds establishing a `known` boundary, same-day advisory range changes that close and reopen an exposure, the late-scan boundary, late exploitation, severity changes, acceptance and withdrawal.

The separate-container interrupted profile ran 180 days on seed 43. All 21,626 simulation and audit requests met their deadlines. The slowest plan took 0.394 s. The first export began 0.005 ms after the final plan response and took 0.512 s for 42,272,932 bytes. Warm repeats took 0.189, 0.160 and 0.147 s. Import returned 204 in 4.677 s. Historical and `known` checkpoint hashes matched after transfer and SIGKILL. The full interrupted run's loss was 330,999,082.

## Plan quality

The candidate reruns used the same 90-day seed-43 inputs as the previously measured independent starting policy. The candidate ran in two batches after the strict timing checks.

| Profile | Candidate loss | Starting-policy loss | Reduction |
| --- | ---: | ---: | ---: |
| Standard | 88,695,509 | 224,784,931 | 60.54% |
| Shared | 91,603,413 | 342,191,581 | 73.23% |
| Staggered | 87,824,361 | 334,558,764 | 73.75% |
| Interrupted | 113,377,247 | 363,930,791 | 68.85% |

## DESIGN

The dashboard markup and assets match the Stage 4 dashboard that passed Chromium checks at 1280 and 390 px for wrapping, keyboard focus, local IBM Plex Mono, and idle, loading, refusal, empty and filter states.
