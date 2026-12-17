# Stage 3 third repair verdict

**REJECT.** Section 2 sets a "per-request timeout 1 s". The first export
of the largest shared quarter took 1.229 seconds.

Product revision `34759478df9101ebb7b5f2736e8ed3ab65db88bb`.
Examiner reported 159 passing tests on exam `1e92d47`.

## Constraint solver

Separate-container HTTP probes reproduced the prior fixture's catalogue and
choices. Twelve clients used 13 upgrades in 0.008 s. The previous failure
with 20 clients used all 21 required upgrades in 0.011 s. At the 30-package
limit, the 28-client variant used 29 upgrades in 0.012 s. Every returned
bundle satisfied all relevant requirements, and the scan confirmed closure.
The small exhaustive oracle separately verified Rules 3 and 4 for 96 cases.

The Stage 3 dashboard source has the same hashes as the previously reviewed
Chromium dashboard. Previous findings and viewport details are recorded
on `breaker/stage-3`.

## Reproduction

The scripts in breaker use a separate HTTP client container sharing the
offline service's network namespace. The service has 2 vCPU and 3 GiB.
Run `stage3_recheck.py worst 10 18 26` for the three constrained fixtures and
`stage3_largest.py run` for the full shared-profile workload. Mount the
simulator directory at `/kit`. The quality script
`stage3_quarter.py --kit <kit-test-directory> --product stage-3` uses
matched input schedules and the independent starting policy.

## Largest quarter and transfer

On the largest shared quarter at seed 43, the service completed 180 days.
All 17,478 calls inside the quarter simulation and audit met their applicable
deadlines. The slowest regular request was a scan at 0.932 s. The slowest
plan was 0.433 s. The loss was 217,885,262, up from 207,338,680 at 61e8d6d
on the same schedule (5.09%).

The first GET /_test/export took 1.229 s for 48,200,353 bytes. The next
three identical exports took 0.308, 0.256 and 0.160 s. Import returned 204 in
5.046 s. The first export after import took 0.167 s and matched the original
bytes. The history checkpoint matched after import and after forced restart:
`0debf125d8041f578d6c6a27de1335feac99c5a004481bbef72863b1b776ca18`.

## Plan quality

These are matched 90-day inputs from seed 43. Candidate simulations ran on
3475947. Starting-policy figures are the already measured values from
d30085e for the identical generated inputs and baseline implementation.
The candidate used the service pipeline with an in-memory journal. The
simulator audited each result.

| Profile | 3475947 loss | Starting-policy loss | Reduction | Loss change vs 61e8d6d |
| --- | ---: | ---: | ---: | ---: |
| Standard | 69,474,021 | 205,287,517 | 66.16% | +0.15% |
| Shared | 76,662,414 | 323,070,121 | 76.27% | +3.13% |
| Staggered | 68,979,879 | 313,407,135 | 77.99% | +0.93% |

The default quality script can rerun both policies. This recheck used
`--candidate-only` to compare against the previously measured baselines.
