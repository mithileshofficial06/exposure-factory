# Stage 1 candidate verdict

**ACCEPT** candidate `c7b1a6f15c3ca0275b73bcbb6c578b4daf15c385` in the
independent review. It reduced loss on every measured quarter compared with
accepted revision `3e84759c3018d6aee5bfa36616e62e06dbe8b37e`.

| Exploitation model | Seed | Candidate | Accepted revision | Section 14 baseline |
| --- | ---: | ---: | ---: | ---: |
| Likelihood-driven | 17 | 28,223,752 | 29,779,623 | 59,759,458 |
| Likelihood-driven | 43 | 37,447,739 | 39,080,701 | 71,606,716 |
| Likelihood-driven | 71 | 34,743,214 | 35,268,045 | 73,930,095 |
| Constant probability | 17 | 27,003,971 | 29,179,567 | 53,416,135 |
| Constant probability | 43 | 39,626,959 | 42,125,932 | 67,963,209 |
| Constant probability | 71 | 34,181,265 | 37,357,072 | 66,024,071 |

Summing loss across the three seeds within each exploitation model gives:

| Exploitation model | Candidate | Accepted revision | Section 14 baseline | Candidate reduction vs accepted | Candidate reduction vs baseline |
| --- | ---: | ---: | ---: | ---: | ---: |
| Likelihood-driven | 100,414,705 | 104,128,369 | 205,296,269 | 3.57% | 51.09% |
| Constant probability | 100,812,195 | 108,662,571 | 187,403,415 | 7.22% | 46.21% |

Each cell represents a 90-day quarter with 200 deployments, eight teams, 60
packages and 400 advisories. For the constant model, each advisory received
the mean likelihood for the seed (100, 111, or 105 per mille). Each matched
pair kept non-exploitation events fixed and used the same random source for
drawing exploitation events and delays. All policies used the same generated
inputs, and the kit's world model validated exposure reporting and plan rules
throughout. The experiment used the identical service/model code from both
revisions and an in-memory journal. The release and HTTP tests below used the
real disk-backed service.

These runs support the builder's direction, with reductions below the
builder's reported 10% to 14% on its workload.

The candidate built and started offline. The zero-severity case selected the
closing upgrade. With 2 vCPU and 3 GiB allocated to the service, all 3,000
releases at 50 in flight met the one-second limit (peak 0.140 s). All 150
mixed requests also met the limit (peak 0.420 s). The client ran in a separate
container sharing the isolated network namespace. The examiner separately
reported 85 of 85 at a 3 s full-size limit.

To reproduce the comparison, set the paths to the kit's test directory and the
two exact Stage 1 directories:

```powershell
python breaker/compare_quarter.py --kit $kit --candidate $candidate --fallback $fallback
```

The isolated release and mixed probes reuse the scripts and setup recorded at
`a16d4c2`, with the candidate image in place of the accepted image.

## DESIGN

API only. No screen is present.
