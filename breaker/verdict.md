# Stage 1 verdict

**REJECT** revision `1e686ba0c7b54f0370cb51d40eff96821c9b9108`.

## Blocking findings

1. Section 2 sets a "per-request timeout 1 s" and allows "up to 50 concurrent
   requests in flight". Run the mixed probe in the README against an offline
   service limited to 2 CPUs and 3 GiB. It loads 20 teams, 300 deployments, 3,000
   releases and 600 advisories. It brings 50 requests to the service together:
   a plan and two identical retries, scans, summary reads, exposure pages, and
   own-team and other-team deployment reads. With the HTTP client in a separate
   container sharing only the service's network namespace, 132 of 150 requests
   took over 1 second. The maximum was 1.412 seconds. The same requests returned
   the expected statuses and the retries returned the original plan.
2. Section 4 says, "An invalid body is `422 validation_failed` and changes nothing."
   Submit a reset with one deployment where `team_id` is `[]`. The connection
   closes without an HTTP response. The previous state remains readable.
3. Section 13 says, "An import of a document the service did not produce is
   `422 validation_failed` and changes nothing." Export one deployment after
   recording a package. Remove the document's scan records and import the
   result. The service returns 204 and the previously installed package
   disappears.
4. Section 13 says, "`GET /_test/export` returns a JSON document". Call it after
   health succeeds on a fresh container, before any reset. The connection closes
   without a response. The same endpoint returns 200 after reset.

## Checks that passed

- The cached image built offline and the service ran with networking disabled.
- The full-size valid export took 0.369 s and re-import took 0.903 s. The
  summary, latest scan, and equivalent plan replay matched before and
  after the import and both hard restarts. The Docker start commands took
  approximately 0.52 s each. The checkpoint returned successfully after each.
- A URL-encoded deployment ID resolved correctly. Team-scoped reads in the
  mixed probe returned 200 for the owning team and 404 for the other team.
- The loss comparison used the kit's independent world model on three generated
  90-day quarters with an independent section 14 baseline implementation. The
  result supports the builder's stated direction. The builder reported a
  0.9% to 4% improvement on a different workload.

| Seed | Revision loss | Baseline loss | Reduction |
| --- | ---: | ---: | ---: |
| 17 | 29,779,623 | 59,759,458 | 50.17% |
| 43 | 39,080,701 | 71,606,716 | 45.42% |
| 71 | 35,268,045 | 73,930,095 | 52.30% |

## Other observations

- A zero-padded limit of `0000001` and a printable four-character Latin-1 key
  returned 422. These observations do not affect the verdict.

## DESIGN

API only. No screen is present.


## Exam measurement

The corrected exam at `26d9fb2` caught 3 of 3 isolated mutations. The initially
named exam commit `dc74fd6` contains corrected assertions that could fail
independently of a mutation. Each mutation tripped the corresponding assertion:

| Mutation | Exam assertion |
| --- | --- |
| Severity 90+ fix window changed from 7 to 8 days | `test_fix_by_by_severity[100-7]` |
| Exploited exposure multiplier changed from 10 to 9 | `test_overdue_exploited_and_summary` |
| Package list order reversed | `test_scan_replaces_and_sorted` |
