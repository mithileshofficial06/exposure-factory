# Stage 2 independent recheck verdict

**ACCEPT** revision `31c85fba7fde4d2dd1337ed53b8deefda18a85ea`.
The examiner reported 139 passing tests on exam `9ae12ca` with its full-size
latency limit set to 3 seconds.

At both 1280 and 390 px, Chromium showed the selected ecosystem when that
selection changed during the first Open. A delayed Wren response during
Refresh could not replace the newer Crane results. Refresh gating, refused
Open, exact integers, keyboard controls and live status also passed.

## DESIGN

The ledger retains its distinct desktop and stacked phone layouts. Valid
64-character values wrapped inside the viewport at both widths. The bundled
IBM Plex Mono loaded. Idle, loading, refused and empty states displayed
clearly, and keyboard focus remained visible. The rendering has no purple
accents, gradients, rounded cards, emoji or stock font substitutions.

## Timed traffic and recovery

All 150 calls across three 50-request mixed batches met the one-second
deadline with expected statuses. Peaks were 0.450, 0.387 and 0.362 seconds.
The service ran offline with 2 vCPU and 3 GiB, and the client ran in another
container sharing its isolated network namespace.

The full export took 0.466 seconds and import took 0.822 seconds. The
checkpoint matched before and after both forced restarts and backup transfer.
A read issued immediately after the second Docker start reached the process
before it began listening. After health returned 200, the same read passed.
The checkpoint digest was
`ffdb8ddc87482dd543ddd234e60bfbff3e1d3f6f2d6aef128291afaa2790fe9e`.

Browser reproduction is in `recheck-light.md`. Run the mixed probe with the
client sharing the offline service network namespace:

```powershell
docker build --network none --pull=false -t exposure-breaker-s2:31c85fb stage-2
docker run -d --name exposure-breaker-heavy-31c85fb --network none --cpus 2 --memory 3g exposure-breaker-s2:31c85fb
Get-Content breaker/stage2_mixed.py | docker run --rm -i --network container:exposure-breaker-heavy-31c85fb exposure-breaker-s2:31c85fb python -u - mixed
```
