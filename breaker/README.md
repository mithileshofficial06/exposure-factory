# Independent Stage 4 checks

Product revision `783c58e4aa22da1356ae80f5bc3034d2a7047da8`. Run the probes from this branch against that revision.

`stage4_light.py` uses an offline service on port 8080. It checks the 14-day scan boundary, same-day reopening, late exploitation, the historical cutoff established by a plan, severity-based deadlines, inclusive acceptances and advisory withdrawal.

`stage4_legacy.py` also needs the frozen Stage 1, 2 and 3 apps on ports 8081, 8082 and 8083. It takes a real backup from each API and verifies replay and history. On stages 1 and 2, a scan that only removes the unrelated sidecar opens the same exposure again in reported data. The actual vulnerable library runs continuously from day 1. The live and day-5 views both move the opening to day 3 and the deadline from day 8 to day 10. Stage 3 keeps the original opening and deadline.

`stage2_browser.py <stage-4-folder> <screenshot-folder>` uses local Playwright Chromium and checks the live dashboard at 1280 and 390 px. Use an existing screenshot folder.

`stage4_largest.py run` is the separate-container client. Mount the supplied simulator folder at `/kit` and this folder at `/probe`. Use the service container's network namespace. After the run, restart the service with SIGKILL and run `stage4_largest.py checkpoint` from the client again to compare hashes.

`stage4_quarter.py --kit <simulator-folder> --product <stage-4-folder>` compares the planner against the starting policy independently of the product planner.
