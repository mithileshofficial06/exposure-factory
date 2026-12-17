# Stage 4 fourth-round migration recheck

Product revision c37f02040cad2cf2e5789724deb039a3eb22dccf. This branch contains independent probes.

Run stage4_legacy.py in a separate container sharing the offline Stage 4 service network. The probe expects Stage 4 on port 8080 and the frozen Stage 1, 2 and 3 apps on ports 8081, 8082 and 8083. The apps match c7b1a6f, 31c85fb and 60f49f9. Mount this folder at /probe and invoke python -B -u /probe/stage4_legacy.py.

Direct imports from all three stages preserve the opening and deadline when a day-5 scan removes only an unrelated sidecar. The variants with three deployments, an exposure already closed, and a Stage 4 export and re-import also pass.

Both previously failing closed-history routes through Stage 3 now preserve opening day 1, fix-by day 8 and risk 1,350.

The same-day reopen probe shows a wrong result. In Stage 1 or 2, scan the vulnerable library on day 1 and add a sidecar on day 5. Transfer the backup to Stage 3. On day 5, scan the patched library to close the exposure, then scan the vulnerable version again to open a new exposure. Transfer the day-7 backup to Stage 4 and round-trip it through a Stage 4 export and import. Advance to day 10 and accept a late day-7 scan that removes only the sidecar. The live and day-7 historical views should keep the new opening on day 5 and its fix-by on day 12. They report days 1 and 8, which raises day-10 risk from 270 to 1,350. The `known=7` view preserves the new opening. Reopening on day 6 passes in both cases. Run `stage4_legacy.py` without a stage filter to include these cases.

For timings, run stage4_largest.py run --profile interrupted from the separate container with the supplied simulator mounted at /kit. Run stage4_largest.py checkpoint --profile interrupted after restarting the service to compare the history hash. For plan quality, use stage4_quarter.py with the simulator and product folder as --kit and --product.
