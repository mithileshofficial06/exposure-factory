# Stage 4 third-round migration recheck

Product revision 2e2a9b73a9ba248586024e4b26aed5be8eb3dce9. This branch contains independent probes.

Run stage4_legacy.py in a separate container sharing the offline Stage 4 service network. The probe expects Stage 4 on port 8080 and the frozen Stage 1, 2 and 3 apps on ports 8081, 8082 and 8083. The apps match c7b1a6f, 31c85fb and 60f49f9. Mount this folder at /probe and invoke python -B -u /probe/stage4_legacy.py.

Direct imports from all three stages preserve the opening and deadline when a day-5 scan removes only an unrelated sidecar. The variants with three deployments, an exposure already closed, and a Stage 4 export and re-import also pass.

The previously failing routes through Stage 3 now pass while the exposure is still open at export. For the new closed-exposure reproduction, scan the vulnerable library on day 1 and add an unrelated sidecar on day 3. Import the day-5 Stage 1 or 2 backup into Stage 3. Scan the patched library on day 12 with the sidecar still installed and export into Stage 4. Advance to day 13, then accept a late day-12 scan removing only the sidecar. Before the late scan, the day-9 read correctly reports opened day 1, deadline 8 and risk 1,350. Afterwards the same read reports opened day 3, deadline 10 and risk 270. The `known=12` view retains the original values and the exposure stays closed in the current view. Run `stage4_legacy.py` without a stage filter to include these cases.

For timings, run stage4_largest.py run --profile interrupted from the separate container with the supplied simulator mounted at /kit. Run stage4_largest.py checkpoint --profile interrupted after restarting the service to compare the history hash. For plan quality, use stage4_quarter.py with the simulator and product folder as --kit and --product.
