# Stage 4 migration recheck

Product revision ba87366d2b9cd7a669753fa819d6528c01e3c0a8. This branch contains independent probes.

Run stage4_legacy.py in a separate container sharing the offline Stage 4 service network. The probe expects Stage 4 on port 8080 and the frozen Stage 1, 2 and 3 apps on ports 8081, 8082 and 8083. The apps match c7b1a6f, 31c85fb and 60f49f9. Mount this folder at /probe and invoke python -B -u /probe/stage4_legacy.py.

Direct imports from all three stages preserve the opening and deadline when a day-5 scan removes only an unrelated sidecar. The variants with three deployments, an exposure already closed, and a Stage 4 export and re-import also pass.

The same migration fails if the Stage 1 or 2 export is first imported into Stage 3 and re-exported. Both the live and historical views in Stage 4 change the opening day from 1 to 3 and fix-by from 8 to 10 after the late scan, even though the vulnerable library ran continuously. The final two cases in the script reproduce both paths.

For timings, run stage4_largest.py run --profile interrupted from the separate container with the supplied simulator mounted at /kit. Run stage4_largest.py checkpoint --profile interrupted after restarting the service to compare the history hash. For plan quality, use stage4_quarter.py with the simulator and product folder as --kit and --product.