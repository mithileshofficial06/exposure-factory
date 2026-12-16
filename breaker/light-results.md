# Stage 3 fourth repair light checks

Exact revision 60f49f90335001192fc5ec314a4718fefa091b72 started offline.
The bundle examples and larger equivalent-release cases passed. The
independent exhaustive oracle passed 96 small plans. The large historical
day queries and the normal history checkpoint matched. A warmed export
followed by an acknowledged write returned the new write on export.

The largest-quarter driver requests export immediately after receiving the
final plan response, before decoding it, performing audit reads or pausing.
It checks that the export contains the final plan. The cache probe can
overlap reads with writes around the background warmer's idle interval.
