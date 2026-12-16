# Lessons
- Stage 1: clients that open a fresh connection per request showed latency stalls the keep-alive client did not; test both and run the limit's full flood (3,000 releases at 50 in flight) before handing over.
- Stage 1: a planner that drops zero-value candidates breaks rule 4 (fewer than `slots` only when nothing closes an exposure); zero-value upgrades must still fill slots.
- Stage 1: every endpoint must return 422, never drop the connection, on wrong-typed input (lists, objects) - fuzz all bodies, including /_test/reset and /_test/import.
- Stage 1: export/import must reject altered documents (integrity check plus cross-section consistency), and export must work on a fresh container.
- Exam and breaker runs share one machine: heavy checks go one seat at a time, or timing results are noise.
- Stage 2: UI state must follow the selector when async loads finish (drop stale responses, re-request on change); buttons must be inert until a successful open; big integers in the browser must be read as text, not JS numbers; long values must wrap at 390 and 1280 px.
- Stage 3: search problems (rule 4 bundles) need a structured solver from the start, tested on constrained shapes (shared helper, 20-30 clients, 100+ releases), not subset enumeration with a node cap; large exports (50 MB) must be fast cold, not only warm; integers of any size must stay exact in query parameters too; time-limited searches cost plan quality, so order by value first.
