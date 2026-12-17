# Stage 1 light probe results

Revision `1e686ba0c7b54f0370cb51d40eff96821c9b9108`. Sealed exam `dc74fd6`.
The exact image built with cached dependencies and no build network. It reached
health with container networking disabled. The encoded deployment ID
`ops%3Ablue%2E1` resolved to `ops:blue.1`.

- Section 4 says, "An invalid body is `422 validation_failed` and changes nothing."
  Submit a reset with one deployment whose `team_id` is an empty array. The server
  closed the connection without a response. The previous deployment remained readable.
- Section 13 says, "An import of a document the service did not produce is
  `422 validation_failed` and changes nothing." Export a deployment with a recorded
  package, replace the export's `scans` array with `[]`, then import it. The server
  returned 204. The deployment's package list became empty.
- Section 13 says, "`GET /_test/export` returns a JSON document". On a fresh
  container, call it immediately after the first healthy response. The server
  closed the connection. Export after reset returned 200.
- Input observations: `limit=0000001` and the four-character Latin-1 request key
  `caf\u00e9` each returned 422.

## DESIGN

Only the HTTP API is required. The revision has no screen to review.

The lead gated timed, mixed-load and restart checks on the examiner's completion
report. The quarter comparison and exam mutation score remain unmeasured. This
note records the light probes and does not issue a stage verdict.

