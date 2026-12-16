# Stage 3 light results

Reviewed revision 533e4ff199c00e3141e7abbefa85e25564c811a8 in an offline container.

- "A plan's upgrades take fewer than slots slots only when no set of upgrades
  of one deployment, which rule 3 allows to be added to the plan together,
  would close an open exposure." One plain deployment runs a library and six
  clients. Seed the releases from larger_bundle in stage3_light.py and give it
  seven slots. The plan is empty. The library at 1.1.0 and all six clients at
  2.0.0 use seven slots, satisfy every relevant requirement, and close the
  open library exposure. The dependency search is capped at 20,000 nodes.
- "GET /exposures and GET /summary accept an as_of query parameter: a day, an
  integer from 0 to the highest accepted day." Accept a release at day 10^31.
  GET /summary shows that exact day. GET /summary?as_of=<that same day> returns
  422 validation_failed. The route caps the query at 31 digits.
- The job example passed independent enumeration. Two slots gave an empty plan
  and no valid closing set fits. Three slots gave lib at 1.1.0 and both clients
  at 2.0.0.
- Historical reads matched six hand-calculated checkpoints, including a cycle
  reached by a root with an unsatisfied requirement and the same cycle after
  the root was removed. Exposure age, exploit flag, risk and last scan matched
  the written history. Checkpoint digest:
  7bf892ad0b00aaa7e5b2d06688f416b57331e47f011a9632a541d944ae7e086c.

## DESIGN

The dashboard reads as an exposure ledger. In live Chromium at 1280 and 390
pixels, valid long rows wrapped without cut-off. IBM Plex Mono loaded from
the service. Tab, Enter, filter selection, idle, loading, refused and empty
states, exact day rendering, and in-flight filter changes passed. No purple,
gradients, rounded corners, emoji or stock-font substitutions were visible.

Largest-quarter latency, history recovery, plan quality and exam mutations
await examiner completion.
