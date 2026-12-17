# Stage 1 recheck light results

Revision `910111c6cb02004f1aba6069a73ab6b2a047e29b` built and started with the
network disabled. Fresh export returned 200. The wrong-type reset and backup
with its scan records removed returned 422. A valid backup restored the package
list and the invalid import left it intact.

Rule 4 regression: Release lib 1.0.0 and 2.0.0. Publish one severity-zero
advisory fixed at 2.0.0. Scan 1.0.0 into an eligible deployment and request one
slot. The plan returned 201 with an empty upgrades list. Upgrade to 2.0.0 would
close the open exposure. Run `breaker/recheck_rule4.py` against the HTTP service
to reproduce.

The examiner completion notice gates timed traffic and hard restart. This
working note records light checks. The final recheck requires the gated probes.
