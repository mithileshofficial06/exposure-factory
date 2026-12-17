# Stage 4 review of 783c58e

**REJECT** `783c58e4aa22da1356ae80f5bc3034d2a7047da8`. The examiner reported 180 passing tests on `e2ca832`.

Stage 4 says “An exposure of a deployment to an advisory runs from the moment rule 2 starts to hold until the moment it stops” and “the quarter continues from where the export left it.” In a genuine Stage 1 or 2 service, scan the vulnerable library on day 1 and add an unrelated sidecar on day 3. Import the day-5 backup into Stage 4. Advance to day 6 and submit a day-5 scan that removes only the sidecar. Both the live and day-5 views wrongly move the opening from day 1 to day 3 and the fix-by from day 8 to day 10. The library remained vulnerable throughout. `stage4_legacy.py` reproduces the defect. The same sequence with a genuine Stage 3 backup preserves the opening and deadline.

The frozen product folders used for the three legacy exports match `c7b1a6f`, `31c85fb`, and `60f49f9` respectively. The exam detected all three injected faults on copies of the Stage 4 product.

The separate-container interrupted quarter ran 180 days on seed 43 with 300 deployments, 20 teams, 100 packages and 600 advisories. All 21,609 simulation and audit requests met their deadlines. The slowest plan took 0.400 s. The first export started 0.002 ms after the final plan response. It took 0.667 s to receive 42,535,767 bytes. Three warm exports took 0.165, 0.126 and 0.154 s. The import took 4.091 s and returned 204. The audited historical and `known` checkpoint matched after transfer and SIGKILL. The quarter's loss was 322,326,108.

The independent small cases passed for all 12 write kinds establishing a `known` cutoff, same-day range changes reopening an exposure, the 14-day scan boundary, exploitation learned late, severity-sensitive deadlines, acceptance and expiry, and withdrawal.

## Plan quality

These 90-day runs use seed 43 for both the product and the independent starting policy. The standard result is close to the builder's reported 61% reduction.

| Profile | Product loss | Starting-policy loss | Reduction |
| --- | ---: | ---: | ---: |
| Standard | 88,549,664 | 224,784,931 | 60.61% |
| Shared | 92,560,255 | 342,191,581 | 72.95% |
| Staggered | 88,075,608 | 334,558,764 | 73.67% |
| Interrupted | 112,196,501 | 363,930,791 | 69.17% |

## DESIGN

Chromium passed at 1280 and 390 px. Long values wrap without horizontal scrolling. The ledger's local IBM Plex Mono loaded, keyboard focus was visible, and idle, loading, refusal, empty and filter states worked. No purple, gradients, rounded corners, emoji, repeated cards or stock font substitution appeared.
