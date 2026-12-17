# Stage 2 second repair light checks

Exact revision 31c85fba7fde4d2dd1337ed53b8deefda18a85ea. Latest exam 9ae12ca.
The image started offline and served the dashboard over loopback.

At 1280 and 390 px, choosing Crane while the first Open response was pending
resulted in a new Crane request. The only seeded exposure was Wren, so the
empty state appeared and the Wren row stayed hidden. In a separate Refresh
test, an intentionally delayed Wren response arrived after Crane rendered
and left the Crane empty state in place.

Previously repaired behaviors passed: Refresh stayed disabled before Open,
a subsequent refused Open hid the fleet, Refresh kept the token and filter,
and day 9007199254740993 and due 9007199254741000 showed exactly.

## DESIGN

Document width matched the 1280 px and 390 px viewports. The 64-character
package and version wrapped inside their cells. The IBM Plex Mono fonts
loaded locally, keyboard controls worked, and the visible focus outline,
idle, loading, refusal and empty states remained clear. The status region
received loading and completion text. No purple, gradients, rounded cards,
emoji or stock font substitutions appeared.

```powershell
python breaker/stage2_browser.py stage-2 breaker-shots
```
