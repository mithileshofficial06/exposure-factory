# Stage 2 dashboard repair verdict

**REJECT** revision `13b438495683449ab01049ea0b79a7fd1b127c45`.

The dashboard's ecosystem selector says, "Choosing one shows the matching
exposures." On a fresh dashboard seeded with one Wren exposure, submit the
correct ops token. While the loading notice is visible, choose Crane. When the
initial read finishes, the selector displays Crane but the Wren row is visible
and the empty notice is hidden. This persisted after the fleet-loaded status
at both 1280 and 390 px. The reproduction holds the first /summary response
through the keyboard filter change, then releases it. Changing the filter
after opening works.

```powershell
python breaker/stage2_browser.py stage-2 breaker-shots
```

Both prior blockers passed. Refresh is disabled before Open and shows no fleet
when activated programmatically before a successful Open. After Open,
Refresh preserves token and filter. Submitting a team token after opening
hides the fleet, shows the refusal, and disables Refresh. The day
9007199254740993 and the due date 9007199254741000 render exactly.

## DESIGN

At 1280 and 390 px, document width matched the viewport and all long-row cells
fit within their columns. The valid 64-character package and 64-character Wren
version wrap. Long decimal values wrap across lines while preserving each
digit. The packaged IBM Plex Mono loaded locally. The ledger keeps its
distinct desktop columns and stacked phone layout. The surface has no purple,
gradients, rounded cards, emoji or external font dependencies.

Tab reached the token, Enter submitted and the keyboard changed the
ecosystem. The focus outline remained visible. Idle, loading, refused and
empty states appeared when expected in normal navigation. Chromium exposed
the status region and it received both the loading and successful-load text.

The exact image started offline. This recheck covered the changed dashboard
and its affected paths. The original load and quality measurements are
recorded on breaker/stage-2 at d5ef54c.
