# Stage 2 light findings

Revision: 978fcc2dff4e708fe82f45e6995f600d56cc8fc2.

- "Before dashboard-open succeeds, no summary-* or exposure-* element is
  visible." Enter the valid operations token and click Refresh without ever
  clicking Open ledger. The summary and exposure row became visible at
  both 1280 and 390 pixels.
- The dashboard summary must show the five fields of GET /summary "each as a
  plain decimal integer". Publish a release on day 9007199254740993 and open
  the fleet. The API returned 9007199254740993. The dashboard displayed
  9007199254740992 at both widths.
- Genuine Stage 1 c7b1a6f export imported successfully into Stage 2.
  Historical 201 and 409 bodies, the plan replay, plain ecosystem view,
  and fleet summary matched. The ecosystem comparison and alias case,
  yanked scan, inclusive freeze interval and shared slot all passed.

## DESIGN

The paper-colored ledger feels specific to exposure triage. The desktop view
aligns the columns, the phone version stacks summary and row fields, and the
state styles distinguish exploited, overdue and open entries. Keywords and
identifiers are legible with the bundled IBM Plex Mono. I verified that its
font loaded locally. The page showed idle, loading, refused and empty states
at both widths. Tab reached the token, Enter submitted it, and keyboard
selection changed the ecosystem. The focus outline was visible. Loading has
no live announcement in the markup.

A valid 64-character package and 64-character Wren version overflow the
viewport. At 390 px the document width was 1182 px. At 1280 px it was 1535 px.
On the phone the version and state are off-screen. Ledger rows repeat as
expected for a list. There are no purple accents, gradients, rounded cards,
emoji or external/stock font dependencies in the rendered view.

The timed and restart review awaits the examiner completion notice.
