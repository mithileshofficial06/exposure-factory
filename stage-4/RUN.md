# Exposure service - stage 4

Build and start (port 8080 here; any port works through `PORT`):

    docker build -t exposure-s4 . && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s4

State lives in `/data` (an append-only journal fsync'd before each response); keep that
directory across container restarts. Standard library only, so the image needs no network at run time.
The dashboard is at `/dashboard` (no token to load it; it asks for the ops token). Its typeface,
IBM Plex Mono (SIL Open Font License, `app/static/OFL.txt`), is served by the service itself.

Tests: `python -m unittest discover -s tests -t .` (the browser tests need Playwright and skip without it).

## Choices where the job leaves room
- `POST /tokens` body: `token`, `day`, `team_id` (required for a team token, optional for the feed or
  scanner, where an unknown one is `404`; the answer's `team_id` is then `null` if absent), plus at most
  one of `role` (`"team"`, `"feed"`, `"scanner"`), `feed: true`, `scanner: true`. No selector replaces the
  team's token. Two selectors, a false selector, or any other field is `422`.
- Versions are compared by a canonical key per ecosystem; the original text is stored and echoed.
- Requirements: a requirement is an edge for `via` whether or not it holds. An upgrade set that would
  break a requirement of an upgraded package, or any requirement on one (a required package that is
  not run never holds), is not allowed.
- Reading the past: `as_of` is `0` or a number without leading zeros, from the first readable day to the
  highest accepted day (anything else is `422`, checked after `limit` and `after`). The first readable day is
  0, or the day of an imported stage-1/stage-2 document, which has no earlier history. The state of
  the end of a day is rebuilt from per-deployment logs of scans and changes and from the open and
  close days of every exposure; all of it is journalled, exported and imported.
- Plan selection: alternatives are sets of upgrades of one deployment that close an exposure and that
  rule 3 allows (a search that mends each broken requirement by moving the required package into its
  range or the requiring package to a newer release). They are taken best first by weight removed per slot,
  projected 21 days ahead (overdue x5, exploited x10), dividing the price of a slot other deployments could share.
  Slots left over are filled by an exhaustive search for any further set that fits (rule 4), least harmful first.
  Yanked releases and frozen deployments are never used.
- Freezes: an unknown deployment (or another team's) is `404` after the stale-day check, like an
  unknown team for `POST /tokens`.
- Revisions and late scans: every derived fact (an exposure's stretch of days) is kept with the number of the
  accepted request that made it true and the one that ended it, so a late scan rewrites history by replacing
  the facts of one deployment, and `known` is a cut of that numbering (the first accepted request with a day
  after `known`) found by bisection, never a replay. `fix_by` is `opened_day` plus the window of the severity the
  advisory had on the day read (as known at the cut). An accepted exposure stays listed and counted open but
  is not overdue and weighs nothing; an acceptance covers any exposure of its deployment and advisory.
- A scan may be dated up to 14 days before the highest accepted day (after an import, not before the day of the
  document); every other request must not be dated before the highest accepted day. `known` is a day from
  `as_of` (and from the imported document's day) to the highest accepted day, checked after `as_of`.
- Checks after the repeated key and `stale_time`: `withdrawn`, `already_exploited`, `before_publication`
  (in that order) for a flag; `not_found` then `not_exposed` for an acceptance.
- `POST /_test/import` takes stage-1, stage-2 and stage-3 exports (their own seals are verified) and stage-4 exports.
- Unknown paths are `404 not_found`, wrong methods `405`.
- The server turns the cyclic garbage collector's oldest generation off after start-up: the state is large and
  a full collection would stall a request; requests leave no long-lived cycles.
