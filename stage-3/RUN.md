# Exposure service - stage 2

Build and start (port 8080 here; any port works through `PORT`):

    docker build -t exposure-s2 . && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s2

State lives in `/data` (an append-only journal fsync'd before each response); keep that
directory across container restarts. Standard library only, so the image needs no network at run time.
The dashboard is at `/dashboard` (no token to load it; it asks for the ops token). Its typeface,
IBM Plex Mono (SIL Open Font License, `app/static/OFL.txt`), is served by the service itself.

Tests: `python -m unittest discover -s tests -t .`

## Choices where the job leaves room
- `POST /tokens` body: `token`, `day`, `team_id` (required for a team token, optional for the feed or
  scanner, where an unknown one is `404`; the answer's `team_id` is then `null` if absent), plus at most
  one of `role` (`"team"`, `"feed"`, `"scanner"`), `feed: true`, `scanner: true`. No selector replaces the
  team's token. Two selectors, a false selector, or any other field is `422`.
- Versions are compared by a canonical key per ecosystem; the original text is stored and echoed.
- Plan selection: lazy greedy search over slot items (a plain upgrade, or one non-plain package at one
  version that any number of deployments can join). An item's value is the weight it removes minus the weight
  it opens, projected 21 days ahead (overdue x5, exploited x10). Slots left over are filled by
  whatever else closes an exposure, least harmful first (rule 4). Yanked releases and frozen
  deployments are never used.
- Freezes: an unknown deployment (or another team's) is `404` after the stale-day check, like an
  unknown team for `POST /tokens`.
- `POST /_test/import` takes stage-1 exports (their own seal is verified) and stage-2 exports.
- Unknown paths are `404 not_found`, wrong methods `405`.
