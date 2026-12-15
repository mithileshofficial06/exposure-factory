# Exposure service — stage 1

Build and start (port 8080 here; any port works through `PORT`):

    docker build -t exposure-s1 . && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s1

State lives in `/data` (an append-only journal fsync'd before each response); keep that
directory across container restarts. Standard library only, so the image needs no network at run time.

Tests: `python -m unittest discover -s tests -t .`

## Choices where the job leaves room
- `POST /tokens` body: `token`, `day`, `team_id` (required for a team token, optional for the feed or
  scanner, where an unknown one is `404`; the answer's `team_id` is then `null` if absent), plus at most one of `role` (`"team"`, `"feed"`,
  `"scanner"`), `feed: true`, `scanner: true`. No selector replaces the team's token. Two selectors,
  a false selector, or any other field is `422`.
- Plan selection: per (deployment, package) it picks the newer release that closes the most
  projected weight (looking 21 days ahead: overdue x5, exploited x10, likelihood-weighted chance of
  exploit, and exposures the target itself would open), then fills slots best first. Rules 3 and 4
  hold exactly.
- Unknown paths are `404 not_found`, wrong methods `405`.
