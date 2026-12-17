# Stage 2 independent verdict

**REJECT** revision `978fcc2dff4e708fe82f45e6995f600d56cc8fc2`.

## Blocking dashboard findings

1. "Before dashboard-open succeeds, no summary-* or exposure-* element is
   visible." Enter a valid ops token on a fresh dashboard, then press Refresh
   before using Open ledger. Summary and exposure rows appeared. This is
   reproducible at 1280 px and 390 px.
2. "The five fields of GET /summary, each as a plain decimal integer."
   Submit a valid release with day 9007199254740993. GET /summary reports that
   exact integer, but the dashboard reports 9007199254740992. The browser
   reads the JSON day as a JavaScript Number and rounds at this magnitude.

Run the live Chromium reproduction as follows, with Playwright installed:

```powershell
python breaker/stage2_browser.py stage-2 breaker-shots
```

## DESIGN

The page reads as a purpose-built exposure ledger. The desktop headers and
status labels scan well, and the phone view stacks the summary and row fields.
Idle, loading, refused and empty states were visible on demand. Keyboard users
can tab to the token field, submit with Enter, and select an ecosystem.
IBM Plex Mono is packaged and loaded from the service. There were no purple
accents, gradients, rounded cards, emoji or external font dependencies.

A valid 64-character package and 64-character Wren version push the state
and version off-screen. The document grew to 1182 px at 390 px and 1535 px
at 1280 px. Loading has visible text and no live announcement.

## Independent verification

- A genuine Stage 1 export from `c7b1a6f` imported successfully. Stage 1's
  completed success and refusal, plan replay, and summary matched.
- Version ordering and aliases, yank handling, shared slots, and both ends of
  the freeze interval passed the focused API checks.
- All 150 calls in the Stage 2 mixed workload returned expected statuses
  within one second. The service ran offline, limited to 2 vCPU and 3 GiB,
  with a separate client sharing its network namespace. The peak was 0.527 s.
  Setup was 20 teams, 300 deployments, 3,000 Wren releases and 600 advisories
  with 90,000 open exposures in the mixed case.
- Two forced restarts and a valid backup transfer preserved checked summary,
  deployment and plan replay. Full export took 0.574 s and import took 0.804 s.
- The 90-day comparison used the kit's world model and an independent starting
  policy implementation with the same inputs for both planners. The planner
  reduced overall loss by 60.09%, close to the builder's reported 60%.

| Seed | Revision loss | Starting policy loss | Reduction |
| --- | ---: | ---: | ---: |
| 17 | 14,907,364 | 44,333,030 | 66.37% |
| 43 | 21,717,005 | 52,234,324 | 58.42% |
| 71 | 22,347,938 | 51,205,603 | 56.36% |
| Total | 58,972,307 | 147,772,957 | 60.09% |

```powershell
python breaker/stage2_quarter.py --product stage-2 --kit <kit-test-directory>
```

## Exam measurement

Exam `abfe391586b68e3888798efa8de302370fa237ea` caught all three independent
mutations. Each mutant used a fresh copy and the exam stopped at the first
assertion failure.

- Reverse the order of numeric and alphanumeric Wren identifiers.
  `test_version_order[wren]` failed.
- End a deployment's freeze one day early.
  `test_freeze_blocks_plans_on_frozen_days` failed.
- Ignore valid ecosystem filters.
  `test_exposures_ecosystem_filter` failed.
