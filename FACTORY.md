# Factory

## 1. What it is

Five coding-agent seats in one Band Desktop room turn a written job into working, reviewed software. A person sends one message, the job, and the seats do the rest: they plan, build, test and review in the room until every stage is closed. Two reviewers work independently, and a stage closes only when both accept the same revision. One reviewer writes a sealed exam from the job before any code exists. The other runs on a different model family, tries to break the product, and measures how good the exam is.

Nothing in the mandates names this track. To point the factory at a different problem, change the job message and nothing else.

## 2. Seats

| Seat | Harness | Model | Effort | Owns | Never |
|---|---|---|---|---|---|
| Lead | Claude Code | claude-sonnet-5-5 | medium | The plan, the numbered requirement list, every handoff, closing stages, the final report | Writes product code |
| Builder | Claude Code | claude-sonnet-5-5 | medium | All product code, its own tests, its measurements | Opens the exam or a reviewer's branch, rewrites history |
| Examiner | Claude Code | claude-sonnet-5-5 | medium | A sealed exam written from the job alone, and grading each revision against it | Writes or fixes product code, shows test details in the room |
| Breaker | Codex | gpt-6.2-sol | medium | Attacking each revision from outside, measuring the exam with planted bugs, computing the quality measure itself, the final verdict | Fixes code, rejects without quoting the broken sentence |
| Analyst | OpenCode | opencode/deepseek-v4.1-flash-free | high | Checking the Lead's requirement list against the job before building starts | Writes code or tests |

The Analyst runs an open-weight model, DeepSeek V4.1 Flash, through OpenCode Zen on its free tier, hosted by the provider and not on this machine.

The full rules for each seat are in [mandates/](mandates/), each under 700 words.

## 3. How to set it up on another machine

Requirements: Windows with Band Desktop; Claude Code, Codex and OpenCode installed and signed in; Docker; Go, to build the two wrappers; and the event kit cloned beside the control folder as `reference/starfield-buildathon-2026`.

1. **Build the seat wrappers.** In `factory/claude-seat` and `factory/opencode-seat`, run `go build`. Band passes no extra flags to a harness, so each seat starts through a wrapper:
   - `claude-seat` starts Claude Code with `--setting-sources project,local` and with auto-memory off, so the owner's personal CLAUDE.md, skills, plugins and memory never reach a seat. Under the rules, that text would count as extra mandate text. It also turns on Claude Code's unattended retry mode, so a seat waits out a network drop or a usage limit instead of ending its turn.
   - `opencode-seat` does the same for OpenCode, through its documented environment switches.

   Both run the harness inside a Windows job object, so it stops when Band stops the seat.
2. **Create the seats.** Run `python factory/create_agents.py <result repo>`. It creates the five Band agents, each with its mandate, harness and model, and with its git author name set to the seat's name. It also turns off Band permissions the seats do not need: only the Lead may add agents to a room, and no seat may send as the owner, create rooms or contact anyone. Codex runs with memories, plugins and browser tools off.
3. **Prepare the room.** Create an empty result repository (`git init`), make a room in Band Desktop, and add the Lead.
4. **Send the job.** Run `python factory/dispatch_run.py <result repo> --track <track>` and read the message it prints. Add `--send <room id> <lead id>` to post it. That message is the only human input.
5. **Run the checks.** The seats run `factory/check.ps1`, which runs the kit's `harness run` inside WSL Ubuntu.

## 4. The job that was dispatched

Sent at **15 Dec 2026, 18:48:21 IST**, as the first message in [room.json](room.json). It names:
- the result repository, and the folder per stage (each copied forward from the last);
- the spec files, which only the Lead opens, one stage at a time;
- the supplied check command, and that isolated mode is the final check;
- the quality simulator for each stage;
- a target of about two hours per stage, run in parallel where possible;
- the limits: work only inside the result repository, do not edit the kit or the mandates, do not push or contact anyone;
- the ending: when everything is finished or blocked, post one message that begins FINAL REPORT.

The template is [factory/dispatch_run.py](factory/dispatch_run.py).

## 5. How work moves

For each stage:

1. The Lead reads the spec and commits a numbered requirement list. Each entry quotes the sentence it comes from.
2. At the same moment:
   - the Examiner gets the original spec and starts the sealed exam;
   - the Analyst gets the spec and the list, to look for missing or misread requirements;
   - the Builder gets the spec, the list and the lessons so far, after at most a five-minute wait for the Analyst.
3. The Builder commits a revision and hands over measured numbers. The Lead sends it to the Examiner and the Breaker together.
4. The Examiner grades from a clean copy. Meanwhile the Breaker reads the code and tries single requests. Heavy, timed checks take turns, because both reviewers share one machine.
5. The Lead merges both verdicts into one repair list for the Builder. A stage closes only when the Examiner passes and the Breaker accepts the same revision, and the supplied isolated check reads "claimed stage: N".
6. When the job defines a quality measure, the Builder gets one 30-minute improvement pass. Its result is kept only if both reviewers confirm it is better and still correct.
7. The next stage starts from a copy of the closed folder. A closed folder is never touched again.

Seats talk only by `@handle` in the room. The exam lives on its own branch, which the Builder never opens. The Builder hears only what failed, never the test itself. At the end, the Lead merges the exam and Breaker branches into `exam/` and `breaker/` without touching the product.

## 6. Design choices and what they cost

| Choice | Why | Cost |
|---|---|---|
| Sealed exam written before the build | Tests from the spec, not from the code, catch misreadings the Builder shares with its own tests | The exam can be wrong too. The Builder may dispute a failure by quoting the spec, and the Examiner must re-read it. |
| A second reviewer on a different model family (Codex) | Two Claude seats tend to share the same blind spots. The Breaker found many of the bugs the supplied checks missed, including every stage-4 data-loss case. | OpenAI's cyber filter ended the Breaker's turn twice, and its ChatGPT Plus usage limit once (see section 10) |
| The Breaker plants three bugs per stage and runs the exam on each | Measures the exam instead of trusting it | Three extra exam runs per stage, on the Breaker's time |
| Repair limits: after two rounds, only a wrong result, lost data, a security hole or a missed limit keeps a stage open; after four rounds, close on the best passing revision | Stops endless polishing | Stage 4 still needed five rounds, because each one found a real data-loss case |
| Build starts before the exam is finished, and reviews overlap | Saves wall-clock time | Timed checks must take turns, or they measure each other's load |
| The Analyst on a free open-weight model | Adds a third model family at no cost | It did not post in this run (see section 9) |
| Every seat on medium effort except the Analyst | Fits the run into subscription limits | Usage limits still paused the run (see section 7) |

## 7. Measured results

**Stages:** all four were closed in one run, by one room, from an empty repository.

| Stage | Open to close (IST) | Wall clock | Paused inside it | Examiner tests | Repair rounds |
|---|---|---|---|---|---|
| 1 | 15 Dec 18:48 to 21:49 | 3 h 01 | About 1 h: Claude usage limit, 19:06 to 20:10 | 85 | 3 |
| 2 | 15 Dec 21:49 to 16 Dec 04:39 | 6 h 50 | About 5 h: Claude usage limit from 22:05, made longer by the laptop sleeping 23:13 to 02:22; the Builder's next commit is at 03:38 | 139 | 2 |
| 3 | 16 Dec 04:39 to 16:02 | 11 h 23 | About 1 h: Breaker stopped by the cyber filter, 08:22 to 09:26 | 159 | 4 |
| 4 | 16 Dec 16:02 to 17 Dec 12:20 | 20 h 18 | About 13 h: Claude and ChatGPT usage limits from 22:40, then the stopped Breaker until 11:51 | 189 | 5 |

The total from dispatch to FINAL REPORT was 41 h 32 min. About 20 h of that was paused. The last message a seat sent is at 17 Dec 14:16 IST: the Breaker's runtime reconnecting by itself, after the work had ended.

**Quality measure:** plan loss in the stage's quality simulator, compared with the starting policy the spec describes. These are the Breaker's independent reruns.
- Stage 1: 46-52% lower.
- Stage 2: 60.1% lower.
- Stage 3: 65.5% lower on the standard profile, 76.9% on shared, 78.3% on staggered.
- Stage 4: 60.5% lower on standard, 73.2% on shared, 73.8% on staggered, 68.9% on interrupted.

**Model usage:** Claude Code and Codex figures are from [usage.json](usage.json). Cost is priced at the API list prices in the kit's `harness/usage.py`. The seats actually ran on a Claude subscription and ChatGPT Plus.

| Seats | Model | Sessions | Input | Cache write | Cache read | Output | Price at list rates |
|---|---|---|---|---|---|---|---|
| Lead, Builder, Examiner | claude-sonnet-5-5 | 3 | 2,216 | 10,887,645 | 346,800,615 | 1,104,674 | $72.95 |
| Breaker | gpt-6.2-sol | 1 | 2,191,516 | 0 | 173,172,893 | 203,324 | $23.73 |
| Analyst | opencode/deepseek-v4.1-flash-free (OpenCode Zen, hosted) | 4 | 198,258 | 0 | 563,584 | 4,275 (plus 159,957 reasoning) | $0 (free tier) |

`harness usage` does not read OpenCode, so the Analyst's figures come from OpenCode's local session database, for the four sessions it ran during the run. In total the run cost about **$96.68** at list prices.

**Commits by seat:** builder 36, breaker 37, lead 20, examiner 19.

## 8. How bad work is caught

**The supplied checks passed long before the stages closed.** Everything below was found after they already passed, by the two reviewers:

- **Stage 1:**
  - requests over the 1 s limit under mixed load, with fresh connections and 50 requests in flight;
  - a wrong-typed body that dropped the connection instead of returning an error;
  - a hand-edited import that was accepted (fixed with an integrity seal and consistency checks);
  - export failing on a fresh container;
  - zero-value upgrades not filling free slots (rule 4).
- **Stage 2:**
  - the dashboard showing data before Open;
  - large integers rounded in the browser;
  - 64-character values overflowing the layout;
  - stale rows after the filter changed during a load.
- **Stage 3:**
  - a capped search returning empty plans (replaced by a constraint solver);
  - large integers rejected in query parameters;
  - export and import at their size limits;
  - a cold export over 1 s.
- **Stage 4:** history lost when a late scan rewrote the past for data imported from older exports. It was fixed across four rounds: imports from stages 1, 2 and 3; chained imports; exposures closed before the export; and closing and reopening on the same day.

**The exam is measured too.** Each stage, the Breaker put three realistic bugs into a throwaway copy and ran the exam against each one. The exam caught 3 of 3 at stage 1 (`26d9fb2`), stage 2 (`abfe391`), stage 3 (`8e1f3c3`) and stage 4 (`e2ca832`). A reviewer also withdrew its own pass whenever a later check showed it had missed something, and each miss became a new test.

**One defect from start to finish (stage 4, 16 Dec, all in the room and the git history):**
1. **20:40 to 21:04, found:** revision `783c58e` passed the supplied checks and the speed rechecks. The Breaker wrote its own probes (`62af8c7`) and imported an export from an older stage. A late scan then rebuilt the history and lost the original opening day and fix-by day of an exposure, which breaks the spec's rule that a fix-by day never changes. It recorded the failure (`f486a51`) and rejected the revision with a reproduction.
2. **21:06 to 21:10, fixed and tested:** the Examiner added the case to the exam (`be52223`), and the Builder fixed it with tests (`ba87366`).
3. **21:15 to 22:30, three more rounds:** the Breaker retested and found the same loss along routes the fix had missed:
   - a stage-1 or stage-2 export carried through a stage-3 service (`21286e1`);
   - exposures closed before the export (`1c78576`);
   - an exposure closed and reopened on the same day (`600c84e`).

   Each time, the Examiner added a test first (`ea7fb47`, `d863fe7`, `e20549d`) and the Builder fixed it (`2e2a9b7`, `c37f020`, `a255e00`).
4. **17 Dec 11:55, accepted:** the Breaker accepted `a255e00` after all five import routes passed.

## 9. What was tried and failed

- **Practice runs 1 to 6** (11 to 15 Dec, not judged) shaped these mandates:
  - A Codex Examiner and a Codex Breaker together used up the ChatGPT Plus 5-hour limit, so the Examiner moved to Claude Code.
  - A plain "checker" seat added little, so it was replaced by the Breaker, which attacks the product and measures the exam.
  - Seats picked up the owner's personal settings, which led to the two wrappers.
- **The Analyst never posted in this run.** OpenCode logged four sessions with output at the right moments, but no message reached the room. The Lead waited the five minutes its mandate allows and went on, so the requirement lists were checked only by the two reviewers.
- **A silent reviewer stopped the whole run three times.** The Lead's mandate says to resend a pending handoff "after an interruption", but it sets no time limit for a reviewer that has simply gone quiet. Each time, the run needed a human message (section 10).
- **The speed margin was thin on the build machine.** The Examiner's test client on the Windows host was too noisy to check the strict 1 s limit, so it relaxed its own full-size latency test to 3 s. The strict check rests on the Breaker's runs in a separate container.

## 10. Every human action during the run

The job message was meant to be the only input. These are all the other human actions, from the room log and the operator's notes:

| When (IST) | Action | Why |
|---|---|---|
| 15 Dec 18:48:21 | Sent the job (the dispatch) | The one intended input |
| 15 to 17 Dec, several times | Switched the laptop's Claude account | To get more usage. The room was not touched. |
| 15 Dec 23:13 to 16 Dec 02:22 | The laptop went to sleep | An operator mistake. The Builder's wait for its usage limit froze with it. |
| 16 Dec 08:28 | Restarted the Breaker's runtime (`band restart`). No room message. | OpenAI's cyber filter had ended the Breaker's turn at 08:22. The restart alone did not resume the work. |
| 16 Dec 09:25 | Room message to the Lead (text below) | The Breaker was still stopped, and the Lead was waiting for its verdict |
| 16 Dec 21:41 | The same message | The cyber filter ended the Breaker's turn again, at 21:40 |
| 17 Dec 11:51 | The same message | The Breaker's ChatGPT Plus usage limit ended its turn at 22:49. The limit reset at 01:32, but nothing restarted the turn. |

The message, the same each time, word for word:

> The run was paused by a technical fault and every seat is connected again. Nothing in the job has changed. Messages sent just before the pause may not have arrived, so establish the current state from the repository and continue to the end.

None of these actions steered the work, approved a result, gave a hint or asked for a rerun. They are still human input after the dispatch, and we report them so the Autonomy score can be judged on the full record.

## 11. Known limitations

- **The latency margin is thin on a busy host.**
  - The Builder saw single outliers near 1 s, caused by disk fsync stalls on Windows.
  - The Breaker's container runs stayed under 1 s: 21,626 requests at stage 4, with none late. Cold export took 0.51 s, and import took 4.7 s against a 10 s limit.
- **An export made right after the last write is built uncached,** which takes about 0.5 to 0.8 s.
- **The planner's first phase is time-limited** to 0.2 to 0.4 s per plan, which costs a little plan quality on the largest quarters. Rule 4 itself is exact.
- **A TCP delay fix found at stage 3 is only in stages 3 and 4,** because stages 1 and 2 were already closed.
- **The run was slow:** 41.5 h of wall clock, about 20 h of it paused for usage limits and stopped reviewers.

## 12. What was reused from before kick-off

The mandates, the seat wrappers and the scripts were written and rehearsed in practice runs, and none of them changed after 15 Dec 18:25 IST. No product code was reused: run 7 started from an empty repository, a new room and five newly created seats. Every line under `stage-1/` to `stage-4/` was written by the Builder seat in this room.
