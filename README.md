# Exposure Factory

Entry for **Starfield x BAND: Dark Factory** (December 2026), track **exposure**.

- Team: Mithilesh K S and Nixon Immanuel Motha
- Factory: five coding-agent seats in one Band Desktop room (Lead, Builder, Examiner, Breaker, Analyst) on three harnesses: Claude Code, Codex and OpenCode
- Result: all four stages built and closed in one run, with no code written by hand. Each stage folder ends its isolated check with "claimed stage: N"

## How to read this repository

| Path | What it is |
|---|---|
| [FACTORY.md](FACTORY.md) | How the factory works, how to set it up, measured time and cost, how it catches bad work, and every human action during the run |
| [mandates/](mandates/) | One instruction file per seat, exactly as the seats ran them |
| [factory/](factory/) | Scripts that create the seats, send the job and run the checks, plus small wrappers that start Claude Code and OpenCode without the owner's personal setup |
| [room.json](room.json) | The whole Band room, downloaded unchanged (Download, Full transcript) |
| [usage.json](usage.json) | Tokens per model for the Claude Code and Codex seats, from `python -m harness usage` |
| [stage-1/](stage-1/) to [stage-4/](stage-4/) | The service at the end of each stage. Each folder builds and runs on its own; see its `RUN.md` |
| [exam/](exam/) | The Examiner's sealed exam (189 tests at stage 4), written from the spec before the build, merged at the end |
| [breaker/](breaker/) | The Breaker's probes and its written verdicts |
| [LESSONS.md](LESSONS.md) | Lessons the Lead recorded during the run and passed on in later handoffs |

The git history is the seats' own work, pushed unchanged. Each seat committed under its own name (builder, examiner, breaker, lead). The only commits made by a person are the last ones, which add and update these submission files.

## Stage results

| Stage | Final revision | Examiner tests | Repair rounds | Plan loss below the starting policy |
|---|---|---|---|---|
| 1 | `c7b1a6f` | 85 | 3 | 46-52% |
| 2 | `31c85fb` | 139 | 2 | 60.1% |
| 3 | `60f49f9` | 159 | 4 | 65.5-78.3% |
| 4 | `a255e00` | 189 | 5 | 60.5-73.8% |

Plan loss is the Breaker's own rerun of the stage's quality simulator, compared with the starting policy the spec describes. Where there are several figures, they are for the simulator's different profiles.

## Run the final service

```sh
cd stage-4
docker build -t exposure-s4 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s4
```

The dashboard is at `http://localhost:8080/dashboard`. The service uses only the Python standard library and needs no network while running.
