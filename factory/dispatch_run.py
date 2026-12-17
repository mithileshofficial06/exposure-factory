"""Sends the single human message of a run: the task, by spec file, for all four stages.

Usage: python dispatch_run.py <result repo> [--track exposure] [--send <room> <lead agent id>]
Without --send it prints the message so it can be read first.
"""
import os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KIT = ROOT / "reference" / "starfield-buildathon-2026"
args = sys.argv[1:]
repo = pathlib.Path(args[0]).resolve()
track = args[args.index("--track") + 1] if "--track" in args else "exposure"
spec = KIT / "challenges" / track / "spec"
tests = KIT / "challenges" / track / "test"
check = ROOT / "tools" / "check.ps1"
python = ROOT / ".venv" / "Scripts" / "python.exe"
assert (spec / "stage-1.md").exists(), spec
assert (repo / ".git").exists(), f"{repo} is not a git repository"

# The practice track has no simulator, so the line is left out there.
simulator = (rf"The stage-N quality simulator is {tests}\world_N.py, with {tests}\held.py; read it only when stage N starts. "
             if (tests / "world_1.py").exists() else "")

MSG = rf"""You are the lead seat. Build all four stages of this job with the Builder, the Examiner, the Breaker and the Analyst. Add any of them who is not yet in this room before the first handoff.

Result repository (absolute path, shared by every seat): {repo}
Track: {track}
Specs: {spec}\stage-1.md to stage-4.md. Only you open them, and only one stage at a time: open stage N only when the stage-(N-1) folder is final, and paste that stage's complete spec into every handoff that needs it.
Folder layout in the result repository: stage-1, stage-2, stage-3, stage-4. Start stage-1 empty. Begin each later stage from a copy of the final folder before it; if the copy holds a .git directory, delete it. Each folder must build and serve on its own from its own Dockerfile, following its own RUN.md, and holds the solution to its stage, not to a later one. Do not change a stage folder once the next spec is open.

Supplied checks (run from any folder on this Windows machine; Docker runs inside WSL and the wrapper handles it):
powershell -ExecutionPolicy Bypass -File {check} -Track {track} -Repo {repo} -Stage N -Mode host
Use -Mode isolated for the final check of a stage; it has no internet, 2 vCPU and 3 GiB, the way judges run it. A stage-N folder is right when the last line reads "claimed stage: N". The suite after N is run as an overshoot check and is expected to fail. The supplied checks are only a small sample of what is graded: every graded check is written in the spec.
Run one check at a time; parallel checks overload this machine and time out.
{simulator}For your own tests and simulations: {python} (pytest, httpx, Playwright with Chromium).

Aim to close each stage within about two hours. Save wall-clock time: run independent work in parallel, such as reviewing while checks run, and do not repeat work another seat has already verified.
Limits: work only inside the result repository and temporary folders. Do not edit the supplied checks, the kit, the tools folder or the mandates. Do not push, publish or contact anyone. Stop after stage 4.
Nobody will answer questions during this run. When everything is finished or blocked, post one last message to this room that begins with FINAL REPORT."""

if "--send" in args:
    room, lead = args[args.index("--send") + 1: args.index("--send") + 3]
    p = subprocess.run([os.path.expandvars(r"%LOCALAPPDATA%\Band\band.exe"), "room", "send", room, MSG, "--mention", lead],
                       capture_output=True, text=True, encoding="utf-8")
    print(p.returncode, p.stdout[-400:], p.stderr[-400:])
else:
    print(MSG)
