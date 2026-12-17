"""Create the Band seats and limit what each may do in Band. Usage: python create_agents.py <workspace> [--dry-run] [--only=Name,Name]"""
import json, os, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BAND = os.path.expandvars(r"%LOCALAPPDATA%\Band\band.exe")
CODEX = next(pathlib.Path(os.path.expandvars(r"%APPDATA%\npm\node_modules\@openai")).rglob("codex.exe"))
OFF = ["apps", "plugins", "memories", "browser_use", "browser_use_external", "in_app_browser", "computer_use", "image_generation"]
# Band accepts no extra Claude Code flags, so seats start through a wrapper that skips the
# owner's personal CLAUDE.md, skills, plugins and auto-memory (see tools/claude-seat).
SEAT_EXE = ROOT / "tools" / "claude-seat" / "claude-seat.exe"
CLAUDE = ["--transport", "claude-code-cli", "--spawn-command", str(SEAT_EXE), "--runtime-model", "claude-sonnet-5-5",
          "--claude-permission-mode", "auto", "--claude-context-mode", "local_config",
          "--claude-strict-mcp-config"]
CODEX_ARGS = ["--transport", "codex-app-server", "--spawn-command", str(CODEX), "--runtime-model", "gpt-6.2-sol",
              "--runtime-approval", "never", "--runtime-sandbox", "danger-full-access",
              "--spawn-arg=app-server", "--spawn-arg=-c", "--spawn-arg=mcp_servers.node_repl.enabled=false"] + [f"--spawn-arg={a}" for f in OFF for a in ("--disable", f)]
# Open-weight seat: OpenCode with a free Zen model. ~/.config/opencode/opencode.json turns the skill
# tool off so the owner's personal skills in ~/.agents/skills are not loaded.
# Band starts OpenCode through tools/opencode-seat, which also hides ~/.agents/skills.
OPENCODE_EXE = ROOT / "tools" / "opencode-seat" / "opencode.exe"  # named opencode.exe so Band treats it as OpenCode
OPENCODE_ARGS = ["--transport", "opencode", "--spawn-command", str(OPENCODE_EXE), "--runtime-model", "opencode/deepseek-v4.1-flash-free"]
SEATS = {
    "Lead": ("Plans the work, routes it between seats and reports the outcome", CLAUDE),
    "Builder": ("Implements one scoped work item at a time and commits it", CLAUDE),
    "Examiner": ("Writes a sealed exam from the job before the build starts, then grades each revision", CLAUDE),
    "Breaker": ("Reviews revisions that passed the exam, measures how well the exam detects bugs, accepts or rejects", CODEX_ARGS),
    "Analyst": ("Checks the lead's requirement list against the job before building starts", OPENCODE_ARGS),
}
NO_ACCESS = ["send_as_owner", "create_hosted_agents", "manage_agent_runtimes", "manage_teams", "manage_chat_people",
             "create_chats", "manage_folders", "delete_folders", "integrations", "provider_programs", "routines", "contacts"]
workspace, dry = str(pathlib.Path(sys.argv[1]).resolve()), "--dry-run" in sys.argv
only = next((a[7:].split(",") for a in sys.argv if a.startswith("--only=")), list(SEATS))
for name, (about, runtime) in SEATS.items():
    if name not in only:
        continue
    # Band allows one identity per session; seats sharing a folder need their own.
    session = f"{pathlib.Path(workspace).name}-{name.lower()}"
    cmd = [BAND, "agent", "create", "--json", "--session", session, "--name", name, "--description", about, "--cwd", workspace,
           "--runtime-effort", "high" if runtime is OPENCODE_ARGS else "medium", *runtime]
    cmd += ["--dry-run"] if dry else ["--instructions-file", str(ROOT / "mandates" / f"{name.lower()}.md"),
            "--git-author-name", name, "--git-author-email", f"{name.lower()}@example.test"]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=240)
    print(f"== {name}: exit {p.returncode}")
    try:
        d = json.loads(p.stdout)
        print(json.dumps({k: d.get(k) for k in ("ok", "created")}), (d.get("probe") or {}).get("message", "")[:300])
    except ValueError:
        print(p.stdout[:800])
    if p.returncode:
        print(p.stderr[-800:])
        sys.exit(1)
    if not dry:
        off = NO_ACCESS + ([] if name == "Lead" else ["manage_chat_agents"])
        a = subprocess.run([BAND, "agent", "access", "set", "--session", session, "--chats", "own",
                            *[x for g in off for x in ("--grant", f"{g}=off")]], capture_output=True, text=True, encoding="utf-8")
        print("access limits:", "set" if a.returncode == 0 else a.stderr[-400:])
        if a.returncode: sys.exit(1)
