// claude-seat starts Claude Code for a Band seat without the owner's personal setup.
//
// Band owns the Claude Code command line and accepts no extra flags, so Band is pointed
// at this program instead (agent create --spawn-command). It adds two flags and passes
// everything Band sends through unchanged:
//
//	--setting-sources project,local   skip user-level settings, CLAUDE.md, skills and plugins
//	--settings <seat-settings.json>   turn auto-memory off
//
// It also turns on unattended retry mode (see main).
//
// The login is not a setting, so the seat still uses the owner's Claude subscription.
// Claude Code runs inside a job object, so it stops when Band stops this program.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	createJobObject          = kernel32.NewProc("CreateJobObjectW")
	setInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	assignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
)

const jobObjectExtendedLimitInformation = 9
const jobObjectLimitKillOnJobClose = 0x2000

type ioCounters struct{ R, W, O, RB, WB, OB uint64 }
type basicLimit struct {
	PerProcessUserTimeLimit, PerJobUserTimeLimit int64
	LimitFlags                                   uint32
	MinimumWorkingSetSize, MaximumWorkingSetSize uintptr
	ActiveProcessLimit                           uint32
	Affinity                                     uintptr
	PriorityClass, SchedulingClass               uint32
}
type extendedLimit struct {
	Basic                                                                         basicLimit
	IO                                                                            ioCounters
	ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed uintptr
}

// killWithParent puts this process in a job that kills every member when the last
// handle closes, which happens when this process exits for any reason.
func killWithParent() {
	job, _, _ := createJobObject.Call(0, 0)
	if job == 0 {
		return
	}
	info := extendedLimit{}
	info.Basic.LimitFlags = jobObjectLimitKillOnJobClose
	setInformationJobObject.Call(job, jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	self, _ := syscall.GetCurrentProcess()
	assignProcessToJobObject.Call(job, uintptr(self))
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "claude-seat:", err)
		os.Exit(1)
	}
	dir := filepath.Dir(exe)
	claude := os.Getenv("CLAUDE_SEAT_EXE")
	if claude == "" {
		home, _ := os.UserHomeDir()
		claude = filepath.Join(home, ".local", "bin", "claude.exe")
	}
	args := append([]string{"--setting-sources", "project,local",
		"--settings", filepath.Join(dir, "seat-settings.json")}, os.Args[1:]...)

	// Unattended retry mode: keep retrying through network outages, and wait out a usage
	// limit (up to 36 hours) instead of ending the turn, so no human message is needed.
	for k, v := range map[string]string{
		"CLAUDE_CODE_RETRY_WATCHDOG":                         "1",
		"CLAUDE_CODE_RETRY_WATCHDOG_MAX_USAGE_LIMIT_WAIT_MS": "129600000",
		"CLAUDE_CODE_RETRY_WATCHDOG_USAGE_LIMIT_RECHECK_MS":  "600000",
		"CLAUDE_ENABLE_STREAM_WATCHDOG":                      "1",
	} {
		if os.Getenv(k) == "" {
			os.Setenv(k, v)
		}
	}

	killWithParent() // children inherit the job
	cmd := exec.Command(claude, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "claude-seat:", err)
		os.Exit(1)
	}
}
