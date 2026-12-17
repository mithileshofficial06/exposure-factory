// opencode-seat starts OpenCode for a Band seat without the owner's personal setup.
//
// Band starts this program instead of OpenCode (agent create --spawn-command) and passes
// its arguments through unchanged. It sets switches that stop OpenCode from loading the
// owner's skills (~/.agents/skills, ~/.claude/skills), Claude Code files and updates.
// OpenCode runs inside a job object, so it stops when Band stops this program.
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
		fmt.Fprintln(os.Stderr, "opencode-seat:", err)
		os.Exit(1)
	}
	_ = exe
	oc := os.Getenv("OPENCODE_SEAT_EXE")
	if oc == "" {
		oc = filepath.Join(os.Getenv("APPDATA"), "npm", "node_modules", "opencode-ai",
			"node_modules", "opencode-windows-x64", "bin", "opencode.exe")
	}
	for _, k := range []string{"OPENCODE_DISABLE_EXTERNAL_SKILLS", "OPENCODE_DISABLE_CLAUDE_CODE",
		"OPENCODE_DISABLE_CLAUDE_CODE_PROMPT", "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS", "OPENCODE_DISABLE_AUTOUPDATE"} {
		os.Setenv(k, "1")
	}
	args := os.Args[1:]

	killWithParent() // children inherit the job
	cmd := exec.Command(oc, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "opencode-seat:", err)
		os.Exit(1)
	}
}
