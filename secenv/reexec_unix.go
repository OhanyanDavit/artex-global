//go:build unix

package secenv

import (
	"encoding/json"
	"io"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// handoffEnv carries the number of the inherited pipe that holds the secrets
// across the re-exec.
const handoffEnv = "ARTEX_SECENV_FD"

// maxHandoff keeps the payload well inside one pipe buffer (the write happens
// before the reader exists, so it must not block).
const maxHandoff = 8 << 10

// Reexec replaces the process with a copy of itself whose environment no longer
// contains the secrets Scrub captured, handing them over through an inherited
// pipe instead.
//
// Unsetenv alone only edits the process's own copy of the environment. The
// block the kernel was given at exec time stays readable by any same-user
// process for the life of the process — `ps eww <pid>` on macOS,
// /proc/<pid>/environ on Linux — and an agent shell is such a process. Starting
// again from a clean environment is the only way to erase it.
//
// Call it right after Scrub, before anything else runs. It returns only when no
// re-exec happens: nothing was captured, this already is the re-exec'd process,
// or the hand-off could not be set up (then the process simply continues with
// the in-memory values).
func Reexec() {
	if os.Getenv(handoffEnv) != "" {
		return // already the clean copy (Scrub consumed the pipe)
	}
	mu.RLock()
	n := len(captured)
	payload, err := json.Marshal(captured)
	mu.RUnlock()
	if n == 0 || err != nil || len(payload) > maxHandoff {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		return
	}
	if _, err := w.Write(payload); err != nil {
		r.Close()
		w.Close()
		return
	}
	w.Close()
	// os.Pipe marks both ends close-on-exec; the read end has to survive it.
	if _, err := unix.FcntlInt(r.Fd(), unix.F_SETFD, 0); err != nil {
		r.Close()
		return
	}
	env := append(os.Environ(), handoffEnv+"="+strconv.Itoa(int(r.Fd())))
	// On success this never returns. On failure fall through and keep running.
	_ = syscall.Exec(exe, os.Args, env)
	r.Close()
}

// receive loads secrets handed over by Reexec, if this is the re-exec'd copy.
func receive() {
	v := os.Getenv(handoffEnv)
	if v == "" {
		return
	}
	// Leave a marker so Reexec does not loop, but drop the fd number.
	_ = os.Setenv(handoffEnv, "done")
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return
	}
	f := os.NewFile(uintptr(fd), "secenv-handoff")
	if f == nil {
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxHandoff+1))
	if err != nil {
		return
	}
	var m map[string]string
	if json.Unmarshal(data, &m) != nil {
		return
	}
	mu.Lock()
	for k, val := range m {
		captured[k] = val
	}
	mu.Unlock()
}
