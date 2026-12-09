//go:build linux

package secenv

import "syscall"

// prSetDumpable is PR_SET_DUMPABLE from <linux/prctl.h>.
const prSetDumpable = 4

// hardenProcess marks the process non-dumpable. The kernel then refuses
// same-uid processes without CAP_SYS_PTRACE (the default in Docker, even for
// root) access to /proc/<pid>/environ, /proc/<pid>/mem and ptrace attach, so an
// agent shell cannot read the secrets Scrub moved into memory — nor the original
// environment block, which Unsetenv does not erase. Best-effort: an error (for
// example under a restrictive seccomp profile) leaves behavior unchanged.
func hardenProcess() {
	_, _, _ = syscall.Syscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
}
