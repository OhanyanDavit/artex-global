//go:build !linux

package secenv

// hardenProcess is a no-op where there is no PR_SET_DUMPABLE equivalent.
func hardenProcess() {}
