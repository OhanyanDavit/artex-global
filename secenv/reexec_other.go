//go:build !unix

package secenv

// Reexec is a no-op where a process cannot replace its own image.
func Reexec() {}

func receive() {}
