package cli

import (
	"os"

	"golang.org/x/term"
)

// stdinFD returns os.Stdin's descriptor as an int, or -1 when it does not fit.
// The helper exists so the uintptr-to-int narrowing is range-checked in one
// place instead of repeated at every interactive-prompt call site.
func stdinFD() int {
	fd := os.Stdin.Fd()
	if fd > uintptr(^uint(0)>>1) {
		return -1
	}
	return int(fd) //nolint:gosec // range-checked above
}

// stdoutFD returns os.Stdout's descriptor as an int, or -1 when it does not fit.
func stdoutFD() int {
	fd := os.Stdout.Fd()
	if fd > uintptr(^uint(0)>>1) {
		return -1
	}
	return int(fd) //nolint:gosec // range-checked above
}

func stdinIsTerminal() bool {
	fd := stdinFD()
	return fd >= 0 && term.IsTerminal(fd)
}

func stdoutIsTerminal() bool {
	fd := stdoutFD()
	return fd >= 0 && term.IsTerminal(fd)
}
