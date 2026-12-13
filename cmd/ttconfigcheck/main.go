// Command ttconfigcheck decides whether a configuration file is valid, exactly
// as the application does (config.CheckRaw), for programs that cannot link the
// application: the egress proxy runs it on every config change so it never
// acts on a file the application itself would refuse.
//
// It reads the file's bytes from standard input (so the bytes checked are the
// bytes used), prints one line per issue to standard error (never a value), and
// exits 0 when the file is valid (warnings allowed) and 3 when the application
// would refuse it. Any other outcome (exit 1 for an unreadable input, 2 for a
// crash, a signal, a timeout) says nothing about the file, and the proxy tries
// again.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// maxConfigBytes matches the proxy's own cap on the file it will read.
const maxConfigBytes = 1 << 20

// exitInvalid is the exit code for "the configuration is invalid"; the proxy
// (deploy/smokescreen/ttproxy) treats only this code as a verdict on the file.
const exitInvalid = 3

// killHook is set only by the killonce test build tag.
var killHook func(raw []byte)

func main() { os.Exit(run(os.Stdin, os.Stderr)) }

func run(in io.Reader, errOut io.Writer) int {
	raw, err := io.ReadAll(io.LimitReader(in, maxConfigBytes+1))
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "ttconfigcheck: cannot read the configuration")
		return 1
	}
	if len(raw) > maxConfigBytes {
		_, _ = fmt.Fprintln(errOut, "ttconfigcheck: configuration is too large")
		return exitInvalid
	}
	if killHook != nil {
		killHook(raw)
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		for _, issue := range issues {
			path := issue.Path
			if path == "" {
				path = "(file)"
			}
			_, _ = fmt.Fprintf(errOut, "%s:%d: %s\n", path, issue.Line, issue.Message)
		}
		return exitInvalid
	}
	return 0
}
