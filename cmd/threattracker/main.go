// Command threattracker is the single binary behind every ThreatTracker
// container: it serves the web UI, runs the worker, applies migrations and
// answers the container health check.
package main

import (
	"os"

	"github.com/theomegabit/threat-tracker/internal/cli"
)

// version is overridden at build time with
// -ldflags "-X main.version=<version>".
var version = "dev"

func main() {
	os.Exit(cli.Run(os.Args[1:], version, os.Stdout, os.Stderr))
}
