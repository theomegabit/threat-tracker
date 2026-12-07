// Command gen-config-schema writes the ThreatTracker JSON Schema to stdout.
// Redirect it to regenerate config/threattracker.schema.json:
//
//	go run ./cmd/gen-config-schema > config/threattracker.schema.json
package main

import (
	"fmt"
	"os"

	"github.com/theomegabit/threat-tracker/internal/config"
)

func main() {
	b, err := config.Schema()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-config-schema: %v\n", err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(append(b, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "gen-config-schema: %v\n", err)
		os.Exit(1)
	}
}
