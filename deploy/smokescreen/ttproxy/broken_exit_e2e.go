//go:build brokenexit

package main

// Negative proof only: every checker failure (a kill, a timeout, any exit code)
// counts as the application refusing the file, and is never retried. Built by
// the egress end-to-end suite. Never in a real image.
func init() { anyExitRejects = true }
