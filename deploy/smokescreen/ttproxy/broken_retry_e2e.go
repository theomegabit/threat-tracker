//go:build brokenretry

package main

// Negative proof only: a file's content is remembered when it is first tried,
// so a transient failure is never retried. Built by the egress end-to-end
// suite. Never in a real image.
func init() { rememberAttempts = true }
