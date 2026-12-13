//go:build brokenreload

package main

// Negative proof only: a missing, empty or partial configuration file replaces
// the policy with the defaults and nothing validates the file. Built by the
// egress end-to-end suite. Never in a real image.
func init() { replaceOnBad = true }
