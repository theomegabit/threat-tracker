//go:build brokendecide

package main

// Negative proof only: the policy decider allows everything, so the port,
// allowlist and private-endpoint checks have nothing to rely on. Built by the
// egress end-to-end suite. Never in a real image.
func init() { decideAnything = true }
