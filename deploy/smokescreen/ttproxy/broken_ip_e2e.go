//go:build brokenip

package main

// Negative proof only: no IP filtering at all. Built by the egress end-to-end
// suite to show its private-address checks can fail. Never in a real image.
func init() { skipIPFilter = true }
