//go:build brokenstable

package main

// Negative proof only: a new file is judged the moment it is first seen, even
// while a writer is still at work on it. Built by the egress end-to-end suite.
// Never in a real image.
func init() { acceptUnstable = true }
