//go:build brokenloosen

package main

// Negative proof only: a policy that permits more applies as soon as it is
// stable on two looks, with no extra hold. Built by the egress end-to-end
// suite. Never in a real image.
func init() { loosenAfterTwoPolls = true }
