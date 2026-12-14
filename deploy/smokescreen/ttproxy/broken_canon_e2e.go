//go:build brokencanon

package main

// Negative proof only: host names are only lower-cased, so a trailing-dot
// spelling of the exception host is not recognised and the matcher check is
// off. Built by the egress end-to-end suite. Never in a real image.
func init() { skipCanon = true }
