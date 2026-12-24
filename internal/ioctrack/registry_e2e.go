//go:build e2e

package ioctrack

// providers adds the mock of the end-to-end suite. It is compiled only with the
// e2e build tag.
func providers() []LookupProvider { return []LookupProvider{mockProvider{}} }
