//go:build e2e

package ioctrack

// providers adds the mock of the end-to-end suite to the real ones. It is
// compiled only with the e2e build tag.
func providers() []LookupProvider { return append(realProviders(), mockProvider{}) }
