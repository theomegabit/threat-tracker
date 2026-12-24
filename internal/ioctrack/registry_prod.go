//go:build !e2e

package ioctrack

// providers are the lookup providers of a real build (design §10.1). A real
// build has no mock.
func providers() []LookupProvider { return realProviders() }
