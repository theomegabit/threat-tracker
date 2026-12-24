//go:build !e2e

package ioctrack

// providers are the lookup providers this build has: none. The real providers
// (design §10.1) are a later card; each adds its entry here. A real build has no
// mock.
func providers() []LookupProvider { return nil }
