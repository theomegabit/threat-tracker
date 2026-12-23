//go:build e2e

package integrations

func runners() map[string]Runner { return map[string]Runner{"mock": mockRunner{}} }
