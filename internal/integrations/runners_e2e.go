//go:build e2e

package integrations

func runners() map[string]Runner {
	m := discussionRunners()
	m["mock"] = mockRunner{}
	return m
}
