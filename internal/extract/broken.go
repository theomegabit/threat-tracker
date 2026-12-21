//go:build !brokenext

package extract

// broken reports whether a deliberately broken variant of one behaviour is
// switched on. It is always false in a real build; the end-to-end suite builds
// an image with the brokenext tag (broken_e2e.go) to prove its checks can fail.
func broken(string) bool { return false }
