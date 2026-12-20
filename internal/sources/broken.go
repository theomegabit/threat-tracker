//go:build !brokensrc

package sources

// broken reports whether a deliberately broken variant of one behaviour is
// switched on. It is always false in a real build; the end-to-end suite builds
// an image with the brokensrc tag (broken_e2e.go) to prove its checks can fail.
func broken(string) bool { return false }

// Broken is broken for other packages.
func Broken(string) bool { return false }
