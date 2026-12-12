package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ExplainReadError adds the fix to a permission error on the config file. The
// containers run as uid 65532; on native Linux a host-owned 0600 file is
// unreadable to them, and `make init` makes the file 0644.
func ExplainReadError(path string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w: the service runs as uid %d and cannot read %s; make it readable (chmod 0644; it holds only references and sealed values), or run \"make init\"", err, os.Getuid(), path)
	}
	return err
}

// CheckWritable reports whether the writer can create its temp file next to
// path, which the UI needs to save a change. It returns nil when it can.
func CheckWritable(path string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".threattracker-access-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}
