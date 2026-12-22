//go:build !brokengrp

package grouping

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// broken reports whether a deliberately broken variant of one behaviour is
// switched on. It is always false in a real build; the end-to-end suite builds
// an image with the brokengrp tag (broken_e2e.go) to prove its checks can fail.
func broken(string) bool { return false }

// Broken is broken for other packages.
func Broken(string) bool { return false }

// hold is a test hook of the end-to-end suite: it pauses the caller at a named
// point while the suite holds an advisory lock. A real build does nothing.
func hold(context.Context, *pgxpool.Pool, string) {}
