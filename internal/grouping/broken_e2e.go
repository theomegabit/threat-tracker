//go:build brokengrp

package grouping

import (
	"context"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// broken reports whether the named fault is listed in TT_E2E_BREAK
// (comma-separated). This file exists only for the end-to-end suite's negative
// proofs and is never compiled into a real image.
func broken(name string) bool {
	for _, n := range strings.Split(os.Getenv("TT_E2E_BREAK"), ",") {
		if strings.TrimSpace(n) == name {
			return true
		}
	}
	return false
}

// Broken is broken for other packages of the same suite.
func Broken(name string) bool { return broken(name) }

// holdKeys are the advisory locks the suite holds to pause the worker at a
// named point (a fault "pause-<name>" switches the pause on).
var holdKeys = map[string]int64{"sync": 7403991, "pass-end": 7403992, "pre-sync": 7403993}

// hold waits for the suite's advisory lock of the named point, if the fault
// "pause-<name>" is on, then lets the caller go on.
func hold(ctx context.Context, pool *pgxpool.Pool, name string) {
	if !broken("pause-" + name) {
		return
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, holdKeys[name]); err != nil {
		return
	}
	_, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, holdKeys[name])
}
