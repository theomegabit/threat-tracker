package db

import "embed"

// Migrations is the set of goose SQL migrations for the tt schema, embedded from
// internal/db/migrations/*.sql and applied by the migrate runner in this package.
//
//go:embed migrations/*.sql
var Migrations embed.FS
