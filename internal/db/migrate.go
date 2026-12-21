package db

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

const (
	// MigrationsDir is the directory inside Migrations that holds the goose
	// SQL files.
	MigrationsDir = "migrations"

	// Schema is the Postgres schema that holds every ThreatTracker object,
	// including River's tables. Nothing lives in public.
	Schema = "tt"

	// gooseTable is goose's bookkeeping table, kept beside the schema it
	// describes instead of in public. It is schema-qualified because the
	// migration role's search_path is not relied on. Keep it in sync with
	// Schema.
	gooseTable = "tt.goose_db_version"

	// gooseDialect is the goose dialect name for Postgres.
	gooseDialect = "postgres"
)

// River roles and the one River table tt_web may write to. The roles are
// created by the superuser init script; River's own tables are created later by
// rivermigrate, so their grants are applied in Go after the River migrations,
// on every migrate run.
const (
	roleWorker    = "tt_worker"
	roleWeb       = "tt_web"
	riverJobTable = "river_job"
)

// migrationLockKey identifies the session-level advisory lock that serialises a
// whole migrate run. goose's own session locker covers only the goose step, so
// concurrent runs used to race on River's migrations (which have no lock of
// their own) and fail with duplicate-key errors. One lock held on a dedicated
// connection across goose + River + the River grants fixes that. The key is an
// arbitrary application-chosen value: the single-bigint form of
// pg_advisory_lock has no reserved range and this database uses no other
// advisory locks, so a fixed constant is safe.
const migrationLockKey int64 = 0x5454524D // "TTRM": ThreatTracker Run Migrate

// migrationLockTimeout bounds how long a concurrent migrate run waits for the
// lock before failing, so a wedged holder cannot hang the job forever. It is a
// Postgres duration string (not a Go time.Duration), set as lock_timeout on the
// dedicated lock connection only.
const migrationLockTimeout = "5min"

// Migrate applies every pending goose SQL migration and then the River queue
// migrations. Both steps are idempotent: a second run on an up-to-date
// database applies nothing and returns nil. Concurrent runs serialise on one
// Postgres session-level advisory lock held on a dedicated connection across
// goose + River + the River grants (see withMigrationLock), so two
// `threattracker migrate` processes cannot apply the same migration twice.
func Migrate(ctx context.Context, logger *slog.Logger) error {
	handle, err := open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()

	provider, err := newProvider(handle, logger)
	if err != nil {
		return err
	}

	return withMigrationLock(ctx, logger, func(ctx context.Context) error {
		logger.Info("applying schema migrations", "schema", Schema, "dir", MigrationsDir)

		results, err := provider.Up(ctx)
		if err != nil {
			return fmt.Errorf("schema migrations: %w", err)
		}
		for _, r := range results {
			name := "unknown"
			if r.Source != nil {
				name = r.Source.Path
			}
			logger.Info("migration applied", "name", name, "duration", r.Duration.String())
		}

		version, err := provider.GetDBVersion(ctx)
		if err != nil {
			return fmt.Errorf("schema version: %w", err)
		}
		logger.Info("schema migrations applied", "version", version)

		return migrateRiver(ctx, logger)
	})
}

// newProvider builds the goose provider used to apply schema migrations. It is
// given the embedded migrations rooted at MigrationsDir (the provider globs
// *.sql at the FS root) and the tt.goose_db_version table. No goose session
// locker is configured: the single advisory lock in withMigrationLock already
// serialises the whole run, and a second locker would only add a redundant,
// differently-keyed lock that still does not cover River's migrations.
//
// The provider is never closed here: goose's Provider.Close closes the
// *sql.DB it was given, and open's caller already defers that Close.
func newProvider(handle *sql.DB, logger *slog.Logger) (*goose.Provider, error) {
	sources, err := fs.Sub(Migrations, MigrationsDir)
	if err != nil {
		return nil, fmt.Errorf("migration sources: %w", err)
	}

	provider, err := goose.NewProvider(
		gooseDialect,
		handle,
		sources,
		goose.WithTableName(gooseTable),
		goose.WithLogger(gooseSlog{logger: logger}),
	)
	if err != nil {
		return nil, fmt.Errorf("goose provider: %w", err)
	}
	return provider, nil
}

// withMigrationLock serialises fn — the goose schema migrations, the River
// migrations, and the River grants — behind one session-level advisory lock.
// goose's own session locker only wraps the goose step, so without this the
// River migrations (which have no lock of their own) could race between two
// concurrent `threattracker migrate` runs and fail with duplicate-key errors.
//
// The lock is held on a dedicated connection that exists for no other purpose:
// it is separate from goose's *sql.DB and from River's pgxpool, so holding it
// cannot deadlock against a migration's own connection use. Being
// session-scoped, it is released automatically by the server if the connection
// drops, so a crashed run cannot strand it. The connection carries a
// lock_timeout so a stuck holder fails the wait instead of hanging the job.
func withMigrationLock(ctx context.Context, logger *slog.Logger, fn func(context.Context) error) error {
	cfg, err := Config()
	if err != nil {
		return err
	}
	// The lock connection runs only the two advisory-lock statements below, so
	// lock_timeout cannot interfere with any migration DDL.
	cfg.RuntimeParams["lock_timeout"] = migrationLockTimeout

	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connect for migration lock: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()

	// pg_advisory_lock blocks until the key is free (bounded by lock_timeout).
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockKey); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	logger.Info("migration lock acquired", "key", migrationLockKey)
	defer func() {
		// Unlock with a detached context so a cancelled parent context (a
		// SIGINT/SIGTERM stop) cannot prevent the release.
		if _, err := conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", migrationLockKey); err != nil {
			logger.Error("release migration lock", "error", err)
		}
	}()

	return fn(ctx)
}

// Status prints goose's view of the schema migrations: one line per embedded
// migration with when it was applied, or "Pending". The table goes to out
// verbatim; the caller decides where that is.
func Status(ctx context.Context, out io.Writer) error {
	handle, err := open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()

	if err := configureGoose(); err != nil {
		return err
	}
	goose.SetLogger(writerLogger{w: out})

	if err := goose.StatusContext(ctx, handle, MigrationsDir); err != nil {
		return fmt.Errorf("schema status: %w", err)
	}
	return nil
}

// migrateRiver brings River's own tables in Schema up to date.
func migrateRiver(ctx context.Context, logger *slog.Logger) error {
	poolCfg, err := PoolConfig()
	if err != nil {
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("river connection pool: %w", err)
	}
	defer pool.Close()

	migrator, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{
		Schema: Schema,
		Logger: logger,
	})
	if err != nil {
		return fmt.Errorf("river migrator: %w", err)
	}

	result, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil)
	if err != nil {
		return fmt.Errorf("river migrations: %w", err)
	}

	versions := make([]int, 0, len(result.Versions))
	for _, v := range result.Versions {
		versions = append(versions, v.Version)
	}
	logger.Info("river migrations applied", "schema", Schema, "versions", versions)

	if err := grantRiverPrivileges(ctx, pool, logger); err != nil {
		return err
	}
	return nil
}

// grantRiverPrivileges makes River's objects usable by the two application
// roles. River creates its tables after goose has finished, so no SQL migration
// can grant them; this runs after rivermigrate on every migrate run, and every
// GRANT it issues is idempotent.
//
// tt_worker receives SELECT, INSERT, UPDATE, DELETE on every table in Schema
// whose name starts with "river_", USAGE and SELECT on every such sequence, and
// EXECUTE on every such function. tt_web receives nothing on River's objects
// (and anything an earlier version granted is revoked): "Poll now" is a row in
// tt.poll_requests that the worker turns into a job.
// Names are discovered from pg_catalog and quoted with pgx.Identifier before
// use, so nothing is ever concatenated into SQL unquoted.
func grantRiverPrivileges(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin river grants: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	worker := pgx.Identifier{roleWorker}.Sanitize()
	web := pgx.Identifier{roleWeb}.Sanitize()

	tables, err := queryRiverNames(ctx, tx, sqlRiverTables)
	if err != nil {
		return fmt.Errorf("discover river tables: %w", err)
	}
	for _, name := range tables {
		if _, err := tx.Exec(ctx, "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "+pgx.Identifier{Schema, name}.Sanitize()+" TO "+worker); err != nil {
			return fmt.Errorf("grant %s on table %s: %w", roleWorker, name, err)
		}
	}

	sequences, err := queryRiverNames(ctx, tx, sqlRiverSequences)
	if err != nil {
		return fmt.Errorf("discover river sequences: %w", err)
	}
	for _, name := range sequences {
		if _, err := tx.Exec(ctx, "GRANT USAGE, SELECT ON SEQUENCE "+pgx.Identifier{Schema, name}.Sanitize()+" TO "+worker); err != nil {
			return fmt.Errorf("grant %s on sequence %s: %w", roleWorker, name, err)
		}
	}

	functions, err := queryRiverFunctions(ctx, tx)
	if err != nil {
		return fmt.Errorf("discover river functions: %w", err)
	}
	for _, fn := range functions {
		if _, err := tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+pgx.Identifier{Schema, fn.name}.Sanitize()+"("+fn.identityArgs+") TO "+worker); err != nil {
			return fmt.Errorf("grant %s on function %s: %w", roleWorker, fn.name, err)
		}
	}

	// web has no privilege on River's objects. Revoke what earlier versions
	// granted (INSERT, a column UPDATE and the sequence) so an upgraded database
	// ends the same as a new one.
	if _, err := tx.Exec(ctx, "REVOKE ALL ON TABLE "+pgx.Identifier{Schema, riverJobTable}.Sanitize()+" FROM "+web); err != nil {
		return fmt.Errorf("revoke %s on table %s: %w", roleWeb, riverJobTable, err)
	}
	webSequences, err := queryRiverNames(ctx, tx, sqlRiverJobSequences)
	if err != nil {
		return fmt.Errorf("discover river_job sequences: %w", err)
	}
	for _, name := range webSequences {
		if _, err := tx.Exec(ctx, "REVOKE ALL ON SEQUENCE "+pgx.Identifier{Schema, name}.Sanitize()+" FROM "+web); err != nil {
			return fmt.Errorf("revoke %s on sequence %s: %w", roleWeb, name, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit river grants: %w", err)
	}

	logger.Info("river privileges granted",
		"worker_tables", len(tables),
		"worker_sequences", len(sequences),
		"worker_functions", len(functions),
		"web_tables", 0,
	)
	return nil
}

// riverFunction is a River function found in pg_proc. identityArgs is the
// argument list rendered by pg_get_function_identity_arguments, used to target
// the exact overload in the GRANT.
type riverFunction struct {
	name         string
	identityArgs string
}

// queryRiverNames runs q (which must return one name column) and returns the
// names it finds. q is a fixed catalog query; only its arguments are supplied
// at runtime.
func queryRiverNames(ctx context.Context, tx pgx.Tx, q string) ([]string, error) {
	rows, err := tx.Query(ctx, q, Schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	names := make([]string, 0, 8)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return names, nil
}

// queryRiverFunctions returns every function in Schema whose name starts with
// "river_", with its identity arguments.
func queryRiverFunctions(ctx context.Context, tx pgx.Tx) ([]riverFunction, error) {
	rows, err := tx.Query(ctx, sqlRiverFunctions, Schema)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	functions := make([]riverFunction, 0, 4)
	for rows.Next() {
		var fn riverFunction
		if err := rows.Scan(&fn.name, &fn.identityArgs); err != nil {
			return nil, err
		}
		functions = append(functions, fn)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return functions, nil
}

// River object discovery. Each query names objects in Schema (passed as $1)
// whose unquoted name starts with "river_" (or, for tt_web, the sequences owned
// by river_job's columns). The regex anchor '^river_' matches the literal
// underscore: '_' has no special meaning in a POSIX regular expression.
const (
	sqlRiverTables = `
SELECT c.relname
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = $1
  AND c.relname ~ '^river_'
  AND c.relkind IN ('r', 'p')
ORDER BY c.relname`

	sqlRiverSequences = `
SELECT c.relname
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = $1
  AND c.relname ~ '^river_'
  AND c.relkind = 'S'
ORDER BY c.relname`

	sqlRiverFunctions = `
SELECT p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid)
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = $1
  AND p.proname ~ '^river_'
ORDER BY p.proname, 2`

	sqlRiverJobSequences = `
SELECT s.relname
FROM pg_catalog.pg_depend d
JOIN pg_catalog.pg_class tbl ON tbl.oid = d.refobjid
JOIN pg_catalog.pg_namespace n ON n.oid = tbl.relnamespace
JOIN pg_catalog.pg_class s ON s.oid = d.objid AND s.relkind = 'S'
WHERE d.classid = 'pg_catalog.pg_class'::regclass
  AND d.refclassid = 'pg_catalog.pg_class'::regclass
  AND d.deptype IN ('a', 'i')
  AND d.refobjsubid > 0
  AND n.nspname = $1
  AND tbl.relname = 'river_job'
ORDER BY s.relname`
)

// configureGoose points goose's package-level settings, used by the read-only
// Status command, at the embedded migrations and the tt schema's bookkeeping
// table. Migrate does not use these globals: its goose.Provider is configured
// per call in newProvider.
func configureGoose() error {
	goose.SetBaseFS(Migrations)
	goose.SetTableName(gooseTable)
	if err := goose.SetDialect(gooseDialect); err != nil {
		return fmt.Errorf("goose dialect %q: %w", gooseDialect, err)
	}
	return nil
}

// open returns a database/sql handle for goose. It pings once so a bad
// connection fails before any migration is attempted. The tt schema and its
// objects are created by the superuser init script, not here: goose's
// bookkeeping table lives in tt, so the schema must already exist before goose
// can create that table.
func open(ctx context.Context) (*sql.DB, error) {
	cfg, err := Config()
	if err != nil {
		return nil, err
	}

	handle := stdlib.OpenDB(*cfg)
	if err := handle.PingContext(ctx); err != nil {
		// Nothing was applied, so closing cannot lose state.
		_ = handle.Close()
		return nil, fmt.Errorf("connect to database %q at %s:%d: %w", cfg.Database, cfg.Host, cfg.Port, err)
	}
	return handle, nil
}

// gooseSlog adapts goose's logger to the job's structured logger. Fatalf is
// not allowed to exit the process: goose only fails the migration through the
// returned error, so a fatal message is recorded at error level instead.
type gooseSlog struct {
	logger *slog.Logger
}

func (l gooseSlog) Printf(format string, v ...any) {
	l.logger.Info(strings.TrimSpace(fmt.Sprintf(format, v...)), "component", "goose")
}

func (l gooseSlog) Fatalf(format string, v ...any) {
	l.logger.Error(strings.TrimSpace(fmt.Sprintf(format, v...)), "component", "goose")
}

// writerLogger writes goose's output verbatim, used for the status table where
// line layout carries the meaning.
type writerLogger struct {
	w io.Writer
}

func (l writerLogger) Printf(format string, v ...any) {
	// A failed write to the caller's writer cannot be reported anywhere else;
	// the status command's own error path covers a broken stdout.
	_, _ = fmt.Fprintf(l.w, format+"\n", v...)
}

func (l writerLogger) Fatalf(format string, v ...any) {
	l.Printf(format, v...)
}
