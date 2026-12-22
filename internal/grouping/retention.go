package grouping

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Retention schedule and bounds.
const (
	// nightlyHour is the UTC hour of the nightly run (plus the engine's jitter).
	nightlyHour = 3
	// retryAfterFailure is how long a failed or deferred run waits before the
	// next try.
	retryAfterFailure = 15 * time.Minute
	// deleteBatch is how many rows one database call deletes; the job repeats
	// calls until a call deletes fewer, at most maxCalls times a run.
	deleteBatch = 20000
	auditBatch  = 10000
	maxCalls    = 200
	// runsKept is how many retention_runs rows are kept.
	runsKept = 90
	// deferWarnAfter is how many runs in a row may leave old items undeleted
	// (their watchlist result not current) before the worker logs a warning.
	deferWarnAfter = 4
)

// RunResult is what one retention run did: counts only, never row data.
type RunResult struct {
	Status            string // ok | error | deferred
	ItemsDeleted      int64
	PartitionsDropped int
	AuditDeleted      int64
	ErrorCategory     string
	// ItemsDeferred counts old items kept only because their watchlist result
	// is not current; DeferredStreak the runs in a row that had some.
	ItemsDeferred  int64
	DeferredStreak int
}

// maybeRetention runs the retention job when it is due: once a day after 03:00
// UTC (plus jitter), a failed run again after 15 minutes. A run is safe at any
// time, so a restart or an extra run only does the work that is left. The
// deleting calls run on the engine lock's connection; it returns false when
// that connection is gone, so the engine takes the lock again.
func (e *Engine) maybeRetention(ctx context.Context, lock *pgx.Conn, cfg *config.Config, ep epochs) bool {
	now := time.Now()
	var last *time.Time
	var status *string
	err := e.Pool.QueryRow(ctx, `SELECT started_at, status FROM tt.retention_runs ORDER BY id DESC LIMIT 1`).Scan(&last, &status)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return true
	}
	if !e.due(now, last, status) {
		return true
	}
	res := e.runRetention(ctx, lock, now, cfg, ep)
	if ctx.Err() != nil {
		return true
	}
	if res.Status == "ok" {
		e.Logger.Info("retention run", "items_deleted", res.ItemsDeleted, "partitions_dropped", res.PartitionsDropped, "audit_deleted", res.AuditDeleted)
		return true
	}
	if res.Status == "deferred" && res.DeferredStreak < deferWarnAfter {
		e.Logger.Info("retention run left items for later", "items_deferred", res.ItemsDeferred, "streak", res.DeferredStreak,
			"items_deleted", res.ItemsDeleted, "audit_deleted", res.AuditDeleted)
		return true
	}
	e.Logger.Warn("retention run did not finish", "status", res.Status, "category", res.ErrorCategory,
		"items_deleted", res.ItemsDeleted, "audit_deleted", res.AuditDeleted, "items_deferred", res.ItemsDeferred, "streak", res.DeferredStreak)
	return !lock.IsClosed()
}

// due reports whether a run should start. last is the start of the latest
// recorded run (nil: none yet) and status its outcome.
func (e *Engine) due(now time.Time, last *time.Time, status *string) bool {
	if last == nil {
		return true
	}
	scale := e.Scale
	if scale <= 1 {
		scale = 1
	}
	if status != nil && *status != "ok" {
		return now.Sub(*last) >= time.Duration(float64(retryAfterFailure)/scale)
	}
	if scale > 1 { // the end-to-end suite: a compressed day
		return now.Sub(*last) >= time.Duration(float64(24*time.Hour)/scale)
	}
	utc := now.UTC()
	slot := time.Date(utc.Year(), utc.Month(), utc.Day(), nightlyHour, 0, 0, 0, time.UTC).Add(e.jitter)
	if now.Before(slot) {
		slot = slot.Add(-24 * time.Hour)
	}
	return last.Before(slot)
}

// runRetention deletes what is past retention and records the run. The rule for
// items: older than retention.items is deleted, except an item linked to an
// ioc_hits row (always kept) and, while the published keep_watchlist_hits is
// true, an item with a watchlist hit or whose watchlist result is not current
// (see tt.retention_delete_items, which decides this itself, inside its locks,
// from the setting stored in tt.grouping_state, which this turn of the engine
// published from the same cfg). Such an item is "deferred": counted, and the
// run's status is "deferred" while any remain. Audit rows older than
// retention.audit_log go through their own function, whether or not items were
// deferred. Both deleting calls run on the engine lock's connection, so an
// engine that no longer holds the lock (its connection is gone) deletes nothing.
func (e *Engine) runRetention(ctx context.Context, lock *pgx.Conn, started time.Time, cfg *config.Config, ep epochs) RunResult {
	res := RunResult{Status: "ok"}
	fail := func(err error) RunResult {
		res.Status, res.ErrorCategory = "error", category(err)
		return res
	}
	keep := keepHits(cfg)
	// Optimisation only: finish the pending watchlist checks first so fewer
	// items are deferred. The function does not depend on it.
	if keep {
		e.watchPending(ctx, cfg.Watchlist, ep)
	}
	before, err := e.partitions(ctx)
	if err != nil {
		return e.record(ctx, started, fail(err))
	}
	for i := 0; i < maxCalls && ctx.Err() == nil; i++ {
		var n int64
		if err := lock.QueryRow(ctx, `SELECT tt.retention_delete_items(older_than => $1::interval, max_rows => $2::int)`,
			interval(time.Duration(cfg.Retention.Items)), deleteBatch).Scan(&n); err != nil {
			return e.record(ctx, started, fail(err))
		}
		res.ItemsDeleted += n
		if n < deleteBatch {
			break
		}
	}
	if after, err := e.partitions(ctx); err == nil && before > after {
		res.PartitionsDropped = before - after
	}
	if keep {
		// The same test as the function's, to count what it left: old items
		// with no hit whose watchlist result is not current. Bounded.
		if err := e.Pool.QueryRow(ctx, `SELECT count(*) FROM (
				SELECT 1 FROM tt.items i, tt.grouping_state s
				 WHERE i.fetched_at < now() - $1::interval
				   AND NOT EXISTS (SELECT 1 FROM tt.ioc_hits h WHERE h.item_id = i.id)
				   AND NOT EXISTS (SELECT 1 FROM tt.item_watch w WHERE w.item_id = i.id)
				   AND (i.watch_epoch <> s.watch_epoch OR i.extracted_version < s.extract_version)
				 LIMIT 100000) t`, interval(time.Duration(cfg.Retention.Items))).Scan(&res.ItemsDeferred); err != nil {
			return e.record(ctx, started, fail(err))
		}
	}
	if (!broken("ret-defer-skips-audit") || res.ItemsDeferred == 0) && !broken("audit-keep") {
		for i := 0; i < maxCalls && ctx.Err() == nil; i++ {
			var n int64
			if err := lock.QueryRow(ctx, `SELECT tt.retention_delete_audit($1::interval, $2)`,
				interval(time.Duration(cfg.Retention.AuditLog)), auditBatch).Scan(&n); err != nil {
				return e.record(ctx, started, fail(err))
			}
			res.AuditDeleted += n
			if n < auditBatch {
				break
			}
		}
	}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if res.ItemsDeferred > 0 {
		res.Status, res.ErrorCategory = "deferred", "watch_pending"
	}
	return e.record(ctx, started, res)
}

// partitions counts the monthly partitions of tt.items.
func (e *Engine) partitions(ctx context.Context) (int, error) {
	var n int
	err := e.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_inherits inh
		JOIN pg_catalog.pg_class p ON p.oid = inh.inhparent
		JOIN pg_catalog.pg_namespace ns ON ns.oid = p.relnamespace
		WHERE ns.nspname = 'tt' AND p.relname = 'items'`).Scan(&n)
	return n, err
}

// record stores the run (counts and category only), audits it and keeps the
// last runsKept rows. A failure to record is logged and does not change res.
func (e *Engine) record(ctx context.Context, started time.Time, res RunResult) RunResult {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var cat *string
	if res.ErrorCategory != "" {
		cat = &res.ErrorCategory
	}
	var streak int
	err := e.Pool.QueryRow(rctx, `INSERT INTO tt.retention_runs (started_at, finished_at, status, items_deleted, partitions_dropped, audit_deleted, error_category, items_deferred, deferred_streak)
		VALUES ($1, now(), $2, $3, $4, $5, $6, $7::bigint,
		        CASE WHEN $7::bigint > 0 THEN coalesce((SELECT deferred_streak FROM tt.retention_runs ORDER BY id DESC LIMIT 1), 0) + 1 ELSE 0 END)
		RETURNING deferred_streak`, started, res.Status, res.ItemsDeleted, res.PartitionsDropped, res.AuditDeleted, cat, res.ItemsDeferred).Scan(&streak)
	if err != nil {
		e.Logger.Warn("retention run could not be recorded")
		return res
	}
	res.DeferredStreak = streak
	detail := `{"status":"` + res.Status + `","items_deleted":` + itoa(int(res.ItemsDeleted)) +
		`,"partitions_dropped":` + itoa(res.PartitionsDropped) + `,"audit_deleted":` + itoa(int(res.AuditDeleted)) + `,"items_deferred":` + itoa(int(res.ItemsDeferred)) + `}`
	if _, err := e.Pool.Exec(rctx, `INSERT INTO tt.audit_log (action, target, detail_json) VALUES ('retention.run', 'worker', $1::jsonb)`, detail); err != nil {
		e.Logger.Warn("retention run could not be audited")
	}
	if _, err := e.Pool.Exec(rctx, `DELETE FROM tt.retention_runs WHERE id <= (SELECT max(id) FROM tt.retention_runs) - $1`, runsKept); err != nil {
		e.Logger.Warn("old retention runs could not be pruned")
	}
	return res
}

// category names why a run failed without carrying any data from the database.
func category(err error) string {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	case errors.As(err, &pg) && pg.Code == "55P03":
		return "lock_timeout"
	case errors.As(err, &pg) && pg.Code == "42501":
		return "permission"
	case errors.As(err, &pg):
		return "database"
	default:
		return "connection"
	}
}
