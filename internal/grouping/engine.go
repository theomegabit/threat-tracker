package grouping

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2" // nosemgrep: math-random-used -- used only to spread the nightly run; nothing security-relevant depends on it
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/extract"
)

// Bounds on the worker's work (see the card's report for the reasoning).
const (
	// clusterCandidates is how many earlier items inside the window one item is
	// compared with (the newest ones; the trigram index finds them).
	clusterCandidates = 200
	// pendingBatch is how many items one query takes; passBudget and passMax
	// bound one stage of one iteration, so a large backlog never starves the
	// rest of the worker.
	pendingBatch = 100
	passMax      = 500
	passBudget   = 10 * time.Second
	// recomputeHorizon: when the similarity or window changes, the clusters of
	// items fetched in the last 30 days are computed again (older items keep
	// the clusters they have).
	recomputeHorizon = 30 * 24 * time.Hour
	// engineLock is the key of the Postgres session advisory lock that makes
	// the grouping engine exist once per database. Keys in use elsewhere:
	// 7403001 (sources, ingest), 7403991-7403993 (the end-to-end suite's pause
	// hooks, brokengrp builds only).
	engineLock = 7403003
	// lockClass and lockObj are the two halves of engineLock as pg_locks shows a
	// bigint advisory key (classid is the high 32 bits, objid the low 32, and
	// objsubid is 1).
	lockClass = engineLock >> 32
	lockObj   = engineLock & 0xffffffff
	// queueSize bounds the ids AfterStore hands to the engine loop; when it is
	// full the ids are dropped (the loop finds those items itself).
	queueSize = 4096
	// lockPing bounds the check that the lock's connection is still alive.
	lockPing = 5 * time.Second
	// A clustering failure is retried after retryBase, doubling each time, and
	// given up after maxClusterTries failures (logged once). At most
	// failuresTracked items are tracked; beyond that a failing item is not
	// tracked, but it is still never selected twice in the same pass (the pass
	// keeps its own list), and the next pass is bounded like this one.
	maxClusterTries = 5
	retryBase       = 30 * time.Second
	failuresTracked = 1000
)

// Engine is the worker's side of grouping: title clusters, watchlist hits and
// the retention job. It is one actor: all of that work, and the publication of
// the settings it works with, happens in the one goroutine of Run, so no two
// callers with different configurations can ever interleave. Only one engine
// per database runs (a Postgres session lock, see Run). The pipeline hook
// AfterStore only enqueues the ids of new items.
type Engine struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	Config func() *config.Config
	// Scale compresses the retention schedule for the end-to-end suite (a real
	// build leaves it at 0 or 1).
	Scale float64

	jitter time.Duration // spreads the nightly run, fixed for the process
	queue  chan int64    // ids of new items, from AfterStore
	wake   chan struct{} // nudges the loop (capacity 1)

	// Owned by the loop goroutine alone.
	failures map[int64]*failure
}

// failure is the retry state of one item whose clustering failed.
type failure struct {
	tries  int
	next   time.Time
	gaveUp bool
}

// New returns an engine. The nightly run is spread over 30 minutes after
// 03:00 UTC.
func New(pool *pgxpool.Pool, logger *slog.Logger, cfg func() *config.Config, scale float64) *Engine {
	return &Engine{Pool: pool, Logger: logger, Config: cfg, Scale: scale,
		jitter:   time.Duration(rand.Int64N(int64(30 * time.Minute))), // #nosec G404 -- scheduling jitter
		queue:    make(chan int64, queueSize),
		wake:     make(chan struct{}, 1),
		failures: map[int64]*failure{}}
}

// epochs are the current epochs. watch is the epoch for the watchlist whose
// fingerprint is hash.
type epochs struct {
	grouping, watch int
	hash            string
}

// AfterStore is the pipeline hook (after extraction). It does no grouping work:
// it hands the ids of the new items to the engine loop and nudges it. A full
// queue drops the rest; those items are found by the loop's own pending scan.
func (e *Engine) AfterStore(_ context.Context, ids []int64) {
	for _, id := range ids {
		select {
		case e.queue <- id:
		default:
			e.nudge()
			return
		}
	}
	if len(ids) > 0 {
		e.nudge()
	}
}

func (e *Engine) nudge() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// errLockLost means this session does not hold the engine lock (any more): the
// engine must drop its connection and take the lock again before doing more.
var errLockLost = errors.New("the engine lock is not held by this session")

// holdsLock is a SQL condition that is true only while the session running the
// statement holds the engine's advisory lock (a granted pg_locks row of this
// backend; a re-entrant lock counts, so the lock table is asked rather than
// pg_try_advisory_lock).
var holdsLock = `EXISTS (SELECT 1 FROM pg_catalog.pg_locks l
	WHERE l.locktype = 'advisory' AND l.granted AND l.pid = pg_catalog.pg_backend_pid()
	  AND l.database = (SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database())
	  AND l.classid = ` + itoa(lockClass) + `::oid AND l.objid = ` + itoa(lockObj) + `::oid AND l.objsubid = 1)`

// rowQuerier is what syncState needs of a connection.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// syncState publishes the settings of cfg in one statement: a change of the
// grouping settings or of the watchlist starts a new epoch, and items below it
// are evaluated again. It also stores retention.keep_watchlist_hits, which
// tt.retention_delete_items reads from this row. Only the engine loop calls it,
// once per iteration, with the configuration that iteration uses throughout.
//
// Publication is fenced: it runs on the lock's own connection (a dead
// connection fails the statement) and both the insert and the update carry the
// condition that this session holds the engine lock, so an engine that has
// lost the lock, whatever it captured before, writes nothing and gets
// errLockLost.
func (e *Engine) syncState(ctx context.Context, lock *pgx.Conn, cfg *config.Config) (epochs, error) {
	ep := epochs{hash: watchHash(cfg.Watchlist)}
	var db rowQuerier = lock
	guard := holdsLock
	if broken("sync-via-pool") {
		db, guard = e.Pool, "true" // the old behaviour: any connection publishes
	} else if broken("engine-no-lock") {
		guard = "true" // that fault never takes the lock, so there is none to test
	}
	// The extractor version only ever goes up: an item extracted at a lower one
	// is not current until it is extracted again and evaluated.
	err := db.QueryRow(ctx, `INSERT INTO tt.grouping_state AS g (only_row, params, watch_hash, extract_version, keep_watchlist_hits)
		SELECT true, $1::text, $2::text, $3::int, $4::boolean WHERE `+guard+`
		ON CONFLICT (only_row) DO UPDATE SET
			grouping_epoch = g.grouping_epoch + (g.params <> EXCLUDED.params)::int,
			watch_epoch = g.watch_epoch + (g.watch_hash <> EXCLUDED.watch_hash)::int,
			params = EXCLUDED.params, watch_hash = EXCLUDED.watch_hash,
			extract_version = greatest(g.extract_version, EXCLUDED.extract_version),
			keep_watchlist_hits = EXCLUDED.keep_watchlist_hits
		WHERE `+guard+`
		RETURNING grouping_epoch, watch_epoch`,
		settingsOf(cfg).params(), ep.hash, extract.Version, keepHits(cfg)).Scan(&ep.grouping, &ep.watch)
	if errors.Is(err, pgx.ErrNoRows) {
		return epochs{}, errLockLost // neither branch wrote: the lock is not ours
	}
	if err != nil {
		return epochs{}, err
	}
	hold(ctx, e.Pool, "sync")
	return ep, nil
}

// keepHits is the protection setting the engine publishes.
func keepHits(cfg *config.Config) bool {
	if broken("ret-ignore-watch") {
		return false // the old behaviour: watchlist hits are not looked at
	}
	return cfg.Retention.KeepWatchlistHits
}

// Run is the engine: it does the worker's grouping work until ctx ends, in this
// one goroutine. It first takes a Postgres session advisory lock on a dedicated
// connection, held for as long as it works, so one engine runs per database; an
// engine that does not get the lock does nothing (it logs once that it idles)
// and tries again every tick, so it takes over when the holder stops or its
// connection dies (the server then releases the lock).
func (e *Engine) Run(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = 30 * time.Second
	}
	e.Logger.Info("grouping and retention starting")
	note := ""
	say := func(msg string) { // log a state once, not on every tick
		if msg != note {
			note = msg
			e.Logger.Info(msg)
		}
	}
	for ctx.Err() == nil {
		lock, state := e.takeLock(ctx)
		switch state {
		case lockHeld:
			say("grouping engine idle: another worker holds the engine lock")
		case lockError:
			say("grouping engine idle: the engine lock is not available now")
		}
		if lock == nil {
			if !sleep(ctx, tick) {
				return
			}
			continue
		}
		say("grouping engine active")
		e.loop(ctx, tick, lock)
		// Closing the connection releases the lock.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lockPing)
		_ = lock.Close(cctx)
		cancel()
	}
}

type lockState int

const (
	lockTaken lockState = iota
	lockHeld
	lockError
)

// takeLock returns a connection holding the engine lock. The connection is
// taken out of the pool so the lock is never handed on with it.
func (e *Engine) takeLock(ctx context.Context) (*pgx.Conn, lockState) {
	pc, err := e.Pool.Acquire(ctx)
	if err != nil {
		return nil, lockError
	}
	conn := pc.Hijack()
	got := false
	if broken("engine-no-lock") {
		got = true // the old behaviour: every worker runs its own engine
	} else if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, engineLock).Scan(&got); err != nil {
		closeQuietly(ctx, conn)
		return nil, lockError
	}
	if !got {
		closeQuietly(ctx, conn)
		return nil, lockHeld
	}
	return conn, lockTaken
}

func closeQuietly(ctx context.Context, conn *pgx.Conn) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lockPing)
	defer cancel()
	_ = conn.Close(cctx)
}

// loop is the engine: one iteration per tick or nudge, until ctx ends or the
// lock's connection is gone or an iteration found the lock not held (then the
// caller closes the connection and must take the lock again before doing more
// work).
func (e *Engine) loop(ctx context.Context, tick time.Duration, lock *pgx.Conn) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for ctx.Err() == nil {
		pctx, cancel := context.WithTimeout(ctx, lockPing)
		err := lock.Ping(pctx)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				e.Logger.Warn("grouping engine lost its lock connection")
			}
			return
		}
		if !e.iterate(ctx, lock) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.wake:
			sleep(ctx, 250*time.Millisecond) // let a burst of new items gather
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// iterate is one turn of the engine. It reads the configuration once and uses
// that one value for everything in the turn: publishing the state, clustering,
// the watchlist and retention. The steps that publish or delete run on the
// lock's connection (see syncState, runRetention). It returns false when the
// lock is found not to be held: the caller drops the connection and goes back
// to taking the lock.
func (e *Engine) iterate(ctx context.Context, lock *pgx.Conn) bool {
	defer hold(ctx, e.Pool, "pass-end")
	cfg := e.Config()
	if cfg == nil {
		return true
	}
	hold(ctx, e.Pool, "pre-sync") // e2e: the configuration is captured, the lock may go before it is published
	ep, err := e.syncState(ctx, lock, cfg)
	if err != nil {
		// A dead lock connection (the server released the lock with it) is the
		// lock lost, as much as a statement that found the lock not held.
		if errors.Is(err, errLockLost) || lock.IsClosed() {
			if ctx.Err() == nil {
				e.Logger.Warn("grouping engine lost the engine lock")
			}
			return false
		}
		if ctx.Err() == nil {
			e.Logger.Warn("grouping state unavailable", "err", err)
		}
		return true
	}
	e.newItems(ctx, cfg, ep)
	if n := e.clusterPending(ctx, settingsOf(cfg), ep.grouping); n > 0 {
		e.Logger.Info("grouping backfill", "items", n)
	}
	if n := e.watchPending(ctx, cfg.Watchlist, ep); n > 0 {
		e.Logger.Info("watchlist check", "items", n)
	}
	return e.maybeRetention(ctx, lock, cfg, ep)
}

// newItems groups and checks the items AfterStore queued since the last turn.
// A failure is only logged: the pending scans pick the item up later.
func (e *Engine) newItems(ctx context.Context, cfg *config.Config, ep epochs) {
	var ids []int64
drain:
	for len(ids) < passMax {
		select {
		case id := <-e.queue:
			ids = append(ids, id)
		default:
			break drain
		}
	}
	if len(e.queue) > 0 {
		e.nudge() // more than one turn's worth: go on right away
	}
	if len(ids) == 0 {
		return
	}
	rows, err := e.Pool.Query(ctx, `SELECT id, fetched_at FROM tt.items WHERE id = ANY($1) ORDER BY fetched_at, id`, ids)
	if err != nil {
		if ctx.Err() == nil {
			e.Logger.Warn("grouping could not read the new items")
		}
		return
	}
	pend, err := scanPending(rows)
	if err != nil {
		return
	}
	deadline := time.Now().Add(passBudget)
	_, _ = e.clusterAll(ctx, pend, settingsOf(cfg), ep.grouping, deadline)
	for _, chunk := range chunks(idsOf(pend), watchBatch) {
		if _, ok := e.watchIDs(ctx, chunk, cfg.Watchlist, ep.watch, ep.hash, deadline); !ok {
			break
		}
	}
}

func chunks(ids []int64, n int) [][]int64 {
	var out [][]int64
	for len(ids) > n {
		out, ids = append(out, ids[:n]), ids[n:]
	}
	if len(ids) > 0 {
		out = append(out, ids)
	}
	return out
}

func idsOf(p []pending) []int64 {
	out := make([]int64, len(p))
	for i := range p {
		out[i] = p[i].id
	}
	return out
}
