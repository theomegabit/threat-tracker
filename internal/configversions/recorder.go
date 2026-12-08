// Package configversions records validated configuration changes for audit.
package configversions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
)

const (
	queueLimit    = 256
	insertTimeout = 2 * time.Second
)

// Recorder keeps audit writes off the Watcher callback and retries outages in
// FIFO order. Close stops accepting rows and waits for the queue to drain.
type Recorder struct {
	pool          *pgxpool.Pool
	logger        *slog.Logger
	mu            sync.Mutex
	ready         *sync.Cond
	queue         []row
	nextID        uint64
	closed        bool
	dropWarned    bool
	dbUnavailable bool
	done          chan struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	wake          chan struct{}
}

type row struct {
	id                  uint64
	actor, origin, hash string
}

// New creates a recorder and starts its retry worker. The pool stays owned by
// the caller and must be closed after Close returns.
func New(pool *pgxpool.Pool, logger *slog.Logger) *Recorder {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Recorder{pool: pool, logger: logger, done: make(chan struct{}), ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1)}
	r.ready = sync.NewCond(&r.mu)
	go r.run()
	return r
}

// Record queues a validated event without waiting for database I/O.
func (r *Recorder) Record(event config.Event) {
	if event.Config == nil || config.HasErrors(event.Issues) {
		return
	}
	actor := "disk"
	if event.Origin == config.OriginUI {
		actor = "ui"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if len(r.queue) == queueLimit {
		r.queue[0] = row{}
		copy(r.queue, r.queue[1:])
		r.queue = r.queue[:len(r.queue)-1]
		if !r.dropWarned {
			r.logger.Warn("config version queue full; oldest pending row dropped")
			r.dropWarned = true
		}
	}
	r.nextID++
	r.queue = append(r.queue, row{id: r.nextID, actor: actor, origin: string(event.Origin), hash: event.Hash})
	r.ready.Signal()
}

// Close marks the recorder closed and waits at most timeout for pending rows.
func (r *Recorder) Close(timeout time.Duration) {
	r.mu.Lock()
	r.closed = true
	r.ready.Broadcast()
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
	select {
	case <-r.done:
	case <-time.After(timeout):
		r.mu.Lock()
		pending := len(r.queue)
		r.mu.Unlock()
		r.logger.Warn("config version recorder shutdown timed out", "pending", pending)
		r.cancel()
	}
}

func (r *Recorder) run() {
	defer close(r.done)
	backoff := 250 * time.Millisecond
	for {
		if r.ctx.Err() != nil {
			return
		}
		r.mu.Lock()
		for len(r.queue) == 0 && !r.closed {
			r.ready.Wait()
		}
		if len(r.queue) == 0 && r.closed {
			r.mu.Unlock()
			return
		}
		// The run loop reads queue[0] outside the lock; removal is by id, so a concurrently dropped in-flight row is still inserted exactly once.
		item := r.queue[0]
		r.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.ctx, insertTimeout)
		_, err := r.pool.Exec(ctx, "INSERT INTO tt.config_versions (actor, origin, file_hash, diff) VALUES ($1, $2, $3, NULL)", item.actor, item.origin, item.hash)
		cancel()
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && permanentSQLState(pgErr.Code) {
				r.drop(item.id)
				r.logger.Warn("dropping config version row after permanent database error", "sqlstate", pgErr.Code)
				backoff = 250 * time.Millisecond
				continue
			}
			r.mu.Lock()
			logState := !r.dbUnavailable
			r.dbUnavailable = true
			r.mu.Unlock()
			if logState {
				r.logger.Warn("config version database unavailable; retrying queued rows", "error_type", fmt.Sprintf("%T", err))
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-r.wake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-r.ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return
			}
			if backoff < 8*time.Second {
				backoff *= 2
				if backoff > 8*time.Second {
					backoff = 8 * time.Second
				}
			}
			continue
		}
		// A timeout where the server committed can cause an at-least-once duplicate on retry; accepted for an audit log.
		r.mu.Lock()
		for i := range r.queue {
			if r.queue[i].id == item.id {
				copy(r.queue[i:], r.queue[i+1:])
				r.queue[len(r.queue)-1] = row{}
				r.queue = r.queue[:len(r.queue)-1]
				break
			}
		}
		if len(r.queue) < queueLimit {
			r.dropWarned = false
		}
		r.mu.Unlock()
		r.mu.Lock()
		recovered := r.dbUnavailable
		r.dbUnavailable = false
		r.mu.Unlock()
		if recovered {
			r.logger.Info("config version database connection restored")
		}
		backoff = 250 * time.Millisecond
	}
}

func permanentSQLState(code string) bool {
	return len(code) >= 2 && (code[:2] == "22" || code[:2] == "23" || code[:2] == "42")
}

func (r *Recorder) drop(id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.queue {
		if r.queue[i].id == id {
			copy(r.queue[i:], r.queue[i+1:])
			r.queue[len(r.queue)-1] = row{}
			r.queue = r.queue[:len(r.queue)-1]
			if len(r.queue) < queueLimit {
				r.dropWarned = false
			}
			return
		}
	}
}

// Wire connects UI saves and observed changes through one audit path.
func Wire(watcher *config.Watcher, writer *config.Writer, recorder *Recorder) {
	writer.OnSaving = func(hash string, origin config.Origin) { watcher.Expect(hash, origin) }
	// Initial Load is intentionally not recorded: startup is not a change, and
	// tt_web cannot SELECT config_versions to compare an initial value.
	// TODO(P4): the config save handler must pass the signed-in username. Until then,
	// actor uses the origin placeholder. diff remains NULL because raw config
	// changes can contain pasted secrets; a redacted diff is a later card.
	if recorder != nil {
		watcher.OnChange = recorder.Record
	}
}
