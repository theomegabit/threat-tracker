package sources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2" // nosemgrep: math-random-used -- used only for scheduling jitter; nothing security-relevant depends on it
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/db"
	"github.com/theomegabit/threat-tracker/internal/egress"
)

// Scheduling constants (design §5.2).
const (
	// JitterFraction spreads each run by ±10% of the delay.
	JitterFraction = 0.10
	// MaxBackoff is the ceiling on the delay after a failure, together with
	// 8× the source's interval (whichever is lower).
	MaxBackoff = 24 * time.Hour
	// BackoffIntervals is the same ceiling in multiples of the interval.
	BackoffIntervals = 8
	// UnhealthyAfter is how many failures in a row mark a source unhealthy.
	UnhealthyAfter = 10
	// HostConcurrency is how many requests may be open to one host at once.
	HostConcurrency = 2

	runTimeout = 3 * time.Minute
	maxError   = 300
)

// Jitter spreads d by up to ±JitterFraction. unit is a random number in [0,1).
func Jitter(d time.Duration, unit float64) time.Duration {
	if broken("jitter-none") {
		return d
	}
	f := JitterFraction
	if broken("jitter-wide") {
		f = 0.5
	}
	return time.Duration(float64(d) * (1 + (unit*2-1)*f))
}

// BackoffLimit is the longest wait after a failure: the lower of 8× the
// interval and 24 hours. It is a hard limit: jitter is applied first and the
// result is cut to it.
func BackoffLimit(interval time.Duration) time.Duration {
	return min(BackoffIntervals*interval, MaxBackoff)
}

// Backoff is the delay after the n-th failure in a row (n ≥ 1): the interval
// doubled n times, never more than min(8× interval, 24 hours).
func Backoff(interval time.Duration, failures int) time.Duration {
	if broken("nobackoff") {
		return interval
	}
	limit := BackoffLimit(interval)
	d := interval
	for i := 0; i < failures; i++ {
		d *= 2
		if d >= limit || d <= 0 {
			if broken("nocap") {
				continue
			}
			return limit
		}
	}
	return d
}

// Scheduler decides when each source runs and runs it, on River in Postgres.
type Scheduler struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	HTTP   Fetcher
	// Config returns the current configuration (nil when there is none).
	Config func() *config.Config
	// Secret resolves a secret reference the worker holds.
	Secret   func(config.SecretRef) (string, bool)
	Pipeline *Pipeline
	// AfterStore is handed to the pipeline: it receives the ids of newly stored
	// items (extraction attaches here).
	AfterStore func(ctx context.Context, src config.Source, ids []int64)
	// Now, Random and TimeScale exist for the end-to-end suite (compressed
	// time); normal builds leave them alone.
	Now       func() time.Time
	Random    func() float64
	TimeScale float64
	Tick      time.Duration

	hosts *hostLimiter
	river *river.Client[pgx.Tx]
}

func (s *Scheduler) init() {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Random == nil {
		s.Random = rand.Float64
	}
	if s.TimeScale <= 0 {
		s.TimeScale = 1
	}
	if s.Tick <= 0 {
		s.Tick = time.Second
	}
	if s.Pipeline == nil {
		s.Pipeline = &Pipeline{Pool: s.Pool, Logger: s.Logger, Now: s.Now, AfterStore: s.AfterStore}
	}
	limit := HostConcurrency
	if broken("hostcap") {
		limit = 100
	}
	s.hosts = &hostLimiter{limit: limit, sems: map[string]*hostBucket{}}
}

type pollWorker struct {
	river.WorkerDefaults[PollArgs]
	s *Scheduler
}

func (w *pollWorker) Work(ctx context.Context, job *river.Job[PollArgs]) error {
	w.s.poll(ctx, job.Args)
	return nil
}

// Run starts the scheduler and returns when ctx ends. It never returns an
// error for a source that fails: failures are the scheduler's business and are
// recorded, not raised.
func (s *Scheduler) Run(ctx context.Context) error {
	s.init()
	if err := abortStaleRuns(ctx, s.Pool); err != nil {
		s.Logger.Warn("could not close runs left open by a previous worker", "err", err)
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &pollWorker{s: s})
	client, err := river.NewClient(riverpgxv5.New(s.Pool), &river.Config{
		Logger:                      s.Logger,
		Schema:                      db.Schema,
		Queues:                      map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 16}},
		Workers:                     workers,
		JobTimeout:                  runTimeout,
		RescueStuckJobsAfter:        10 * time.Minute,
		CompletedJobRetentionPeriod: time.Hour,
		FetchPollInterval:           s.Tick,
	})
	if err != nil {
		return fmt.Errorf("river client: %w", err)
	}
	s.river = client
	if err := client.Start(ctx); err != nil {
		return fmt.Errorf("river start: %w", err)
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := client.StopAndCancel(stopCtx); err != nil {
			s.Logger.Warn("river did not stop cleanly", "err", err)
		}
	}()

	s.maintain(ctx)
	// "Poll now" requests are drained beside the scheduling loop, never in it:
	// the delete waits on the row that counts pending requests, which a web
	// transaction holds for as long as its insert is uncommitted.
	var drain sync.WaitGroup
	defer drain.Wait() // before river stops: the drain enqueues
	if !broken("poll-inline") {
		drain.Add(1)
		go func() {
			defer drain.Done()
			t := time.NewTicker(s.Tick)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					s.drainPollRequests(ctx)
				}
			}
		}()
	}
	tick := time.NewTicker(s.Tick)
	defer tick.Stop()
	daily := time.NewTicker(24 * time.Hour)
	defer daily.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-daily.C:
			s.maintain(ctx)
		case <-tick.C:
			if broken("poll-inline") {
				s.drainPollRequests(ctx) // the old behaviour
			}
			s.reconcile(ctx)
			s.reportBuckets()
		}
	}
}

// RunHistory is how long the record of each run is kept.
const RunHistory = 30 * 24 * time.Hour

// maintain makes sure the monthly partitions of tt.items exist ahead of time
// and drops run records older than RunHistory (a source polled every minute
// writes 1440 a day). It runs at start and then daily.
func (s *Scheduler) maintain(ctx context.Context) {
	if _, err := s.Pool.Exec(ctx, "SELECT tt.ensure_item_partitions(3)"); err != nil {
		s.Logger.Warn("could not create item partitions", "err", err)
	}
	if _, err := s.Pool.Exec(ctx, "DELETE FROM tt.source_runs WHERE started_at < now() - $1::interval", fmt.Sprintf("%d seconds", int(RunHistory.Seconds()))); err != nil {
		s.Logger.Warn("could not prune old run records", "err", err)
	}
}

// fetchKey fingerprints the address a source's validators belong to.
func fetchKey(src config.Source) string {
	sum := sha256.Sum256([]byte(src.Type + "\x00" + FetchURL(src)))
	return hex.EncodeToString(sum[:8])
}

func (s *Scheduler) interval(src config.Source) time.Duration {
	return time.Duration(float64(time.Duration(src.Interval)) / s.TimeScale)
}

// pollBatch is how many "Poll now" requests one tick takes: a flood of requests
// (the table itself holds at most 1000, see the migration) is worked off over
// several ticks and never stalls the scheduling loop for long.
const pollBatch = 100

// drainPollRequests turns the "Poll now" requests web recorded into River jobs.
// Web may only insert a row into tt.poll_requests; the job is enqueued here, by
// the worker, which owns the queue. Each call takes at most pollBatch requests,
// oldest first. Delete and enqueue share one transaction, so a request is never
// lost half-way. A source that is unknown or disabled just drops its request
// (the id is checked against the configuration before anything is built from
// it); one already queued or running is not queued twice (the job is unique per
// source).
func (s *Scheduler) drainPollRequests(ctx context.Context) {
	cfg := s.Config()
	batch := pollBatch
	if broken("poll-unbounded") {
		batch = 1 << 30 // the old behaviour: take every row at once
	}
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `DELETE FROM tt.poll_requests WHERE source_id IN (
			SELECT source_id FROM tt.poll_requests ORDER BY requested_at, source_id LIMIT $1 FOR UPDATE SKIP LOCKED)
			RETURNING source_id`, batch)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		s.reportBatch(len(ids))
		for _, id := range ids {
			if cfg == nil {
				continue
			}
			if src, ok := cfg.SourceByID(id); !ok || !schedulable(src) {
				continue
			}
			if _, err := s.river.InsertTx(ctx, tx, PollArgs{SourceID: id, Manual: true}, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && ctx.Err() == nil {
		s.Logger.Warn("scheduler could not process poll requests", "err", err)
	}
}

// reconcile queues a run for every enabled source whose next run time has come.
// The time lives in tt.source_state, not in a job: a source added, edited,
// enabled, disabled or removed in the config file is picked up on the next
// tick, with no restart and no stale job to cancel.
func (s *Scheduler) reconcile(ctx context.Context) {
	cfg := s.Config()
	if cfg == nil {
		return
	}
	var ids []string
	for _, src := range cfg.Sources {
		if schedulable(src) {
			ids = append(ids, src.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	type row struct {
		next *time.Time
		key  string
	}
	rows := map[string]row{}
	res, err := s.Pool.Query(ctx, "SELECT source_id, next_run_at, COALESCE(fetch_key, '') FROM tt.source_state WHERE source_id = ANY($1)", ids)
	if err != nil {
		s.Logger.Warn("scheduler could not read source state", "err", err)
		return
	}
	for res.Next() {
		var id string
		var r row
		if err := res.Scan(&id, &r.next, &r.key); err != nil {
			res.Close()
			return
		}
		rows[id] = r
	}
	res.Close()
	now := s.Now()
	for _, src := range cfg.Sources {
		if !schedulable(src) {
			continue
		}
		r, known := rows[src.ID]
		if !known || r.next == nil {
			// First sight: start soon, spread over a tenth of the interval (at
			// most 30 s) so a freshly enabled set of sources does not all fire at once.
			spread := min(s.interval(src)/10, 30*time.Second/time.Duration(s.TimeScale))
			first := now.Add(time.Duration(s.Random() * float64(spread)))
			if err := scheduleOnly(ctx, s.Pool, src.ID, first); err != nil {
				s.Logger.Warn("scheduler could not set a first run time", "source", src.ID, "err", err)
			}
			continue
		}
		due := !r.next.After(now) || (r.key != "" && r.key != fetchKey(src))
		if !due {
			continue
		}
		if _, err := s.river.Insert(ctx, PollArgs{SourceID: src.ID}, nil); err != nil {
			s.Logger.Warn("scheduler could not queue a run", "source", src.ID, "err", err)
		}
	}
}

// env builds what connectors may use from the current config.
func (s *Scheduler) env(cfg *config.Config) (Env, []string) {
	// Every hop of every request (redirects included) takes a slot of its real
	// destination, so no host:port ever has more than HostConcurrency requests
	// open, whichever source's url led there.
	env := Env{HTTP: gatedFetcher{s.HTTP, s.hosts}, Now: s.Now, Secret: s.Secret}
	var secrets []string
	pick := func(name string, enabled bool, ref config.SecretRef) string {
		if !enabled || ref == "" {
			return ""
		}
		v, ok := s.Secret(ref)
		if !ok {
			s.Logger.Warn("an integration key is not available to the worker; the request is sent without it")
			return ""
		}
		// A source-bound secret ("<origin> <credential>") may go only to the
		// origin written in it; the integrations send their key to the official
		// API host. A config that points an integration at one is refused, so a
		// compromised web cannot use it to move a source credential elsewhere.
		// Real NVD keys and GitHub tokens never take this form, nor contain
		// whitespace or "://", so any value that does is refused as well: a
		// malformed source secret (leading space, tab, an origin with a path)
		// must not slip through just because SplitBound rejects its shape.
		if looksSourceBound(v) && !broken("intbound") {
			s.Logger.Warn("an integration key is a source-bound secret and is not used; the request is sent without it", "integration", name)
			return ""
		}
		secrets = append(secrets, v)
		return v
	}
	env.NVDKey = pick("nvd", cfg.Integrations.NVD.Enabled, cfg.Integrations.NVD.APIKey)
	env.GitHubToken = pick("github", cfg.Integrations.GitHub.Enabled, cfg.Integrations.GitHub.Token)
	return env, secrets
}

// poll runs one source once and records the outcome.
func (s *Scheduler) poll(ctx context.Context, args PollArgs) {
	src, ok := s.activeSource(args.SourceID)
	if !ok {
		return
	}
	cfg := s.Config()
	conn, err := ConnectorFor(src.Type)
	if err != nil {
		s.Logger.Warn("source has no connector", "source", src.ID, "type", src.Type)
		return
	}
	st, err := loadState(ctx, s.Pool, src.ID)
	if err != nil {
		s.Logger.Warn("could not read source state", "source", src.ID, "err", err)
		return
	}
	key := fetchKey(src)
	if st.FetchKey != key { // the address changed: nothing stored applies to it
		st.ETag, st.LastModified, st.Cursor = "", "", ""
	}
	run, err := startRun(ctx, s.Pool, src.ID)
	if err != nil {
		s.Logger.Warn("could not record a run", "source", src.ID, "err", err)
		return
	}
	env, secrets := s.env(cfg)
	if src.Auth != nil {
		if v, ok := s.Secret(src.Auth.Secret); ok {
			secrets = append(secrets, v)
			if _, cred, bound := SplitBound(v); bound {
				secrets = append(secrets, cred)
			}
		}
	}

	fetchCtx, cancel := context.WithTimeout(ctx, runTimeout-10*time.Second)
	res, ferr := safeFetch(fetchCtx, conn, env, src, State{ETag: st.ETag, LastModified: st.LastModified, Cursor: st.Cursor})
	cancel()
	if ctx.Err() != nil { // shutting down: leave the run open; startup closes it
		return
	}

	out := runOutcome{}
	next := st
	next.FetchKey = key
	success := false
	var retryAfter time.Duration
	switch {
	case ferr != nil:
		out.Status = "error"
		var se *egress.StatusError
		if errors.As(ferr, &se) {
			out.HTTPStatus = se.Code
			retryAfter = se.RetryAfter
			if broken("retryafter-zero") && retryAfter >= egress.MaxRetryAfter {
				retryAfter = 0 // the old behaviour for a very long Retry-After
			}
			if se.Code == 429 {
				out.Status = "rate_limited"
			}
		}
		out.Error = Describe(ferr)
		if broken("shortsecret") {
			// The old behaviour: the server's content type is quoted in the
			// error and short secrets are not redacted.
			var cte *egress.ContentTypeError
			if errors.As(ferr, &cte) {
				out.Error += ": " + cte.Type
			}
			out.Error = redactMin4(out.Error, secrets...)
		} else if !broken("leak") {
			out.Error = redact(out.Error, secrets...)
		} else if src.Auth != nil {
			if h, herr := authHeaders(env, src, FetchURL(src)); herr == nil {
				out.Error += " " + h[src.Auth.Header]
			}
		}
		if len(out.Error) > maxError {
			out.Error = out.Error[:maxError]
		}
		next.Failures++
	case res.NotModified:
		out.Status, out.HTTPStatus = "not_modified", res.HTTPStatus
		success = true
	default:
		out.Status, out.HTTPStatus = "ok", res.HTTPStatus
		success = true
	}

	if success && !res.NotModified {
		ing, ierr := s.Pipeline.Ingest(ctx, src, res.Items)
		out.New, out.Dup = ing.New, ing.Dup
		if ierr != nil {
			out.Status, out.Error, success = "error", redact(Describe(ierr), secrets...), false
			next.Failures++
			if len(out.Error) > maxError {
				out.Error = out.Error[:maxError]
			}
		} else {
			next.ETag, next.LastModified = res.ETag, res.LastModified
			if res.CursorSet {
				next.Cursor = res.Cursor
			}
			if broken("conditional") {
				next.ETag, next.LastModified = "", ""
			}
			if ing.New > 0 {
				s.Pipeline.Publish(ctx, Change{Kind: "items", SourceID: src.ID, New: ing.New, IDs: ing.IDs})
			}
		}
	}

	interval := s.interval(src)
	finished := s.Now()
	var delay time.Duration
	if success {
		next.Failures, next.Health = 0, "healthy"
		if broken("norecover") && st.Health == "unhealthy" {
			next.Health = "unhealthy"
		}
		delay = Jitter(interval, s.Random())
	} else {
		if next.Failures >= UnhealthyAfter && !broken("unhealthy") {
			next.Health = "unhealthy"
		}
		delay = Jitter(Backoff(interval, next.Failures), s.Random())
		if !broken("jittercap") && !broken("nocap") {
			delay = min(delay, BackoffLimit(interval))
		}
		if !broken("retryafter") {
			if ra := min(retryAfter, MaxBackoff); ra > delay {
				delay = ra
			}
		}
	}
	nextRun := finished.Add(delay)
	next.NextRunAt = &nextRun
	out.Finished, out.Next = finished, nextRun
	if err := saveState(ctx, s.Pool, src.ID, next, success, finished); err != nil {
		s.Logger.Warn("could not save source state", "source", src.ID, "err", err)
	}
	if err := finishRun(ctx, s.Pool, run, out); err != nil {
		s.Logger.Warn("could not record the end of a run", "source", src.ID, "err", err)
	}
	s.Pipeline.Publish(ctx, Change{Kind: "source", SourceID: src.ID})
	s.Logger.Info("source run", "source", src.ID, "status", out.Status, "http", out.HTTPStatus,
		"new", out.New, "dup", out.Dup, "failures", next.Failures, "health", next.Health, "manual", args.Manual)
}

// schedulable reports whether a source is to be run on its schedule: it is
// enabled (the broken build for the end-to-end suite also runs disabled ones).
func schedulable(src config.Source) bool { return src.Enabled || broken("disabled") }

// activeSource returns the source if it is in the current config and enabled.
func (s *Scheduler) activeSource(id string) (config.Source, bool) {
	cfg := s.Config()
	if cfg == nil {
		return config.Source{}, false
	}
	src, ok := cfg.SourceByID(id)
	if !ok || !schedulable(src) {
		return config.Source{}, false
	}
	return src, true
}

// safeFetch runs a connector and turns a panic (a parser given hostile input)
// into an error.
func safeFetch(ctx context.Context, c Connector, env Env, src config.Source, st State) (res *Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = nil, parseErr("the response could not be parsed (parser failure)")
		}
	}()
	return c.Fetch(ctx, env, src, st)
}

// hostLimiter caps concurrent requests per destination (the canonical
// host:port, see egress.Destination). It is the egress client's Gate: a request,
// and each hop of a redirect chain, holds one slot of the host:port it is really
// sent to. A destination's bucket exists only while a request holds or awaits a
// slot there, so hostile redirects to ever new names cannot grow the map.
type hostLimiter struct {
	limit int
	mu    sync.Mutex
	sems  map[string]*hostBucket
}

type hostBucket struct {
	slots chan struct{}
	users int // requests holding or waiting for a slot
}

// Enter takes a slot of hostPort, waiting for one if the host is busy.
func (h *hostLimiter) Enter(ctx context.Context, hostPort string) (leave func(), err error) {
	h.mu.Lock()
	b := h.sems[hostPort]
	if b == nil {
		b = &hostBucket{slots: make(chan struct{}, h.limit)}
		h.sems[hostPort] = b
	}
	b.users++
	h.mu.Unlock()
	release := func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if b.users--; b.users == 0 && !broken("bucket-leak") {
			delete(h.sems, hostPort)
		}
	}
	select {
	case b.slots <- struct{}{}:
		return func() { <-b.slots; release() }, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}

// gatedFetcher sends every request through a Gate.
type gatedFetcher struct {
	inner Fetcher
	gate  egress.Gate
}

func (g gatedFetcher) Do(ctx context.Context, r egress.Request) (*egress.Response, error) {
	if r.Gate == nil {
		r.Gate = g.gate
		if broken("gate-first-hop") {
			r.Gate = &firstHopOnly{inner: g.gate} // the old behaviour: only the first URL counts
		}
	}
	return g.inner.Do(ctx, r)
}

// firstHopOnly gates the first destination of a request and waves every redirect
// through. It exists only for the suite's broken build.
type firstHopOnly struct {
	inner egress.Gate
	n     int
}

func (f *firstHopOnly) Enter(ctx context.Context, hostPort string) (func(), error) {
	f.n++
	if f.n > 1 {
		return func() {}, nil
	}
	return f.inner.Enter(ctx, hostPort)
}
