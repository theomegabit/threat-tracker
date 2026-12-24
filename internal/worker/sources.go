package worker

import (
	"context"
	"log/slog"
	"math/rand/v2" // nosemgrep: math-random-used -- used only to spread scheduled runs; nothing security-relevant depends on it
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/extract"
	"github.com/theomegabit/threat-tracker/internal/grouping"
	"github.com/theomegabit/threat-tracker/internal/integrations"
	"github.com/theomegabit/threat-tracker/internal/ioctrack"
	"github.com/theomegabit/threat-tracker/internal/llm"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// runSources runs the source scheduler on the worker's database pool until ctx
// ends. Every fetch goes through the egress client, which talks only to the
// egress proxy; without a proxy configured the scheduler does not start (it
// never falls back to a direct connection).
func runSources(ctx context.Context, logger *slog.Logger, version string, pool *pgxpool.Pool, watcher *config.Watcher, vault *sealedVault, groups *grouping.Engine) {
	client, err := egress.NewFromEnv(version)
	if err != nil {
		logger.Error("sources are not running: the worker has no egress proxy", "err", err)
		return
	}
	scale, tick := sources.E2ETiming()
	enricher := &sources.Enricher{
		Pool:   pool,
		Logger: logger,
		HTTP:   client,
		Config: func() *config.Config {
			cfg, _ := watcher.Current()
			return cfg
		},
		Secret:    vault.secret,
		Random:    rand.Float64,
		TimeScale: scale,
		RateScale: sources.E2ERateScale(),
		Tick:      tick,
	}
	// The integration framework: schedules the integrations that have a client,
	// counts every call against its daily cap and runs the Test requests web
	// queues. Disabled or incomplete integrations make no call.
	mgr := &integrations.Manager{
		Pool:   pool,
		Logger: logger,
		HTTP:   client,
		Config: func() *config.Config {
			cfg, _ := watcher.Current()
			return cfg
		},
		Secret:        vault.secret,
		IntervalScale: scale,
		Tick:          tick,
	}
	integrationsDone := make(chan struct{})
	go func() {
		defer close(integrationsDone)
		mgr.Run(ctx)
	}()
	defer func() { <-integrationsDone }()
	// The IOC Tracker: the cross-reference of tracked indicators with the items
	// collected (local, no network) and the re-check scheduler. No lookup
	// provider is registered in a real build; a shared, active, due indicator is
	// looked up only through the egress client, one counted request at a time.
	tracker := &ioctrack.Manager{
		Pool:   pool,
		Logger: logger,
		HTTP:   client,
		Config: func() *config.Config {
			cfg, _ := watcher.Current()
			return cfg
		},
		Secret:        vault.secret,
		IntervalScale: scale,
		Tick:          tick,
	}
	trackerDone := make(chan struct{})
	go func() {
		defer close(trackerDone)
		tracker.Run(ctx)
	}()
	defer func() { <-trackerDone }()
	// The LLM features (design §11): each off by default; nothing is sent until
	// a provider and a feature are on and the warning was acknowledged.
	models := &llm.Manager{
		Pool:   pool,
		Logger: logger,
		HTTP:   client,
		Config: func() *config.Config {
			cfg, _ := watcher.Current()
			return cfg
		},
		Secret:        vault.secret,
		IntervalScale: scale,
		Tick:          tick,
	}
	modelsDone := make(chan struct{})
	go func() {
		defer close(modelsDone)
		models.Run(ctx)
	}()
	defer func() { <-modelsDone }()
	enrichDone := make(chan struct{})
	go func() {
		defer close(enrichDone)
		enricher.Run(ctx)
	}()
	defer func() { <-enrichDone }()
	engine, err := extractionEngine(logger, pool, watcher)
	if err != nil {
		logger.Error("extraction is not running", "err", err)
		return
	}
	go engine.RunBackfill(ctx, tick*20)
	s := &sources.Scheduler{
		Pool:   pool,
		Logger: logger,
		HTTP:   client,
		Config: func() *config.Config {
			cfg, _ := watcher.Current()
			return cfg
		},
		Secret: vault.secret,
		// Extraction first, then the item's groups and watchlist hits.
		AfterStore: func(ctx context.Context, src config.Source, ids []int64) {
			engine.AfterStore(ctx, src, ids)
			groups.AfterStore(ctx, ids)
			tracker.Sweep(ctx, ids)
		},
		TimeScale: scale,
		Tick:      tick,
	}
	// The database may not be reachable yet (or for a while): start again until
	// it works or the worker stops.
	for ctx.Err() == nil {
		logger.Info("source scheduler starting")
		if err := s.Run(ctx); err != nil {
			logger.Warn("source scheduler stopped; will retry", "err", err)
		}
		if !waitForRetry(ctx, 5*time.Second) {
			return
		}
	}
}

// secret returns the in-memory value of a secret reference the worker holds.
func (v *sealedVault) secret(ref config.SecretRef) (string, bool) {
	return v.store.Get(ref)
}

// extractionEngine builds the extraction engine (run for each newly stored item
// and for the backfill). It uses the reference data bundled in the binary and
// nothing else: the data changes only with a release, and the worker makes no
// request to fetch it.
func extractionEngine(logger *slog.Logger, pool *pgxpool.Pool, watcher *config.Watcher) (*extract.Engine, error) {
	ref, err := extract.Bundled()
	if err != nil {
		return nil, err
	}
	cfg := func() *config.Config {
		c, _ := watcher.Current()
		return c
	}
	return &extract.Engine{Pool: pool, Logger: logger, Config: cfg, Ref: ref}, nil
}
