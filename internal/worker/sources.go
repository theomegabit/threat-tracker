package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// runSources runs the source scheduler on the worker's database pool until ctx
// ends. Every fetch goes through the egress client, which talks only to the
// egress proxy; without a proxy configured the scheduler does not start (it
// never falls back to a direct connection).
func runSources(ctx context.Context, logger *slog.Logger, version string, pool *pgxpool.Pool, watcher *config.Watcher, vault *sealedVault) {
	client, err := egress.NewFromEnv(version)
	if err != nil {
		logger.Error("sources are not running: the worker has no egress proxy", "err", err)
		return
	}
	scale, tick := sources.E2ETiming()
	s := &sources.Scheduler{
		Pool:   pool,
		Logger: logger,
		HTTP:   client,
		Config: func() *config.Config {
			cfg, _ := watcher.Current()
			return cfg
		},
		Secret:    vault.secret,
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
