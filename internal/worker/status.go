package worker

import (
	"context"
	"encoding/json"
	"log/slog"
	"sort"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// statusEvery is how often the worker refreshes its heartbeat in
// tt.worker_status. web treats a heartbeat older than a few of these as
// "locked or not running" (internal/auth StaleWorker).
const statusEvery = 5 * time.Second

// maxUnresolvedPaths caps the paths a secrets test lists.
const maxUnresolvedPaths = 50

// secretsTestDetail is what a secrets test records: counts and the YAML paths
// of the references the worker does not hold, never a reference or a value.
type secretsTestDetail struct {
	Provider   string   `json:"provider"`
	Total      int      `json:"total"`
	Resolved   int      `json:"resolved"`
	Unresolved []string `json:"unresolved"`
	// More counts unresolved paths beyond the listed ones.
	More int `json:"more,omitempty"`
}

// runStatus keeps tt.worker_status current until ctx ends: the heartbeat, the
// locked flag, and the answer to a pending secrets test request.
func runStatus(ctx context.Context, logger *slog.Logger, pool *pgxpool.Pool, locked *atomic.Bool, current func() *config.Config, held func(config.SecretRef) bool) {
	t := time.NewTicker(statusEvery)
	defer t.Stop()
	lastErr := ""
	for {
		err := statusOnce(ctx, pool, locked.Load(), current, held)
		if err != nil && ctx.Err() == nil && err.Error() != lastErr {
			logger.Warn("worker status not recorded; will retry", "err", err)
		}
		if err != nil {
			lastErr = err.Error()
		} else {
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func statusOnce(ctx context.Context, pool *pgxpool.Pool, isLocked bool, current func() *config.Config, held func(config.SecretRef) bool) error {
	if _, err := pool.Exec(ctx, `INSERT INTO tt.worker_status (only_row, heartbeat_at, locked) VALUES (true, now(), $1)
		ON CONFLICT (only_row) DO UPDATE SET heartbeat_at = now(), locked = EXCLUDED.locked`, isLocked); err != nil {
		return err
	}
	// Take the pending request (if any) and answer it. A locked worker answers
	// too: it reports what it still holds.
	tag, err := pool.Exec(ctx, `DELETE FROM tt.secrets_test_requests WHERE only_row`)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	detail := testSecrets(current(), held)
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	ok := !isLocked && detail.Resolved == detail.Total
	_, err = pool.Exec(ctx, `UPDATE tt.worker_status SET secrets_test_at = now(), secrets_test_ok = $1, secrets_test_detail = $2 WHERE only_row`, ok, raw)
	return err
}

// testSecrets checks every secret reference in cfg against what the worker
// holds in memory.
func testSecrets(cfg *config.Config, held func(config.SecretRef) bool) secretsTestDetail {
	d := secretsTestDetail{Unresolved: []string{}}
	if cfg == nil {
		return d
	}
	d.Provider = cfg.Secrets.Provider
	var missing []string
	for _, use := range config.Refs(cfg) {
		if use.Ref == "" {
			continue // an optional secret field left empty is not a reference
		}
		d.Total++
		if held(use.Ref) {
			d.Resolved++
		} else {
			missing = append(missing, use.Path)
		}
	}
	sort.Strings(missing)
	if len(missing) > maxUnresolvedPaths {
		d.More = len(missing) - maxUnresolvedPaths
		missing = missing[:maxUnresolvedPaths]
	}
	d.Unresolved = append(d.Unresolved, missing...)
	return d
}
