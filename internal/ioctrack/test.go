package ioctrack

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// The Test button of a provider card. web holds no key and has no way out, so
// it queues "ioc:<provider>" in tt.integration_test_requests (the integrations
// use the same queue for their own ids) and the worker runs one lookup of a
// fixed public indicator: the same checks, per-minute limit and daily cap as a
// scheduled lookup. The result kept is the verdict and two counts, or the fixed
// error category; nothing the provider said.

const (
	testTick = 2 * time.Second
	// testConfigGrace is how long a request waits for this worker to read the
	// configuration web saw.
	testConfigGrace = 15 * time.Second
	// TestPrefix starts the queue and state ids of the lookup providers.
	TestPrefix = "ioc:"
)

func (m *Manager) drainTests(ctx context.Context) {
	// Look before deleting: a delete that finds nothing still fires the
	// statement trigger that keeps the queue's counter.
	var pending bool
	if err := m.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tt.integration_test_requests WHERE integration_id LIKE 'ioc:%')`).Scan(&pending); err != nil || !pending {
		if err != nil && ctx.Err() == nil {
			m.Logger.Warn("ioc provider test requests could not be read", "err", err)
		}
		return
	}
	rows, err := m.Pool.Query(ctx, `DELETE FROM tt.integration_test_requests WHERE integration_id IN (
		SELECT integration_id FROM tt.integration_test_requests WHERE integration_id LIKE 'ioc:%'
		 ORDER BY requested_at LIMIT 5 FOR UPDATE SKIP LOCKED)
		RETURNING integration_id, requested_at`)
	if err != nil {
		if ctx.Err() == nil {
			m.Logger.Warn("ioc provider test requests could not be read", "err", err)
		}
		return
	}
	type request struct {
		id string
		at time.Time
	}
	reqs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (request, error) {
		var q request
		return q, r.Scan(&q.id, &q.at)
	})
	if err != nil {
		return
	}
	for _, q := range reqs {
		m.runTest(ctx, q.id, q.at)
	}
}

func (m *Manager) runTest(ctx context.Context, id string, requestedAt time.Time) {
	var p LookupProvider
	for _, x := range m.provs {
		if TestPrefix+x.ID() == id {
			p = x
		}
	}
	if p == nil {
		return // not a provider of this build: dropped, no state row
	}
	cfg := m.cfg()
	result := "disabled"
	if cfg != nil && cfg.IOCTracker.Enabled {
		if st := p.Settings(cfg); st.Enabled {
			result = m.test(ctx, p, st)
		}
	}
	if age := time.Since(requestedAt); result == "disabled" && age >= 0 && age < testConfigGrace {
		_, err := m.Pool.Exec(ctx, `INSERT INTO tt.integration_test_requests (integration_id, requested_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, requestedAt)
		if err != nil && ctx.Err() == nil {
			m.Logger.Warn("an ioc provider test request could not be requeued", "provider", p.ID(), "err", err)
		}
		return
	}
	_, err := m.Pool.Exec(ctx, `INSERT INTO tt.integration_state (integration_id, last_test_at, last_test_result)
		VALUES ($1, now(), $2)
		ON CONFLICT (integration_id) DO UPDATE SET last_test_at = now(), last_test_result = $2`, id, result)
	if err != nil && ctx.Err() == nil {
		m.Logger.Warn("an ioc provider test result could not be recorded", "provider", p.ID(), "err", err)
	}
}

func (m *Manager) test(ctx context.Context, p LookupProvider, st Settings) string {
	if !m.allow(ctx, p.ID(), st) {
		return "cap: no allowance left (daily cap or per-minute limit)"
	}
	cfg := m.cfg()
	if cfg == nil || !cfg.IOCTracker.Enabled || !p.Settings(cfg).Enabled {
		return "disabled"
	}
	res, err := m.call(ctx, cfg, p, testIndicator(p.ID()))
	if err != nil {
		return describe(err)
	}
	verdict := res.Verdict
	switch verdict {
	case VerdictMalicious, VerdictSuspicious, VerdictBenign:
	default:
		verdict = VerdictUnknown
	}
	return fmt.Sprintf("ok: %s, %d tags, %d related", verdict, len(clean(res.Tags, 50, 100)), len(clean(res.Related, 50, 200)))
}
