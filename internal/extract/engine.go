package extract

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Engine runs extraction for the worker: for items as they are stored, and for
// the items no extractor version has processed yet.
type Engine struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	Config func() *config.Config
	// Ref is the reference data to extract with: the snapshot bundled in the
	// binary (Bundled). It is never replaced while the program runs.
	Ref *RefData

	mu     sync.Mutex
	failed map[int64]bool // items that failed to save; skipped by the backfill
}

// Backfill limits: one tick extracts at most backfillPerTick items and runs at
// most backfillBudget, so a large backlog never starves the rest of the worker.
const (
	backfillBatch   = 20
	backfillPerTick = 200
	backfillBudget  = 20 * time.Second
)

func (e *Engine) options() Options {
	var opt Options
	if cfg := e.Config(); cfg != nil {
		opt.BenignDomains = cfg.Extraction.BenignDomains
	}
	return opt
}

// sourceURL is the address of the source with the given id, for the own-domain
// filter. Built-in sources without a url of their own use their default one.
func (e *Engine) sourceURL(id string) string {
	cfg := e.Config()
	if cfg == nil {
		return ""
	}
	for _, s := range cfg.Sources {
		if s.ID == id {
			return effectiveURL(s)
		}
	}
	return ""
}

func effectiveURL(s config.Source) string {
	if s.URL != "" {
		return s.URL
	}
	switch s.Type {
	case "cisa-kev":
		return sources.DefaultKEVURL
	case "nvd-cve":
		return sources.DefaultNVDURL
	case "github-advisories":
		return sources.DefaultGitHubURL
	}
	return ""
}

// AfterStore is the pipeline hook (sources.Pipeline.AfterStore): it extracts
// the items that were just stored. A failure is logged; the backfill picks the
// item up later.
func (e *Engine) AfterStore(ctx context.Context, src config.Source, ids []int64) {
	rows, err := LoadItems(ctx, e.Pool, ids)
	if err != nil {
		e.Logger.Warn("extraction could not read the new items", "source", src.ID)
		return
	}
	for _, it := range rows {
		if ctx.Err() != nil {
			return
		}
		e.process(ctx, it, effectiveURL(src))
	}
}

// process extracts and saves one item.
func (e *Engine) process(ctx context.Context, it ItemRow, sourceURL string) {
	start := time.Now()
	res, err := Extract(Input{Title: it.Title, HTML: it.HTML, CanonicalURL: it.CanonicalURL, SourceURL: sourceURL},
		e.Ref, e.options())
	if err != nil {
		e.Logger.Warn("extraction failed", "item", it.ID, "err", err)
		e.markFailed(it.ID)
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := Save(sctx, e.Pool, it, res); err != nil {
		e.Logger.Warn("extraction could not save its result", "item", it.ID)
		e.markFailed(it.ID)
		return
	}
	attrs := []any{"item", it.ID, "cves", len(res.CVEs), "techniques", len(res.Techniques), "actors", len(res.Actors),
		"iocs", len(res.IOCs), "ms", time.Since(start).Milliseconds()}
	if res.Truncated {
		e.Logger.Info("extraction truncated by a cap or the time budget", attrs...)
		return
	}
	e.Logger.Debug("extracted", attrs...)
}

func (e *Engine) markFailed(id int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failed == nil {
		e.failed = map[int64]bool{}
	}
	if len(e.failed) < 1000 {
		e.failed[id] = true
	}
}

func (e *Engine) skipList() []int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]int64, 0, len(e.failed))
	for id := range e.failed {
		out = append(out, id)
	}
	return out
}

// BackfillOnce extracts a bounded number of items that the current extractor
// version has not processed, newest first. It returns how many it handled.
func (e *Engine) BackfillOnce(ctx context.Context) (int, error) {
	if broken("no-backfill") {
		return 0, nil
	}
	deadline := time.Now().Add(backfillBudget)
	done := 0
	for done < backfillPerTick && time.Now().Before(deadline) && ctx.Err() == nil {
		rows, err := LoadPending(ctx, e.Pool, Version, backfillBatch, e.skipList())
		if err != nil {
			return done, err
		}
		if len(rows) == 0 {
			break
		}
		for _, it := range rows {
			e.process(ctx, it, e.sourceURL(it.SourceID))
			done++
		}
	}
	return done, nil
}

// RunBackfill runs BackfillOnce every tick until ctx ends. The pass is
// idempotent, so two workers overlapping during a restart only repeat work.
func (e *Engine) RunBackfill(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = 30 * time.Second
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		n, err := e.BackfillOnce(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			e.Logger.Warn("extraction backfill failed; will retry", "err", err)
		case n > 0:
			e.Logger.Info("extraction backfill", "items", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
