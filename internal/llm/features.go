package llm

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/grouping"
)

type itemRow struct {
	id        int64
	fetchedAt time.Time
	title     string
	source    string
	text      string
}

func (m *Manager) items(ctx context.Context, query string, args ...any) ([]itemRow, error) {
	rows, err := m.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []itemRow
	for rows.Next() {
		var r itemRow
		if err := rows.Scan(&r.id, &r.fetchedAt, &r.title, &r.source, &r.text); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const itemColumns = `i.id, i.fetched_at, i.title, i.source_id, coalesce(i.text_sanitized, '')`

// untried excludes an item that has the feature's result, or was tried too
// often or too recently. $1 is the window's start, $2 the feature, $3 the
// attempt limit and $4 the newest time an earlier attempt may have.
const untried = `
	AND NOT EXISTS (SELECT 1 FROM tt.llm_results r WHERE r.item_id = i.id AND r.feature = $2)
	AND NOT EXISTS (SELECT 1 FROM tt.llm_attempts a WHERE a.item_id = i.id AND a.feature = $2 AND (a.attempts >= $3 OR a.last_at > $4))`

func (m *Manager) untriedArgs(feature string) []any {
	return []any{m.Now().Add(-lookback), feature, maxAttempts, m.Now().Add(-m.scaled(retryAfter))}
}

func (m *Manager) attempted(ctx context.Context, feature string, it itemRow) {
	_, err := m.Pool.Exec(ctx, `INSERT INTO tt.llm_attempts (item_id, item_fetched_at, feature, attempts, last_at) VALUES ($1, $2, $3, 1, $4)
		ON CONFLICT (item_id, feature) DO UPDATE SET attempts = tt.llm_attempts.attempts + 1, last_at = $4`,
		it.id, it.fetchedAt, feature, m.Now())
	if err != nil {
		m.warn(ctx, "an llm attempt could not be recorded", feature, err)
	}
}

// store saves a result with the provider, model and time that made it. It
// stores nothing for an item that is gone.
func (m *Manager) store(ctx context.Context, feature, provider, model string, it itemRow, result any) {
	raw, err := json.Marshal(result)
	if err == nil {
		_, err = m.Pool.Exec(ctx, `INSERT INTO tt.llm_results (item_id, item_fetched_at, feature, provider, model, created_at, result)
			SELECT i.id, i.fetched_at, $2, $3, $4, $5, $6 FROM tt.items i WHERE i.id = $1
			ON CONFLICT (item_id, feature) DO NOTHING`, it.id, feature, provider, strings.TrimSpace(model), m.Now(), raw)
	}
	if err != nil {
		m.warn(ctx, "an llm result could not be stored", feature, err)
	}
}

// ── Summaries: one per group ──────────────────────────────────────────────

func (m *Manager) summaries(ctx context.Context, cfg *config.Config) error {
	f := FeatureOf(cfg, Summaries)
	res, err := grouping.Run(ctx, m.Pool, grouping.Query{Mode: cfg.Grouping.Mode, Since: m.Now().Add(-lookback), Limit: grouping.MaxLimit, NoMarks: true})
	if err != nil {
		return err
	}
	calls := 0
	for _, g := range res.Groups {
		if calls >= batch {
			break
		}
		switch f.Groups {
		case "min-sources":
			if g.SourceCount < f.MinSources {
				continue
			}
		case "watchlist":
			if !slices.ContainsFunc(g.Items, func(i grouping.Item) bool { return i.Watchlist }) {
				continue
			}
		}
		ids := make([]int64, len(g.Items))
		for i, it := range g.Items {
			ids[i] = it.ID
		}
		// A group that already has a summary shares it with its new members,
		// with no call.
		if _, err := m.Pool.Exec(ctx, `
			WITH one AS (SELECT provider, model, created_at, result FROM tt.llm_results
			              WHERE item_id = ANY($1) AND feature = 'summaries' ORDER BY created_at, item_id LIMIT 1),
			     added AS (INSERT INTO tt.llm_results (item_id, item_fetched_at, feature, provider, model, created_at, result)
			               SELECT i.id, i.fetched_at, 'summaries', one.provider, one.model, one.created_at, one.result
			                 FROM tt.items i, one WHERE i.id = ANY($1)
			               ON CONFLICT (item_id, feature) DO NOTHING RETURNING item_id, result)
			UPDATE tt.items i SET summary_llm = added.result->>'summary' FROM added WHERE i.id = added.item_id`, ids); err != nil {
			return err
		}
		// Items the grouping engine has not looked at yet may still join.
		var pending bool
		if err := m.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tt.items WHERE id = ANY($1) AND grouping_epoch = 0)`, ids).Scan(&pending); err != nil {
			return err
		}
		if pending {
			continue
		}
		items, err := m.items(ctx, `SELECT `+itemColumns+` FROM tt.items i WHERE i.id = ANY($5) AND i.fetched_at >= $1`+untried+`
			ORDER BY i.id LIMIT 5`, append(m.untriedArgs(Summaries), ids)...)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			continue
		}
		data := payload{}
		for _, it := range items {
			data.Reports = append(data.Reports, article{Title: it.title, Source: it.source, Text: it.text})
		}
		var answer summaryAnswer
		var raw string
		calls++
		model, provider, ok, err := m.ask(ctx, Summaries, data, func(text string) error {
			raw = text
			a, err := readSummary(text)
			answer = a
			return err
		})
		if errors.Is(err, errStop) {
			return err
		}
		if !ok {
			m.attempted(ctx, Summaries, items[0])
			continue
		}
		if errors.Is(err, errSchema) { // only the broken build gets here
			answer.Summary = raw
		}
		for _, id := range ids {
			m.store(ctx, Summaries, provider, model, itemRow{id: id}, answer)
		}
		if _, err := m.Pool.Exec(ctx, `UPDATE tt.items SET summary_llm = $2 WHERE id = ANY($1)`, ids, answer.Summary); err != nil {
			return err
		}
	}
	return nil
}

// ── Extraction review: suggestions only ───────────────────────────────────

// Indicators between these confidences are worth a second opinion (design
// §11.3: medium-confidence IOCs; §6.3 gives the scale).
const (
	mediumFrom  = 0.40
	mediumBelow = 0.80
	maxReviewed = 30
)

func (m *Manager) review(ctx context.Context, _ *config.Config) error {
	items, err := m.items(ctx, `SELECT `+itemColumns+` FROM tt.items i WHERE i.fetched_at >= $1`+untried+`
		AND (EXISTS (SELECT 1 FROM tt.item_iocs x WHERE x.item_id = i.id AND x.confidence >= $5::real AND x.confidence < $6::real)
		  OR EXISTS (SELECT 1 FROM tt.item_actors x WHERE x.item_id = i.id))
		ORDER BY i.fetched_at DESC, i.id DESC LIMIT $7`,
		append(m.untriedArgs(ExtractionReview), float32(mediumFrom), float32(mediumBelow), batch)...)
	if err != nil {
		return err
	}
	for _, it := range items {
		sent, err := m.candidatesOf(ctx, it.id)
		if err != nil {
			return err
		}
		if len(sent) == 0 {
			continue
		}
		data := payload{Reports: []article{{Title: it.title, Source: it.source, Text: it.text}}, Candidates: sent}
		var answer reviewAnswer
		var raw string
		model, provider, ok, err := m.ask(ctx, ExtractionReview, data, func(text string) error {
			raw = text
			a, err := readReview(text, sent)
			answer = a
			return err
		})
		if errors.Is(err, errStop) {
			return err
		}
		if !ok {
			m.attempted(ctx, ExtractionReview, it)
			continue
		}
		var v any = answer
		if errors.Is(err, errSchema) {
			v = map[string]string{"raw": raw}
		}
		m.store(ctx, ExtractionReview, provider, model, it, v)
	}
	return nil
}

func (m *Manager) candidatesOf(ctx context.Context, id int64) ([]candidate, error) {
	rows, err := m.Pool.Query(ctx, `
		(SELECT 'ioc', c.type, c.value_norm FROM tt.item_iocs x JOIN tt.iocs c ON c.id = x.ioc_id
		  WHERE x.item_id = $1 AND x.confidence >= $2::real AND x.confidence < $3::real ORDER BY c.id LIMIT $4)
		UNION ALL
		(SELECT 'actor', a.kind, a.canonical_name FROM tt.item_actors x JOIN tt.actors a ON a.id = x.actor_id
		  WHERE x.item_id = $1 ORDER BY a.id LIMIT $4)`, id, float32(mediumFrom), float32(mediumBelow), maxReviewed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []candidate
	for rows.Next() {
		c := candidate{Ref: len(out) + 1}
		if err := rows.Scan(&c.Kind, &c.Type, &c.Value); err != nil {
			return nil, err
		}
		if len([]rune(c.Value)) <= 200 {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// ── Tagging ───────────────────────────────────────────────────────────────

func (m *Manager) tagging(ctx context.Context, _ *config.Config) error {
	items, err := m.items(ctx, `SELECT `+itemColumns+` FROM tt.items i WHERE i.fetched_at >= $1`+untried+`
		ORDER BY i.fetched_at DESC, i.id DESC LIMIT $5`, append(m.untriedArgs(Tagging), batch)...)
	if err != nil {
		return err
	}
	for _, it := range items {
		data := payload{Reports: []article{{Title: it.title, Source: it.source, Text: it.text}}}
		var answer tagsAnswer
		var raw string
		model, provider, ok, err := m.ask(ctx, Tagging, data, func(text string) error {
			raw = text
			a, err := readTags(text)
			answer = a
			return err
		})
		if errors.Is(err, errStop) {
			return err
		}
		if !ok {
			m.attempted(ctx, Tagging, it)
			continue
		}
		var v any = answer
		if errors.Is(err, errSchema) {
			v = map[string]string{"raw": raw}
		}
		m.store(ctx, Tagging, provider, model, it, v)
	}
	return nil
}
