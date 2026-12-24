package llm

import (
	"context"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The monthly token budget of a provider (design §11.1). Before a call the
// worst case it can cost is reserved, in one statement, so calls can never
// overshoot the budget; after it the reservation is replaced by what the
// provider reported. A reservation that cannot be saved is a refused call.

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

type reservation struct {
	provider string
	month    time.Time
	budget   int64
	tokens   int64
}

// reserveTokens holds tokens of the provider's budget for this month. A budget
// of 0 means none (a free local model).
func (m *Manager) reserveTokens(ctx context.Context, provider string, budget, tokens int64) (reservation, bool) {
	r := reservation{provider: provider, month: monthStart(m.Now()), budget: budget, tokens: tokens}
	if _, err := m.Pool.Exec(ctx, `INSERT INTO tt.llm_usage (provider, month) VALUES ($1, $2) ON CONFLICT DO NOTHING`, r.provider, r.month); err != nil {
		m.warn(ctx, "the token budget could not be read; the request is not sent", provider, err)
		return r, false
	}
	limit := budget
	if sources.Broken("llm-nobudget") { // fault for the end-to-end suite: the budget is not looked at
		limit = 0
	}
	tag, err := m.Pool.Exec(ctx, `UPDATE tt.llm_usage SET reserved_tokens = reserved_tokens + $3
		WHERE provider = $1 AND month = $2
		  AND ($4 = 0 OR (blocked_budget IS DISTINCT FROM $4 AND input_tokens + output_tokens + reserved_tokens + $3 <= $4))`,
		r.provider, r.month, r.tokens, limit)
	if err != nil {
		m.warn(ctx, "the token budget could not be reserved; the request is not sent", provider, err)
		return r, false
	}
	if tag.RowsAffected() == 0 {
		if _, err := m.Pool.Exec(ctx, `UPDATE tt.llm_usage SET blocked_budget = $3 WHERE provider = $1 AND month = $2`, r.provider, r.month, budget); err != nil {
			m.warn(ctx, "a used-up budget could not be recorded", provider, err)
		}
		return r, false
	}
	return r, true
}

// release gives back a reservation for a request the provider did not bill.
func (m *Manager) release(ctx context.Context, r reservation) {
	m.settle(ctx, r, &Usage{}, false)
}

// settle replaces a reservation with what was used. With no reported usage the
// whole reservation is charged: the request may have been billed.
func (m *Manager) settle(ctx context.Context, r reservation, u *Usage, sent bool) {
	if u == nil {
		u = &Usage{Input: r.tokens}
	}
	calls := 0
	if sent {
		calls = 1
	}
	// The record must survive a shutdown in the middle of a call.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := m.Pool.Exec(ctx, `UPDATE tt.llm_usage SET
			reserved_tokens = GREATEST(reserved_tokens - $3, 0),
			input_tokens = input_tokens + $4, output_tokens = output_tokens + $5, calls = calls + $6,
			blocked_budget = CASE WHEN $7 > 0 AND input_tokens + output_tokens + $4 + $5 >= $7 THEN $7 ELSE blocked_budget END
		WHERE provider = $1 AND month = $2`,
		r.provider, r.month, r.tokens, u.Input, u.Output, calls, r.budget)
	if err != nil {
		m.warn(ctx, "token use could not be recorded", r.provider, err)
	}
}
