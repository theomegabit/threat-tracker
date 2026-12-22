package auth

import (
	"errors"
	"os"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/grouping"
)

// itemAPI is what GET /api/items needs: the config file, for the default mode
// and window.
type itemAPI struct{ path string }

// EnableItems turns on GET /api/items (design §7). It only reads: the web role
// has SELECT on the tables it queries and nothing more. Call it before the
// server starts serving.
func (s *Service) EnableItems(path string) { s.items = &itemAPI{path: path} }

// listItems answers GET /api/items.
//
//	mode    cve+title | actor | none (default: grouping.mode; write "+" as %2B)
//	since   a duration back from now ("24h", "3d"; at most 30d) or an RFC 3339
//	        time within the last 30 days (default: grouping.window)
//	limit   groups per page, 1 to 200 (default 50)
//	cursor  next_cursor of the previous page
func (q *request) listItems() {
	api := q.s.items
	if api == nil {
		jsonError(q.w, 503, "items are unavailable")
		return
	}
	raw, err := os.ReadFile(api.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		jsonError(q.w, 409, "configuration is invalid")
		return
	}
	params := q.r.URL.Query()
	mode := cfg.Grouping.Mode
	// "+" in an unescaped query string reads as a space.
	if v := strings.ReplaceAll(params.Get("mode"), " ", "+"); v != "" && !grouping.Broken("api-mode") {
		mode = v
	}
	if !grouping.ValidMode(mode) {
		jsonError(q.w, 400, "mode must be cve+title, actor or none")
		return
	}
	now := time.Now()
	since := now.Add(-time.Duration(cfg.Grouping.Window))
	if v := params.Get("since"); v != "" {
		if d, err := config.ParseDuration(v); err == nil {
			since = now.Add(-time.Duration(d))
		} else if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = t
		} else {
			jsonError(q.w, 400, "since must be a duration like 24h or a time like 2026-12-01T00:00:00Z")
			return
		}
	}
	if since.After(now) || now.Sub(since) > grouping.MaxWindow {
		jsonError(q.w, 400, "since must be within the last 30 days")
		return
	}
	limit := grouping.DefaultLimit
	if v := params.Get("limit"); v != "" {
		n, ok := atoiBounded(v, 1, grouping.MaxLimit)
		if !ok {
			jsonError(q.w, 400, "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	res, err := grouping.Run(q.r.Context(), q.s.pool, grouping.Query{
		Mode: mode, Since: since, Limit: limit, Cursor: params.Get("cursor"), UserID: q.user.id,
	})
	switch {
	case errors.Is(err, grouping.ErrBadCursor):
		jsonError(q.w, 400, "invalid cursor")
		return
	case err != nil:
		q.s.logger.Warn("items could not be read")
		jsonError(q.w, 503, "items unavailable")
		return
	}
	jsonOK(q.w, res)
}

func atoiBounded(s string, lo, hi int) (int, bool) {
	n := 0
	if s == "" || len(s) > 6 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n >= lo && n <= hi
}
