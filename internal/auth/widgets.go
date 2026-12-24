package auth

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/grouping"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The widget data API (design §8.2). One read-only endpoint per widget kind,
// GET /api/widgets/{kind}, for a signed-in user with a full session (the same
// middleware as every other route). Every endpoint takes the shared filters
// below as query parameters and answers JSON; nothing here writes. All SQL is
// parameterised, the time window is capped at 30 days, every list is capped
// and every query has a deadline. Each kind has its own route pattern, so
// each has its own rate-limit bucket: a dashboard with many widgets does not
// use up one shared allowance.
//
// Shared filters (a widget's `filters` map in the config file, sent by the
// page as query parameters):
//
//	window     a duration back from now, 1h to 30d (default 24h)
//	sources    source ids, repeated (at most 32)
//	severity   critical, high, medium, low, none (repeated): the band of the
//	           item's highest CVSS over the CVEs it mentions; none = no CVSS
//	keywords   words in the title, repeated (at most 8, 64 characters each; any)
//	kev_only   true: only items that mention a CVE in the KEV catalog
//	mode       grouping mode override (emerging only): cve+title, actor, none
//
// There is no tags filter: no item carries tag data yet, so it is left out
// (design §8.2 says so too: "tags, if the data exists").
const (
	widgetMinWindow = time.Hour
	widgetDefWindow = 24 * time.Hour
	widgetMaxList   = 50
	widgetDefList   = 10
	widgetTimeout   = 8 * time.Second
	// widgetScanItems is how many of the newest items the emerging-threats
	// widget groups: it shows the newest groups, and grouping the whole window
	// would be slow on a busy database.
	widgetScanItems    = 2000
	widgetMaxKeywords  = 8
	widgetMaxKeywordLn = 64
	widgetMaxSources   = config.MaxFilterKeys
	widgetMaxCVEs      = config.MaxFilterKeys
)

// widgetKinds are the endpoints. "items" is not a widget: it is the list
// behind Count's expansion and the timeline's bars.
var widgetKinds = []string{"emerging", "top-list", "count", "timeline", "severity", "kev", "watchlist", "cve-tracker", "actors", "techniques", "ioc-summary", "source-health", "social", "most-discussed", "llm-usage", "items"}

var severityBands = []string{"critical", "high", "medium", "low", "none"}

var cveIDRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

// widgetRoutes registers the widget endpoints (one contiguous block).
func (s *Service) widgetRoutes() {
	for _, kind := range widgetKinds {
		s.route("GET /api/widgets/"+kind, "full", func(q *request) { q.widget(kind) })
	}
}

type widgetFilters struct {
	window    time.Duration
	sources   []string
	severity  []string
	keywords  []string // lower case, as LIKE patterns
	cves      []string
	kevOnly   bool
	watchOnly bool
	expand    bool
	mode      string
	rankBy    string
	bucket    string
	stackBy   string
	limit     int
	from, to  time.Time // items: one timeline bucket
	series    string    // items: one severity band or source of that bucket
}

// parseWidgetFilters reads and bounds the query. msg is the 400 answer when
// something is out of bounds.
func parseWidgetFilters(kind string, v url.Values) (f widgetFilters, msg string) {
	f.window = widgetDefWindow
	if w := v.Get("window"); w != "" {
		d, err := config.ParseDuration(w)
		if err != nil || time.Duration(d) < widgetMinWindow || time.Duration(d) > grouping.MaxWindow {
			return f, "window must be a duration from 1h to 30d"
		}
		f.window = time.Duration(d)
	}
	list := func(key string, most, maxLen int) ([]string, bool) {
		vals := v[key]
		if len(vals) > most {
			return nil, false
		}
		out := make([]string, 0, len(vals))
		for _, s := range vals {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if utf8.RuneCountInString(s) > maxLen {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	var ok bool
	if f.sources, ok = list("sources", widgetMaxSources, 128); !ok {
		return f, "sources: at most 32 ids of at most 128 characters"
	}
	if f.severity, ok = list("severity", len(severityBands), 16); !ok {
		return f, "severity must be critical, high, medium, low or none"
	}
	for _, b := range f.severity {
		if !contains(severityBands, b) {
			return f, "severity must be critical, high, medium, low or none"
		}
	}
	kws, ok := list("keywords", widgetMaxKeywords, widgetMaxKeywordLn)
	if !ok {
		return f, "keywords: at most 8 words of at most 64 characters"
	}
	for _, k := range kws {
		f.keywords = append(f.keywords, "%"+likeEscape(strings.ToLower(k))+"%")
	}
	if f.cves, ok = list("cves", widgetMaxCVEs, 20); !ok {
		return f, "cves: at most 32 ids"
	}
	for i, c := range f.cves {
		f.cves[i] = strings.ToUpper(c)
		if !cveIDRe.MatchString(f.cves[i]) {
			return f, "cves must look like CVE-2026-12345"
		}
	}
	f.kevOnly = v.Get("kev_only") == "true"
	f.watchOnly = v.Get("watchlist_only") == "true"
	f.expand = v.Get("expand") == "true"
	f.mode = strings.ReplaceAll(v.Get("mode"), " ", "+") // an unescaped "+" reads as a space
	if f.mode != "" && !grouping.ValidMode(f.mode) {
		return f, "mode must be cve+title, actor or none"
	}
	f.limit = widgetDefList
	if l := v.Get("limit"); l != "" {
		n, ok := atoiBounded(l, 1, widgetMaxList)
		if !ok {
			return f, "limit must be between 1 and 50"
		}
		f.limit = n
	}
	f.rankBy = v.Get("rank_by")
	if f.rankBy == "" {
		f.rankBy = "newest"
	}
	switch f.rankBy {
	case "newest", "cvss", "epss", "source_count", "ioc_count", "discussed":
	default:
		if kind == "top-list" {
			return f, "rank_by must be newest, cvss, epss, source_count, ioc_count or discussed"
		}
	}
	f.bucket = v.Get("bucket")
	switch f.bucket {
	case "", "hour", "day":
	default:
		return f, "bucket must be hour or day"
	}
	f.stackBy = v.Get("stack_by")
	switch f.stackBy {
	case "":
		f.stackBy = "severity"
	case "severity", "source":
	default:
		return f, "stack_by must be severity or source"
	}
	if kind == "items" {
		for key, dst := range map[string]*time.Time{"from": &f.from, "to": &f.to} {
			if s := v.Get(key); s != "" {
				t, err := time.Parse(time.RFC3339, s)
				if err != nil {
					return f, key + " must be an RFC 3339 time"
				}
				*dst = t
			}
		}
		if (f.from.IsZero()) != (f.to.IsZero()) || (!f.from.IsZero() && (!f.to.After(f.from) || f.to.Sub(f.from) > 31*24*time.Hour)) {
			return f, "from and to must be given together, to after from, at most 31 days apart"
		}
		f.series = v.Get("series")
		if utf8.RuneCountInString(f.series) > 128 {
			return f, "series is too long"
		}
	}
	return f, ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// qb collects the arguments of one statement and hands out their placeholders.
type qb struct{ args []any }

func (b *qb) add(v any) string {
	b.args = append(b.args, v)
	return "$" + strconv.Itoa(len(b.args))
}

// cvssOf and kevOf are the per-item metrics written as correlated
// subqueries on the item alias a (used where the item row is read directly).
func cvssOf(a string) string {
	return "(SELECT max(greatest(c.cvss_v3, c.cvss_v4)) FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id WHERE ic.item_id = " + a + ".id)"
}
func kevOf(a string) string {
	return "EXISTS (SELECT 1 FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id WHERE ic.item_id = " + a + ".id AND c.kev)"
}

// bandOf is the severity band of a CVSS score expression.
func bandOf(x string) string {
	return "CASE WHEN " + x + " >= 9 THEN 'critical' WHEN " + x + " >= 7 THEN 'high' WHEN " + x + " >= 4 THEN 'medium' WHEN " + x + " > 0 THEN 'low' ELSE 'none' END"
}

// itemConds are the filters that need nothing but the item row: sources
// (the item's own source or any other that carried it), keywords and the
// watchlist.
func (f *widgetFilters) itemConds(a string, b *qb) []string {
	var c []string
	if len(f.sources) > 0 && !sources.Broken("wgt-nosource") {
		p := b.add(f.sources)
		c = append(c, fmt.Sprintf("(%[1]s.source_id = ANY(%[2]s) OR EXISTS (SELECT 1 FROM tt.item_sources s WHERE s.item_id = %[1]s.id AND s.source_id = ANY(%[2]s)))", a, p))
	}
	if len(f.keywords) > 0 {
		c = append(c, fmt.Sprintf("%s.title_norm LIKE ANY(%s)", a, b.add(f.keywords)))
	}
	if f.watchOnly {
		c = append(c, fmt.Sprintf("EXISTS (SELECT 1 FROM tt.item_watch w WHERE w.item_id = %s.id)", a))
	}
	return c
}

// metricConds are the filters on an item's CVSS band and KEV flag, written
// over the given column expressions.
func (f *widgetFilters) metricConds(band, kev string, b *qb) []string {
	var c []string
	if len(f.severity) > 0 && !sources.Broken("wgt-nosev") {
		c = append(c, fmt.Sprintf("%s = ANY(%s)", band, b.add(f.severity)))
	}
	if f.kevOnly && !sources.Broken("wgt-nokev") {
		c = append(c, kev)
	}
	return c
}

// scoped is the WITH clause every item widget starts from: the items stored in
// [since, until) that the user has not hidden and that pass the filters, each
// with its highest CVSS, highest EPSS, KEV flag and severity band. The result
// is the CTE "f".
func (f *widgetFilters) scoped(b *qb, since, until time.Time, user int64) string {
	conds := []string{
		"i.fetched_at >= " + b.add(since),
		"i.fetched_at < " + b.add(until),
		"NOT EXISTS (SELECT 1 FROM tt.item_marks m WHERE m.user_id = " + b.add(user) + " AND m.item_id = i.id AND m.hidden)",
	}
	conds = append(conds, f.itemConds("i", b)...)
	outer := f.metricConds("s.band", "s.kev", b)
	where := ""
	if len(outer) > 0 {
		where = " WHERE " + strings.Join(outer, " AND ")
	}
	return `WITH s AS (
		SELECT i.id, i.fetched_at, i.source_id, i.title, cv.cvss, cv.epss, cv.kev, ` + bandOf("cv.cvss") + ` AS band
		  FROM tt.items i
		  LEFT JOIN LATERAL (SELECT max(greatest(c.cvss_v3, c.cvss_v4)) AS cvss, max(c.epss) AS epss, coalesce(bool_or(c.kev), false) AS kev
		                       FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id WHERE ic.item_id = i.id) cv ON true
		 WHERE ` + strings.Join(conds, " AND ") + `
	), f AS (SELECT * FROM s` + where + `) `
}

// itemsCfg reads the config file the items API was enabled with.
func (q *request) itemsCfg() *config.Config {
	api := q.s.items
	if api == nil {
		jsonError(q.w, 503, "widgets are unavailable")
		return nil
	}
	raw, err := os.ReadFile(api.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return nil
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		jsonError(q.w, 409, "configuration is invalid")
		return nil
	}
	return cfg
}

// widget answers GET /api/widgets/{kind}.
func (q *request) widget(kind string) {
	q.w.Header().Set("Cache-Control", "no-store")
	// Only two widgets need the config file (the grouping defaults, the list of
	// sources); the others do not read or check it on every request.
	var cfg *config.Config
	if kind == "emerging" || kind == "source-health" || kind == "social" || kind == "llm-usage" {
		if cfg = q.itemsCfg(); cfg == nil {
			return
		}
	} else if q.s.items == nil {
		jsonError(q.w, 503, "widgets are unavailable")
		return
	}
	f, msg := parseWidgetFilters(kind, q.r.URL.Query())
	if msg != "" {
		jsonError(q.w, 400, msg)
		return
	}
	// Emerging threats follow the configured grouping window unless the widget
	// names one.
	if kind == "emerging" && q.r.URL.Query().Get("window") == "" {
		f.window = min(time.Duration(cfg.Grouping.Window), grouping.MaxWindow)
	}
	ctx, cancel := context.WithTimeout(q.r.Context(), widgetTimeout)
	defer cancel()
	now := time.Now()
	var out any
	var err error
	switch kind {
	case "emerging":
		out, err = q.widgetEmerging(ctx, f, cfg, now)
	case "top-list":
		out, err = q.widgetTopList(ctx, f, now)
	case "count":
		out, err = q.widgetCount(ctx, f, now)
	case "timeline":
		out, err = q.widgetTimeline(ctx, f, now)
	case "severity":
		out, err = q.widgetSeverity(ctx, f, now)
	case "kev":
		out, err = q.widgetKEV(ctx, f, now)
	case "watchlist":
		out, err = q.widgetWatchlist(ctx, f, now)
	case "cve-tracker":
		out, err = q.widgetCVETracker(ctx, f, now)
	case "actors":
		out, err = q.widgetActors(ctx, f, now)
	case "techniques":
		out, err = q.widgetTechniques(ctx, f, now)
	case "ioc-summary":
		out, err = q.widgetIOCSummary(ctx, f, now)
	case "source-health":
		out, err = q.widgetSourceHealth(ctx, f, cfg, now)
	case "social":
		out, err = q.widgetSocial(ctx, f, cfg, now)
	case "llm-usage":
		out, err = q.widgetLLM(ctx, cfg)
	case "most-discussed":
		out, err = q.widgetMostDiscussed(ctx, f, now)
	case "items":
		out, err = q.widgetItems(ctx, f, now)
	}
	if err != nil {
		q.s.logger.Warn("widget data could not be read", "widget", kind)
		jsonError(q.w, 503, "widget data unavailable")
		return
	}
	jsonOK(q.w, out)
}
