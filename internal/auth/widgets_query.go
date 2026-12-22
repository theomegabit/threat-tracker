package auth

import (
	"context"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/grouping"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// widgetItem is one item in a widget list. The page links it to /items/{id}.
type widgetItem struct {
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	Source      string    `json:"source"`
	FetchedAt   time.Time `json:"fetched_at"`
	CVSS        *float64  `json:"cvss"`
	EPSS        *float64  `json:"epss"`
	KEV         bool      `json:"kev"`
	SourceCount int       `json:"source_count,omitempty"`
	IOCCount    int       `json:"ioc_count,omitempty"`
	Reasons     []string  `json:"reasons,omitempty"`
}

// itemCols are the columns every item list selects from the scope "f", in the
// order scanItem reads them.
const itemCols = `f.id, f.title, f.source_id, f.fetched_at, f.cvss::float8, f.epss::float8, f.kev`

func scanItems(rows pgx.Rows, extra func(*widgetItem) []any) ([]widgetItem, error) {
	defer rows.Close()
	out := []widgetItem{}
	for rows.Next() {
		var it widgetItem
		dst := []any{&it.ID, &it.Title, &it.Source, &it.FetchedAt, &it.CVSS, &it.EPSS, &it.KEV}
		if extra != nil {
			dst = append(dst, extra(&it)...)
		}
		if err := rows.Scan(dst...); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

type listResult struct {
	Items []widgetItem `json:"items"`
	Total int          `json:"total"`
}

// widgetEmerging answers the emerging-threats widget: the newest groups in the
// grouping mode (the widget's override, else the configured one).
func (q *request) widgetEmerging(ctx context.Context, f widgetFilters, cfg *config.Config, now time.Time) (any, error) {
	mode := cfg.Grouping.Mode
	if f.mode != "" && !sources.Broken("wgt-nomode") {
		mode = f.mode
	}
	b := &qb{}
	b.args = []any{nil, nil, nil} // $1 to $3 are the grouping query's own
	conds := f.itemConds("i", b)
	conds = append(conds, f.metricConds(bandOf(cvssOf("i")), kevOf("i"), b)...)
	extra := ""
	if len(conds) > 0 {
		extra = " AND " + strings.Join(conds, " AND ")
	}
	return grouping.Run(ctx, q.s.pool, grouping.Query{
		Mode: mode, Since: now.Add(-f.window), Limit: f.limit, UserID: q.user.id,
		Extra: extra, ExtraArgs: b.args[3:], ScanLimit: widgetScanItems,
	})
}

// widgetTopList answers the top-list widget for one ranking.
func (q *request) widgetTopList(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	b := &qb{}
	cte := f.scoped(b, now.Add(-f.window), now, q.user.id)
	laterals := `
		CROSS JOIN LATERAL (SELECT count(DISTINCT x) AS n FROM (SELECT f.source_id AS x UNION SELECT s.source_id FROM tt.item_sources s WHERE s.item_id = f.id) u) sc
		CROSS JOIN LATERAL (SELECT count(*) AS n FROM tt.item_iocs ii WHERE ii.item_id = f.id) ic`
	lim := b.add(f.limit)
	var sql string
	switch f.rankBy {
	case "source_count", "ioc_count":
		rank := "sc.n"
		if f.rankBy == "ioc_count" {
			rank = "ic.n"
		}
		sql = cte + `SELECT ` + itemCols + `, sc.n, ic.n FROM f` + laterals + ` WHERE ` + rank + ` > 0
			ORDER BY ` + rank + ` DESC, f.fetched_at DESC, f.id DESC LIMIT ` + lim
	default:
		order, where := "f.fetched_at DESC, f.id DESC", ""
		switch f.rankBy {
		case "cvss":
			order, where = "f.cvss DESC, f.fetched_at DESC, f.id DESC", " WHERE f.cvss IS NOT NULL"
		case "epss":
			order, where = "f.epss DESC, f.fetched_at DESC, f.id DESC", " WHERE f.epss IS NOT NULL"
		}
		sql = cte + `, top AS (SELECT * FROM f` + where + ` ORDER BY ` + order + ` LIMIT ` + lim + `)
			SELECT ` + itemCols + `, sc.n, ic.n FROM top f` + laterals + ` ORDER BY ` + order
	}
	rows, err := q.s.pool.Query(ctx, sql, b.args...)
	if err != nil {
		return nil, err
	}
	items, err := scanItems(rows, func(it *widgetItem) []any { return []any{&it.SourceCount, &it.IOCCount} })
	if err != nil {
		return nil, err
	}
	return map[string]any{"rank_by": f.rankBy, "items": items}, nil
}

// widgetCount answers the count widget: items stored in the last window, the
// same for the period before it, and (with expand) the newest of the current
// ones.
func (q *request) widgetCount(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	cut := now.Add(-f.window)
	prevFrom, prevTo := now.Add(-2*f.window), cut
	if sources.Broken("wgt-countprev") {
		prevFrom, prevTo = prevFrom.Add(-f.window), prevFrom // one period too far back
	}
	b := &qb{}
	cte := f.scoped(b, prevFrom, now, q.user.id)
	c, p1, p2 := b.add(cut), b.add(prevFrom), b.add(prevTo)
	var cur, prev int
	if err := q.s.pool.QueryRow(ctx, cte+`SELECT count(*) FILTER (WHERE fetched_at >= `+c+`),
		count(*) FILTER (WHERE fetched_at >= `+p1+` AND fetched_at < `+p2+`) FROM f`, b.args...).Scan(&cur, &prev); err != nil {
		return nil, err
	}
	out := map[string]any{"count": cur, "previous": prev, "since": cut.UTC(), "previous_since": prevFrom.UTC()}
	if f.expand {
		l, err := q.listScoped(ctx, f, cut, now, "", widgetMaxList)
		if err != nil {
			return nil, err
		}
		out["items"] = l.Items
	}
	return out, nil
}

// listScoped lists the newest items of a scope, optionally one series (a
// severity band or a source) of it.
func (q *request) listScoped(ctx context.Context, f widgetFilters, since, until time.Time, series string, limit int) (*listResult, error) {
	b := &qb{}
	cte := f.scoped(b, since, until, q.user.id)
	where := ""
	if series != "" {
		col := "f.band"
		if f.stackBy == "source" {
			col = "f.source_id"
		}
		where = " WHERE " + col + " = " + b.add(series)
	}
	lim := b.add(limit)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT `+itemCols+`, count(*) OVER () FROM f`+where+` ORDER BY f.fetched_at DESC, f.id DESC LIMIT `+lim, b.args...)
	if err != nil {
		return nil, err
	}
	res := &listResult{}
	var total int
	res.Items, err = scanItems(rows, func(*widgetItem) []any { return []any{&total} })
	if err != nil {
		return nil, err
	}
	res.Total = total
	if len(res.Items) == 0 {
		res.Total = 0
	}
	return res, nil
}

// widgetItems answers the list behind Count's expansion and the timeline's
// bars: the newest items in the window, or in [from, to) when a bar was
// clicked, optionally one series of it.
func (q *request) widgetItems(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	since, until := now.Add(-f.window), now
	if !f.from.IsZero() && !sources.Broken("wgt-nobar") {
		since, until = f.from, f.to
	}
	limit := widgetMaxList
	if q.r.URL.Query().Get("limit") != "" {
		limit = f.limit
	}
	return q.listScoped(ctx, f, since, until, f.series, limit)
}

// ── Timeline and actors ────────────────────────────────────────────────────

func bucketOf(f widgetFilters) string {
	if f.bucket != "" {
		return f.bucket
	}
	if f.window <= 48*time.Hour {
		return "hour"
	}
	return "day"
}

func truncBucket(t time.Time, bucket string) time.Time {
	t = t.UTC()
	if bucket == "hour" {
		return t.Truncate(time.Hour)
	}
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func nextBucket(t time.Time, bucket string) time.Time {
	if bucket == "hour" {
		return t.Add(time.Hour)
	}
	return t.AddDate(0, 0, 1)
}

// bucketStarts lists every bucket start from the one holding since up to now.
func bucketStarts(since, now time.Time, bucket string) []time.Time {
	var out []time.Time
	for t := truncBucket(since, bucket); !t.After(now); t = nextBucket(t, bucket) {
		out = append(out, t)
	}
	return out
}

type timelineBucket struct {
	Start  time.Time      `json:"start"`
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"`
}

// widgetTimeline answers the timeline: items per hour or day, stacked by
// severity band or source. The first bucket starts at the bucket boundary
// before the window's start, so every bar is whole.
func (q *request) widgetTimeline(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	bucket := bucketOf(f)
	starts := bucketStarts(now.Add(-f.window), now, bucket)
	b := &qb{}
	cte := f.scoped(b, starts[0], now, q.user.id)
	key := "f.band"
	if f.stackBy == "source" {
		key = "f.source_id"
	}
	bp := b.add(bucket)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT date_trunc(`+bp+`::text, f.fetched_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', `+key+`, count(*) FROM f GROUP BY 1, 2`, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byStart := map[time.Time]map[string]int{}
	totals := map[string]int{}
	for rows.Next() {
		var at time.Time
		var k string
		var n int
		if err := rows.Scan(&at, &k, &n); err != nil {
			return nil, err
		}
		at = at.UTC()
		if byStart[at] == nil {
			byStart[at] = map[string]int{}
		}
		byStart[at][k] += n
		totals[k] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	keys := severityBands
	if f.stackBy == "source" {
		keys = topKeys(totals, 8)
		for _, m := range byStart { // sources beyond the top eight are one series
			other := 0
			for k, n := range m {
				if !contains(keys, k) {
					other += n
					delete(m, k)
				}
			}
			if other > 0 {
				m["other"] = other
			}
		}
		if len(keys) < len(totals) {
			keys = append(append([]string{}, keys...), "other")
		}
	}
	out := make([]timelineBucket, 0, len(starts))
	for _, s := range starts {
		m := byStart[s]
		if m == nil {
			m = map[string]int{}
		}
		total := 0
		for _, n := range m {
			total += n
		}
		out = append(out, timelineBucket{Start: s, Total: total, Counts: m})
	}
	return map[string]any{"bucket": bucket, "stack_by": f.stackBy, "keys": keys, "buckets": out}, nil
}

// topKeys returns the n keys with the highest totals (ties by name).
func topKeys(totals map[string]int, n int) []string {
	keys := make([]string, 0, len(totals))
	for k := range totals {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if totals[keys[i]] != totals[keys[j]] {
			return totals[keys[i]] > totals[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

type actorSeries struct {
	Name   string `json:"name"`
	Total  int    `json:"total"`
	Counts []int  `json:"counts"`
}

// widgetActors answers the actor-activity widget: mentions per bucket of the
// most mentioned actors.
func (q *request) widgetActors(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	bucket := bucketOf(f)
	starts := bucketStarts(now.Add(-f.window), now, bucket)
	index := map[time.Time]int{}
	for i, s := range starts {
		index[s] = i
	}
	b := &qb{}
	cte := f.scoped(b, starts[0], now, q.user.id)
	bp := b.add(bucket)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT a.canonical_name, date_trunc(`+bp+`::text, f.fetched_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', count(*)
		FROM f JOIN tt.item_actors ia ON ia.item_id = f.id JOIN tt.actors a ON a.id = ia.actor_id GROUP BY 1, 2`, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	series := map[string]*actorSeries{}
	for rows.Next() {
		var name string
		var at time.Time
		var n int
		if err := rows.Scan(&name, &at, &n); err != nil {
			return nil, err
		}
		s := series[name]
		if s == nil {
			s = &actorSeries{Name: name, Counts: make([]int, len(starts))}
			series[name] = s
		}
		if i, ok := index[at.UTC()]; ok {
			s.Counts[i] += n
			s.Total += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	list := make([]*actorSeries, 0, len(series))
	for _, s := range series {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Total != list[j].Total {
			return list[i].Total > list[j].Total
		}
		return list[i].Name < list[j].Name
	})
	keep := 8
	if q.r.URL.Query().Get("limit") != "" {
		keep = f.limit
	}
	if len(list) > keep {
		list = list[:keep]
	}
	return map[string]any{"bucket": bucket, "buckets": starts, "actors": list}, nil
}

// ── Severity, KEV, watchlist, CVE tracker, techniques, IOCs ────────────────

func (q *request) widgetSeverity(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	b := &qb{}
	cte := f.scoped(b, now.Add(-f.window), now, q.user.id)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT band, count(*) FROM f GROUP BY band`, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var band string
		var n int
		if err := rows.Scan(&band, &n); err != nil {
			return nil, err
		}
		counts[band] = n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type band struct {
		Band  string `json:"band"`
		Count int    `json:"count"`
	}
	out := make([]band, 0, len(severityBands))
	for _, name := range severityBands {
		out = append(out, band{name, counts[name]})
	}
	return map[string]any{"bands": out}, nil
}

type kevCVE struct {
	CVE      string    `json:"cve_id"`
	AddedAt  time.Time `json:"kev_added_at"`
	CVSS     *float64  `json:"cvss"`
	EPSS     *float64  `json:"epss"`
	Mentions int       `json:"mentions"`
}

// widgetKEV answers the KEV widget: CVEs added to the catalog today (UTC) and
// within the window. The sources and keywords filters keep only CVEs that a
// matching item mentions.
func (q *request) widgetKEV(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	since := now.Add(-f.window)
	today := truncBucket(now, "day")
	b := &qb{}
	where := "c.kev AND c.kev_added_at >= " + b.add(since)
	if conds := f.itemConds("i", b); len(conds) > 0 {
		where += ` AND EXISTS (SELECT 1 FROM tt.item_cves ic JOIN tt.items i ON i.id = ic.item_id AND i.fetched_at = ic.item_fetched_at
			WHERE ic.cve_id = c.id AND ` + strings.Join(conds, " AND ") + `)`
	}
	// The counts take one more argument than the list does, so each statement
	// gets its own copy (a statement must use every argument it is given).
	cb := &qb{args: append([]any{}, b.args...)}
	todayP := cb.add(today)
	var inWindow, addedToday int
	if err := q.s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE c.kev_added_at >= `+todayP+`) FROM tt.cves c WHERE `+where, cb.args...).Scan(&inWindow, &addedToday); err != nil {
		return nil, err
	}
	lim := b.add(f.limit)
	rows, err := q.s.pool.Query(ctx, `SELECT c.cve_id, c.kev_added_at, greatest(c.cvss_v3, c.cvss_v4)::float8, c.epss::float8,
			(SELECT count(*) FROM tt.item_cves ic WHERE ic.cve_id = c.id)
		FROM tt.cves c WHERE `+where+` ORDER BY c.kev_added_at DESC, c.cve_id LIMIT `+lim, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []kevCVE{}
	for rows.Next() {
		var k kevCVE
		if err := rows.Scan(&k.CVE, &k.AddedAt, &k.CVSS, &k.EPSS, &k.Mentions); err != nil {
			return nil, err
		}
		list = append(list, k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return map[string]any{"added_today": addedToday, "added_window": inWindow, "since": since.UTC(), "cves": list}, nil
}

// widgetWatchlist answers the watchlist widget: items with a watchlist hit
// (a row in tt.item_watch), with the terms that matched.
func (q *request) widgetWatchlist(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	f.watchOnly = true
	b := &qb{}
	cte := f.scoped(b, now.Add(-f.window), now, q.user.id)
	lim := b.add(f.limit)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT `+itemCols+`, count(*) OVER (),
			coalesce((SELECT array_agg(w.reason ORDER BY w.reason) FROM tt.item_watch w WHERE w.item_id = f.id), '{}')
		FROM f ORDER BY f.fetched_at DESC, f.id DESC LIMIT `+lim, b.args...)
	if err != nil {
		return nil, err
	}
	var total int
	items, err := scanItems(rows, func(it *widgetItem) []any { return []any{&total, &it.Reasons} })
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		total = 0
	}
	return listResult{Items: items, Total: total}, nil
}

type trackedCVE struct {
	CVE         string     `json:"cve_id"`
	Known       bool       `json:"known"`
	CVSS        *float64   `json:"cvss"`
	EPSS        *float64   `json:"epss"`
	EPSSPercent *float64   `json:"epss_percentile"`
	KEV         bool       `json:"kev"`
	KEVAddedAt  *time.Time `json:"kev_added_at"`
	Mentions    int        `json:"mentions"`
}

// widgetCVETracker answers the CVE tracker for the CVE ids named in the
// widget's config. The EPSS trend needs a history that is not stored yet, so
// only the current value is given (and the answer says so).
func (q *request) widgetCVETracker(ctx context.Context, f widgetFilters, _ time.Time) (any, error) {
	known := map[string]trackedCVE{}
	if len(f.cves) > 0 {
		rows, err := q.s.pool.Query(ctx, `SELECT c.cve_id, greatest(c.cvss_v3, c.cvss_v4)::float8, c.epss::float8, c.epss_percentile::float8, c.kev, c.kev_added_at,
				(SELECT count(*) FROM tt.item_cves ic WHERE ic.cve_id = c.id)
			FROM tt.cves c WHERE c.cve_id = ANY($1)`, f.cves)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			t := trackedCVE{Known: true}
			if err := rows.Scan(&t.CVE, &t.CVSS, &t.EPSS, &t.EPSSPercent, &t.KEV, &t.KEVAddedAt, &t.Mentions); err != nil {
				return nil, err
			}
			known[t.CVE] = t
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	out := make([]trackedCVE, 0, len(f.cves))
	for _, id := range f.cves {
		if t, ok := known[id]; ok {
			out = append(out, t)
		} else {
			out = append(out, trackedCVE{CVE: id})
		}
	}
	return map[string]any{"cves": out, "epss_trend": nil, "note": "The EPSS trend needs a history of scores, which is not collected yet; the current score is shown."}, nil
}

// widgetTechniques answers the ATT&CK widget: the most mentioned techniques.
func (q *request) widgetTechniques(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	b := &qb{}
	cte := f.scoped(b, now.Add(-f.window), now, q.user.id)
	limit := 15
	if q.r.URL.Query().Get("limit") != "" {
		limit = f.limit
	}
	lim := b.add(limit)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT t.technique_id, count(*) FROM f JOIN tt.item_techniques t ON t.item_id = f.id
		GROUP BY t.technique_id ORDER BY 2 DESC, 1 LIMIT `+lim, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type tech struct {
		ID    string `json:"id"`
		Count int    `json:"count"`
	}
	list := []tech{}
	for rows.Next() {
		var t tech
		if err := rows.Scan(&t.ID, &t.Count); err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	return map[string]any{"techniques": list}, rows.Err()
}

// defang makes an indicator safe to show: it can be read and copied but not
// followed. The page shows it as plain text, never as a link.
func defang(kind, v string) string {
	if utf8.RuneCountInString(v) > 200 {
		v = string([]rune(v)[:200]) + "…"
	}
	if sources.Broken("wgt-nodefang") {
		return v
	}
	switch kind {
	case "url":
		if len(v) >= 4 && strings.EqualFold(v[:4], "http") {
			v = "hxxp" + v[4:]
		}
		v = strings.ReplaceAll(v, "://", "[://]")
		v = strings.ReplaceAll(v, ".", "[.]")
	case "domain", "ipv4", "filename":
		v = strings.ReplaceAll(v, ".", "[.]")
	case "email":
		v = strings.ReplaceAll(strings.ReplaceAll(v, "@", "[@]"), ".", "[.]")
	}
	return v
}

// widgetIOCSummary answers the IOC summary: counts by type and the newest
// indicators, defanged.
func (q *request) widgetIOCSummary(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	type typeCount struct {
		Type  string `json:"type"`
		Count int    `json:"count"`
	}
	b := &qb{}
	cte := f.scoped(b, now.Add(-f.window), now, q.user.id)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT x.type, count(DISTINCT x.id) FROM f JOIN tt.item_iocs ii ON ii.item_id = f.id
		JOIN tt.iocs x ON x.id = ii.ioc_id GROUP BY x.type ORDER BY 2 DESC, 1`, b.args...)
	if err != nil {
		return nil, err
	}
	byType := []typeCount{}
	for rows.Next() {
		var t typeCount
		if err := rows.Scan(&t.Type, &t.Count); err != nil {
			rows.Close()
			return nil, err
		}
		byType = append(byType, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	b = &qb{}
	cte = f.scoped(b, now.Add(-f.window), now, q.user.id)
	lim := b.add(f.limit)
	rows, err = q.s.pool.Query(ctx, cte+`SELECT x.type, x.value_norm, max(f.fetched_at), count(DISTINCT f.id)
		FROM f JOIN tt.item_iocs ii ON ii.item_id = f.id JOIN tt.iocs x ON x.id = ii.ioc_id
		GROUP BY x.id, x.type, x.value_norm ORDER BY 3 DESC, x.id DESC LIMIT `+lim, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type newest struct {
		Type     string    `json:"type"`
		Value    string    `json:"value"`
		SeenAt   time.Time `json:"seen_at"`
		Mentions int       `json:"mentions"`
	}
	list := []newest{}
	for rows.Next() {
		var n newest
		if err := rows.Scan(&n.Type, &n.Value, &n.SeenAt, &n.Mentions); err != nil {
			return nil, err
		}
		n.Value = defang(n.Type, n.Value)
		list = append(list, n)
	}
	return map[string]any{"by_type": byType, "newest": list}, rows.Err()
}

// widgetSourceHealth answers the source-health widget: for each configured
// source (or the ones the sources filter names) the last success, the errors
// of the last day, the next poll and the items stored per day.
func (q *request) widgetSourceHealth(ctx context.Context, f widgetFilters, cfg *config.Config, now time.Time) (any, error) {
	type state struct {
		health     string
		failures   int
		next, last *time.Time
		errors24   int
		lastErr    *string
	}
	states := map[string]state{}
	day, week := now.Add(-24*time.Hour), now.Add(-7*24*time.Hour)
	rows, err := q.s.pool.Query(ctx, `SELECT s.source_id, s.health, s.consecutive_failures, s.next_run_at, s.last_success_at,
			(SELECT count(*) FROM tt.source_runs r WHERE r.source_id = s.source_id AND r.started_at >= $1 AND r.status IN ('error', 'rate_limited')),
			(SELECT r.error FROM tt.source_runs r WHERE r.source_id = s.source_id AND r.status IN ('error', 'rate_limited') ORDER BY r.id DESC LIMIT 1)
		FROM tt.source_state s`, day)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var st state
		if err := rows.Scan(&id, &st.health, &st.failures, &st.next, &st.last, &st.errors24, &st.lastErr); err != nil {
			rows.Close()
			return nil, err
		}
		states[id] = st
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type counts struct{ day, week int }
	items := map[string]counts{}
	rows, err = q.s.pool.Query(ctx, `SELECT source_id, count(*) FILTER (WHERE fetched_at >= $1), count(*) FROM tt.items WHERE fetched_at >= $2 GROUP BY source_id`, day, week)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c counts
		if err := rows.Scan(&id, &c.day, &c.week); err != nil {
			return nil, err
		}
		items[id] = c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type view struct {
		ID           string     `json:"id"`
		Name         string     `json:"name"`
		Enabled      bool       `json:"enabled"`
		Health       string     `json:"health"`
		Failures     int        `json:"consecutive_failures"`
		LastSuccess  *time.Time `json:"last_success_at"`
		NextPoll     *time.Time `json:"next_run_at"`
		Errors24h    int        `json:"errors_24h"`
		LastError    string     `json:"last_error,omitempty"`
		Items24h     int        `json:"items_24h"`
		ItemsPerDay7 float64    `json:"items_per_day_7d"`
	}
	out := []view{}
	for _, s := range cfg.Sources {
		if len(f.sources) > 0 && !contains(f.sources, s.ID) {
			continue
		}
		st, ok := states[s.ID]
		if !ok {
			st.health = "unknown"
		}
		v := view{ID: s.ID, Name: s.Name, Enabled: s.Enabled, Health: st.health, Failures: st.failures, LastSuccess: st.last, NextPoll: st.next,
			Errors24h: st.errors24, Items24h: items[s.ID].day, ItemsPerDay7: float64(items[s.ID].week) / 7}
		if st.lastErr != nil {
			v.LastError = *st.lastErr
			if r := []rune(v.LastError); len(r) > 160 {
				v.LastError = string(r[:160]) + "…"
			}
		}
		out = append(out, v)
	}
	return map[string]any{"sources": out}, nil
}
