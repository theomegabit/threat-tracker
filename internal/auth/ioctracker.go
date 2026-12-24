package auth

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/extract"
	"github.com/theomegabit/threat-tracker/internal/ioc"
	"github.com/theomegabit/threat-tracker/internal/ioctrack"
)

// The IOC Tracker API (design §8.6). web holds no secret and makes no request to
// any provider or indicator: a re-check is a timestamp on the tracked indicator
// that the worker acts on, and only for an indicator whose share flag is on.
// What is audited is ids, types and counts, never a value.

// Bounds of the API.
const (
	maxPasteBytes  = 48 << 10 // bulk paste text (the whole request is capped at 64 KiB)
	maxImportBytes = 56 << 10 // a CSV or STIX document
	maxImportRows  = 500
	maxTagsPer     = 20
	maxTagLen      = 64
	maxNotesLen    = 4000
	maxCaseLen     = 200
	maxBulkIDs     = 500
	defaultPage    = 50
	maxPage        = 200
	maxExportRows  = 5000
	minRecheck     = time.Hour
	maxRecheck     = 30 * 24 * time.Hour
)

type iocAPI struct {
	path   string
	writer *config.Writer
	ref    *extract.RefData
	tests  iocTests
}

// EnableIOCTracker turns on /api/ioc-tracker (design §8.6). The tracked
// indicators live in the database; the settings come from the config file.
// Call it before the server starts serving.
func (s *Service) EnableIOCTracker(path string, writer *config.Writer) error {
	ref, err := extract.Bundled()
	if err != nil {
		return err
	}
	s.iocs = &iocAPI{path: path, writer: writer, ref: ref, tests: iocTests{last: map[string]time.Time{}}}
	return nil
}

func (q *request) iocConfig() (*config.Config, bool) {
	api := q.s.iocs
	if api == nil || q.s.pool == nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return nil, false
	}
	raw, err := os.ReadFile(api.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return nil, false
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		jsonError(q.w, 409, "configuration is invalid")
		return nil, false
	}
	return cfg, true
}

// iocWritable is iocConfig for the calls that add indicators: they are refused
// while the tracker is switched off.
func (q *request) iocWritable() (*config.Config, bool) {
	cfg, ok := q.iocConfig()
	if !ok {
		return nil, false
	}
	if !cfg.IOCTracker.Enabled {
		jsonError(q.w, 409, "the IOC Tracker is switched off")
		return nil, false
	}
	return cfg, true
}

// ── Views ─────────────────────────────────────────────────────────────────

type iocView struct {
	ID int64 `json:"id"`
	// Type is the indicator type; Display is the value defanged, the form to
	// show. Value (the real value) is sent only where it is needed: the detail
	// and the preview.
	Type    string `json:"type"`
	Display string `json:"display"`
	Value   string `json:"value,omitempty"`

	Tags               []string   `json:"tags"`
	Notes              *string    `json:"notes"`
	CaseName           *string    `json:"case_name"`
	Share              bool       `json:"share"`
	RecheckInterval    string     `json:"recheck_interval"`
	Status             string     `json:"status"`
	AddedAt            time.Time  `json:"added_at"`
	LastCheckedAt      *time.Time `json:"last_checked_at"`
	ChangedAt          *time.Time `json:"changed_at"`
	RecheckRequestedAt *time.Time `json:"recheck_requested_at"`
	// SeenInFeedItems counts the collected items that mention it. SourcesChecked
	// is the providers whose latest answer is a result, SourcesFlagged those
	// that call it malicious or suspicious.
	SeenInFeedItems int `json:"seen_in_feed_items"`
	SourcesChecked  int `json:"sources_checked"`
	SourcesFlagged  int `json:"sources_flagged"`
	UnseenHits      int `json:"unseen_hits"`
}

// fmtInterval writes a re-check interval the way it is entered: whole days as
// "3d", otherwise whole hours "5h", otherwise minutes.
func fmtInterval(secs int64) string {
	switch {
	case secs >= 86400 && secs%86400 == 0:
		return strconv.FormatInt(secs/86400, 10) + "d"
	case secs >= 3600 && secs%3600 == 0:
		return strconv.FormatInt(secs/3600, 10) + "h"
	}
	return strconv.FormatInt(secs/60, 10) + "m"
}

const iocBase = `WITH base AS (
	SELECT t.id, t.type, t.value_norm, t.tags, t.notes, t.case_name, t.share,
	       extract(epoch FROM t.recheck_interval)::bigint AS secs, t.status, t.added_at, t.last_checked_at,
	       t.changed_at, t.recheck_requested_at,
	       coalesce((SELECT count(*) FROM tt.item_iocs ii
	                  WHERE ii.ioc_id = (SELECT x.id FROM tt.iocs x WHERE x.type = t.type AND x.value_norm = t.value_norm)), 0)::int AS seen_in,
	       coalesce(l.checked, 0)::int AS checked, coalesce(l.flagged, 0)::int AS flagged,
	       (SELECT count(*) FROM tt.ioc_hits h WHERE h.tracked_ioc_id = t.id AND NOT h.seen)::int AS unseen
	  FROM tt.tracked_iocs t
	  LEFT JOIN LATERAL (
	        SELECT count(*) AS checked, count(*) FILTER (WHERE z.verdict IN ('malicious', 'suspicious')) AS flagged
	          FROM (SELECT DISTINCT ON (provider) verdict FROM tt.ioc_lookups
	                 WHERE tracked_ioc_id = t.id AND error IS NULL
	                 ORDER BY provider, checked_at DESC, id DESC) z) l ON true)`

const iocCols = `id, type, value_norm, tags, notes, case_name, share, secs, status, added_at, last_checked_at, changed_at,
	recheck_requested_at, seen_in, checked, flagged, unseen`

func scanIOC(rows pgx.Rows, withValue bool) (iocView, error) {
	var v iocView
	var value string
	var secs int64
	if err := rows.Scan(&v.ID, &v.Type, &value, &v.Tags, &v.Notes, &v.CaseName, &v.Share, &secs, &v.Status, &v.AddedAt,
		&v.LastCheckedAt, &v.ChangedAt, &v.RecheckRequestedAt, &v.SeenInFeedItems, &v.SourcesChecked, &v.SourcesFlagged, &v.UnseenHits); err != nil {
		return v, err
	}
	v.Display = defang(v.Type, value)
	if withValue {
		v.Value = value
	}
	v.RecheckInterval = fmtInterval(secs)
	if v.Tags == nil {
		v.Tags = []string{}
	}
	return v, nil
}

// ── Fields a submission or an edit may set ────────────────────────────────

type iocMeta struct {
	Tags            *[]string `json:"tags"`
	Notes           *string   `json:"notes"`
	CaseName        *string   `json:"case_name"`
	RecheckInterval *string   `json:"recheck_interval"`
	Share           *bool     `json:"share"`
	Status          *string   `json:"status"`
}

// iocFields are the validated settings of one indicator.
type iocFields struct {
	tags     []string
	notes    *string
	caseName *string
	secs     int64
	share    bool
	status   string
}

func cleanText(s string, limit int, multiline bool) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > limit {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) && (!multiline || (r != '\n' && r != '\t')) {
			return "", false
		}
	}
	return s, true
}

func cleanTags(in []string) ([]string, string) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, t := range in {
		t, ok := cleanText(t, maxTagLen, false)
		if !ok || t == "" || strings.Contains(t, "|") {
			return nil, "a tag is empty, longer than 64 characters, or has a control character or |"
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	if len(out) > maxTagsPer {
		return nil, "at most 20 tags"
	}
	return out, ""
}

func parseRecheck(s string) (int64, bool) {
	d, err := config.ParseDuration(s)
	if err != nil || time.Duration(d) < minRecheck || time.Duration(d) > maxRecheck {
		return 0, false
	}
	return int64(time.Duration(d) / time.Second), true
}

// resolve fills a submission's settings: what it names, else the configured
// defaults. It returns a message (safe to show) for a value it refuses.
func (m *iocMeta) resolve(cfg *config.Config) (iocFields, string) {
	f := iocFields{tags: []string{}, secs: int64(time.Duration(cfg.IOCTracker.DefaultRecheck) / time.Second),
		share: cfg.IOCTracker.DefaultShare, status: "active"}
	if m.Tags != nil {
		t, msg := cleanTags(*m.Tags)
		if msg != "" {
			return f, msg
		}
		f.tags = t
	}
	if m.Notes != nil {
		n, ok := cleanText(*m.Notes, maxNotesLen, true)
		if !ok {
			return f, "notes are longer than 4000 characters or have a control character"
		}
		if n != "" {
			f.notes = &n
		}
	}
	if m.CaseName != nil {
		c, ok := cleanText(*m.CaseName, maxCaseLen, false)
		if !ok {
			return f, "the case name is longer than 200 characters or has a control character"
		}
		if c != "" {
			f.caseName = &c
		}
	}
	if m.RecheckInterval != nil {
		secs, ok := parseRecheck(*m.RecheckInterval)
		if !ok {
			return f, "recheck_interval must be between 1h and 30d"
		}
		f.secs = secs
	}
	if m.Share != nil {
		f.share = *m.Share
	}
	if m.Status != nil {
		if *m.Status != "active" && *m.Status != "archived" {
			return f, "status must be active or archived"
		}
		f.status = *m.Status
	}
	return f, ""
}

// runTx runs fn in one transaction and returns its error; it answers nothing.
func (q *request) runTx(fn func(pgx.Tx) error) error {
	tx, err := q.s.pool.Begin(q.r.Context())
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(q.r.Context()) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(q.r.Context())
}

// txFailed answers a failed transaction: 409 when the tracked limit stopped it,
// else the same refusal every other write gives.
func (q *request) txFailed(err error) {
	if errors.Is(err, errTrackedLimit) {
		jsonError(q.w, 409, "ioc_tracker.max_tracked is reached")
		return
	}
	jsonError(q.w, 400, "request refused")
}

// ── Audit ─────────────────────────────────────────────────────────────────

// iocAudit records an action in the audit log: ids, types and counts only.
func (q *request) iocAudit(ctx context.Context, tx pgx.Tx, action string, detail map[string]any) error {
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO tt.audit_log(user_id,action,detail_json,ip) VALUES($1,$2,$3,$4)", q.user.id, action, raw, clientIP(q.r))
	return err
}

func typeCounts(types []string) map[string]int {
	out := map[string]int{}
	for _, t := range types {
		out[t]++
	}
	return out
}

// ── Summary ───────────────────────────────────────────────────────────────

func (q *request) iocSummary() {
	cfg, ok := q.iocConfig()
	if !ok {
		return
	}
	var n int
	if err := q.s.pool.QueryRow(q.r.Context(), `SELECT count(*) FROM tt.tracked_iocs`).Scan(&n); err != nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return
	}
	type prov struct {
		ID      string   `json:"id"`
		Types   []string `json:"types"`
		Enabled bool     `json:"enabled"`
	}
	provs := []prov{}
	for _, p := range ioctrack.Registered() {
		provs = append(provs, prov{ID: p.ID(), Types: p.Types(), Enabled: p.Settings(cfg).Enabled})
	}
	jsonOK(q.w, map[string]any{
		"enabled": cfg.IOCTracker.Enabled, "default_share": cfg.IOCTracker.DefaultShare,
		"default_recheck": fmtInterval(int64(time.Duration(cfg.IOCTracker.DefaultRecheck) / time.Second)),
		"max_tracked":     cfg.IOCTracker.MaxTracked, "tracked": n, "types": ioc.Types, "providers": provs,
		"limits": map[string]any{"paste_bytes": maxPasteBytes, "rows": ioc.MaxRows, "import_bytes": maxImportBytes, "import_rows": maxImportRows},
	})
}

// ── Preview and submit ────────────────────────────────────────────────────

type previewRow struct {
	Type       string  `json:"type"`
	Value      string  `json:"value"`
	Display    string  `json:"display"`
	Confidence float32 `json:"confidence"`
	Tracked    bool    `json:"tracked"`
}

// iocPreview answers POST /api/ioc-tracker/preview {"text": "..."}: what the
// bulk paste would track, without saving anything.
func (q *request) iocPreview() {
	cfg, ok := q.iocConfig()
	if !ok {
		return
	}
	var in struct {
		Text string `json:"text"`
	}
	if !q.decode(&in) {
		return
	}
	if len(in.Text) > maxPasteBytes {
		jsonError(q.w, 413, "the text is longer than 48 KiB")
		return
	}
	p, err := ioc.Parse(q.s.iocs.ref, in.Text, cfg.Extraction.BenignDomains)
	if err != nil {
		jsonError(q.w, 503, "the text could not be read")
		return
	}
	rows := make([]previewRow, 0, len(p.Candidates))
	for _, c := range p.Candidates {
		rows = append(rows, previewRow{Type: c.Type, Value: c.Value, Display: defang(c.Type, c.Value), Confidence: c.Confidence})
	}
	if len(rows) > 0 {
		types, values := make([]string, len(rows)), make([]string, len(rows))
		for i, r := range rows {
			types[i], values[i] = r.Type, r.Value
		}
		have, err := q.s.pool.Query(q.r.Context(), `SELECT t.type, t.value_norm FROM tt.tracked_iocs t
			JOIN unnest($1::text[], $2::text[]) AS v(type, value_norm) USING (type, value_norm)`, types, values)
		if err != nil {
			jsonError(q.w, 503, "the IOC Tracker is unavailable")
			return
		}
		tracked := map[[2]string]bool{}
		for have.Next() {
			var k [2]string
			if err := have.Scan(&k[0], &k[1]); err == nil {
				tracked[k] = true
			}
		}
		have.Close()
		for i := range rows {
			rows[i].Tracked = tracked[[2]string{rows[i].Type, rows[i].Value}]
		}
	}
	jsonOK(q.w, map[string]any{"rows": rows, "unsupported": p.Unsupported, "truncated": p.Truncated})
}

// insertIOC adds one indicator unless it is tracked already or the limit is
// reached. created is false for an existing one.
func insertIOC(ctx context.Context, tx pgx.Tx, uid int64, typ, value string, f iocFields, limit int) (id int64, created bool, err error) {
	// The count and the insert are one decision: concurrent submissions take
	// this lock in turn (held to the end of the transaction), so two of them
	// cannot both see room for one more. Each statement after it sees what the
	// previous holder committed.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('tt.tracked_iocs max_tracked'))`); err != nil {
		return 0, false, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO tt.tracked_iocs (type, value_norm, tags, notes, case_name, share, recheck_interval, status, added_by)
		SELECT $1, $2, $3, $4, $5, $6, make_interval(secs => $7::double precision), $8, $9
		 WHERE (SELECT count(*) FROM tt.tracked_iocs) < $10
		ON CONFLICT (type, value_norm) DO NOTHING RETURNING id`,
		typ, value, f.tags, f.notes, f.caseName, f.share, f.secs, f.status, uid, limit).Scan(&id)
	if err == nil {
		return id, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, err
	}
	err = tx.QueryRow(ctx, `SELECT id FROM tt.tracked_iocs WHERE type = $1 AND value_norm = $2`, typ, value).Scan(&id)
	if err == nil {
		return id, false, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, errTrackedLimit
	}
	return 0, false, err
}

var errTrackedLimit = errors.New("tracked limit")

// iocSubmit answers POST /api/ioc-tracker/iocs: one value, its type detected
// (or stated), with its settings.
func (q *request) iocSubmit() {
	cfg, ok := q.iocWritable()
	if !ok {
		return
	}
	var in struct {
		Value string `json:"value"`
		Type  string `json:"type"`
		iocMeta
	}
	if !q.decode(&in) {
		return
	}
	fields, msg := in.resolve(cfg)
	if msg != "" {
		jsonError(q.w, 400, msg)
		return
	}
	var typ, value string
	if in.Type != "" {
		v, err := ioc.Normalize(q.s.iocs.ref, in.Type, in.Value, cfg.Extraction.BenignDomains)
		if err != nil {
			jsonError(q.w, 422, iocReason(err))
			return
		}
		typ, value = in.Type, v
	} else {
		c, err := ioc.Detect(q.s.iocs.ref, in.Value, cfg.Extraction.BenignDomains)
		if err != nil {
			jsonError(q.w, 422, iocReason(err))
			return
		}
		typ, value = c.Type, c.Value
	}
	var id int64
	var created bool
	if err := q.runTx(func(tx pgx.Tx) error {
		var err error
		id, created, err = insertIOC(q.r.Context(), tx, q.user.id, typ, value, fields, cfg.IOCTracker.MaxTracked)
		if err != nil || !created {
			return err
		}
		return q.iocAudit(q.r.Context(), tx, "ioc.add", map[string]any{"count": 1, "ids": []int64{id}, "types": map[string]int{typ: 1}})
	}); err != nil {
		q.txFailed(err)
		return
	}
	v, ok := q.iocOne(id, true)
	if !ok {
		return
	}
	status := "added"
	if !created {
		status = "exists"
	} else {
		q.w.WriteHeader(201)
	}
	jsonOK(q.w, map[string]any{"status": status, "ioc": v})
}

func iocReason(err error) string {
	switch {
	case errors.Is(err, ioc.ErrEmpty):
		return "no value"
	case errors.Is(err, ioc.ErrType):
		return "unsupported type"
	case errors.Is(err, ioc.ErrFormat):
		return "not a single supported indicator (private and reserved addresses, well-known sites and other types are not tracked)"
	}
	return "could not be read"
}

type rowIn struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type rejected struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

// iocSubmitBulk answers POST /api/ioc-tracker/iocs/bulk: the rows chosen in the
// preview, each checked again (a client's word is never taken), with one set of
// settings for all.
func (q *request) iocSubmitBulk() {
	cfg, ok := q.iocWritable()
	if !ok {
		return
	}
	var in struct {
		Rows []rowIn `json:"rows"`
		iocMeta
	}
	if !q.decode(&in) {
		return
	}
	if len(in.Rows) == 0 || len(in.Rows) > ioc.MaxRows {
		jsonError(q.w, 400, "send between 1 and 200 rows")
		return
	}
	fields, msg := in.resolve(cfg)
	if msg != "" {
		jsonError(q.w, 400, msg)
		return
	}
	type item struct {
		typ, value string
		f          iocFields
	}
	var items []item
	var rej []rejected
	for i, r := range in.Rows {
		v, err := ioc.Normalize(q.s.iocs.ref, r.Type, r.Value, cfg.Extraction.BenignDomains)
		if err != nil {
			rej = append(rej, rejected{i, iocReason(err)})
			continue
		}
		items = append(items, item{r.Type, v, fields})
	}
	out := q.saveItems(cfg, func(yield func(typ, value string, f iocFields) bool) {
		for _, it := range items {
			if !yield(it.typ, it.value, it.f) {
				return
			}
		}
	}, "ioc.add.bulk")
	if out == nil {
		return
	}
	out["rejected"] = rejectedList(rej)
	jsonOK(q.w, out)
}

func rejectedList(r []rejected) []rejected {
	if r == nil {
		return []rejected{}
	}
	return r
}

// saveItems inserts the indicators in one transaction with one audit row and
// returns the counts (nil after it answered an error itself).
func (q *request) saveItems(cfg *config.Config, each func(func(typ, value string, f iocFields) bool), action string) map[string]any {
	var ids []int64
	var types []string
	existing := 0
	if err := q.runTx(func(tx pgx.Tx) error {
		var ierr error
		each(func(typ, value string, f iocFields) bool {
			id, created, err := insertIOC(q.r.Context(), tx, q.user.id, typ, value, f, cfg.IOCTracker.MaxTracked)
			if err != nil {
				ierr = err
				return false
			}
			if created {
				ids = append(ids, id)
				types = append(types, typ)
			} else {
				existing++
			}
			return true
		})
		if ierr != nil {
			return ierr
		}
		if len(ids) == 0 {
			return nil
		}
		return q.iocAudit(q.r.Context(), tx, action, map[string]any{"count": len(ids), "ids": ids, "types": typeCounts(types)})
	}); err != nil {
		q.txFailed(err)
		return nil
	}
	return map[string]any{"added": len(ids), "existing": existing, "ids": append([]int64{}, ids...)}
}

// ── List and detail ───────────────────────────────────────────────────────

type iocFilter struct {
	where       []string
	args        []any
	order       string
	limit, offs int
	hasPaging   bool
}

func (f *iocFilter) arg(v any) string {
	f.args = append(f.args, v)
	return "$" + strconv.Itoa(len(f.args))
}

// parseFilter reads the list and export query: q (a part of a value, tag, case or
// note), type (comma-separated), status (active, archived or all; default
// active), share (true or false), tag, case, changed (1), sort and order, limit
// and offset.
func (q *request) parseFilter(paged bool) (*iocFilter, string) {
	v := q.r.URL.Query()
	f := &iocFilter{}
	if s := strings.ToLower(strings.TrimSpace(v.Get("q"))); s != "" {
		if len(s) > 200 {
			return nil, "q is too long"
		}
		p := f.arg(s)
		f.where = append(f.where, `(strpos(lower(value_norm), `+p+`) > 0 OR strpos(lower(coalesce(case_name, '')), `+p+`) > 0
			OR strpos(lower(coalesce(notes, '')), `+p+`) > 0 OR EXISTS (SELECT 1 FROM unnest(tags) tg WHERE strpos(lower(tg), `+p+`) > 0))`)
	}
	if s := v.Get("type"); s != "" {
		var types []string
		for _, t := range strings.Split(s, ",") {
			if !ioc.Supported(t) {
				return nil, "unknown type"
			}
			types = append(types, t)
		}
		f.where = append(f.where, "type = ANY("+f.arg(types)+")")
	}
	switch s := v.Get("status"); s {
	case "", "active":
		f.where = append(f.where, "status = 'active'")
	case "archived":
		f.where = append(f.where, "status = 'archived'")
	case "all":
	default:
		return nil, "status must be active, archived or all"
	}
	switch s := v.Get("share"); s {
	case "":
	case "true", "false":
		f.where = append(f.where, "share = "+f.arg(s == "true"))
	default:
		return nil, "share must be true or false"
	}
	if s := v.Get("tag"); s != "" {
		f.where = append(f.where, f.arg(s)+" = ANY(tags)")
	}
	if s := v.Get("case"); s != "" {
		f.where = append(f.where, "case_name = "+f.arg(s))
	}
	if v.Get("changed") == "1" {
		f.where = append(f.where, "changed_at IS NOT NULL")
	}
	col := map[string]string{"": "added_at", "added": "added_at", "checked": "last_checked_at", "changed": "changed_at",
		"value": "value_norm", "type": "type", "seen_in": "seen_in", "flagged": "flagged"}[v.Get("sort")]
	if col == "" {
		return nil, "unknown sort"
	}
	dir := "DESC"
	switch v.Get("order") {
	case "", "desc":
	case "asc":
		dir = "ASC"
	default:
		return nil, "order must be asc or desc"
	}
	f.order = col + " " + dir + " NULLS LAST, id DESC"
	f.limit, f.offs = defaultPage, 0
	if paged {
		f.hasPaging = true
		if s := v.Get("limit"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 || n > maxPage {
				return nil, "limit must be 1 to 200"
			}
			f.limit = n
		}
		if s := v.Get("offset"); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n > 1000000 {
				return nil, "offset must be 0 or more"
			}
			f.offs = n
		}
	} else {
		f.limit = maxExportRows
	}
	return f, ""
}

func (q *request) iocQuery(f *iocFilter, withValue bool) ([]iocView, int, error) {
	where := ""
	if len(f.where) > 0 {
		where = " WHERE " + strings.Join(f.where, " AND ")
	}
	args := append([]any{}, f.args...)
	args = append(args, f.limit, f.offs)
	rows, err := q.s.pool.Query(q.r.Context(), iocBase+` SELECT `+iocCols+`, count(*) OVER () FROM base`+where+
		` ORDER BY `+f.order+` LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []iocView{}
	total := 0
	for rows.Next() {
		var v iocView
		var value string
		var secs int64
		if err := rows.Scan(&v.ID, &v.Type, &value, &v.Tags, &v.Notes, &v.CaseName, &v.Share, &secs, &v.Status, &v.AddedAt,
			&v.LastCheckedAt, &v.ChangedAt, &v.RecheckRequestedAt, &v.SeenInFeedItems, &v.SourcesChecked, &v.SourcesFlagged, &v.UnseenHits, &total); err != nil {
			return nil, 0, err
		}
		v.Display = defang(v.Type, value)
		if withValue {
			v.Value = value
		}
		v.RecheckInterval = fmtInterval(secs)
		if v.Tags == nil {
			v.Tags = []string{}
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	rows.Close()
	// A page past the end has no row to carry the total: count it on its own.
	if len(out) == 0 && f.offs > 0 {
		if err := q.s.pool.QueryRow(q.r.Context(), iocBase+` SELECT count(*) FROM base`+where, f.args...).Scan(&total); err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
}

func (q *request) iocList() {
	if _, ok := q.iocConfig(); !ok {
		return
	}
	f, msg := q.parseFilter(true)
	if msg != "" {
		jsonError(q.w, 400, msg)
		return
	}
	list, total, err := q.iocQuery(f, false)
	if err != nil {
		q.s.logger.Warn("tracked indicators could not be listed")
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return
	}
	jsonOK(q.w, map[string]any{"iocs": list, "total": total, "limit": f.limit, "offset": f.offs})
}

// iocOne reads one tracked indicator (404 itself when there is none).
func (q *request) iocOne(id int64, withValue bool) (iocView, bool) {
	rows, err := q.s.pool.Query(q.r.Context(), iocBase+` SELECT `+iocCols+` FROM base WHERE id = $1`, id)
	if err != nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return iocView{}, false
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			jsonError(q.w, 503, "the IOC Tracker is unavailable")
		} else {
			jsonError(q.w, 404, "not found")
		}
		return iocView{}, false
	}
	v, err := scanIOC(rows, withValue)
	if err != nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return iocView{}, false
	}
	return v, true
}

func (q *request) pathID() (int64, bool) {
	id, err := strconv.ParseInt(q.r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		jsonError(q.w, 404, "not found")
		return 0, false
	}
	return id, true
}

type iocLookupView struct {
	ID        int64      `json:"id"`
	Provider  string     `json:"provider"`
	CheckedAt time.Time  `json:"checked_at"`
	Verdict   *string    `json:"verdict"`
	Score     *float64   `json:"score"`
	Tags      []string   `json:"tags"`
	Related   []string   `json:"related"`
	FirstSeen *time.Time `json:"first_seen"`
	LastSeen  *time.Time `json:"last_seen"`
	Link      *string    `json:"link"`
	Error     *string    `json:"error"`
}

type iocHitView struct {
	ID     int64     `json:"id"`
	Kind   string    `json:"kind"`
	At     time.Time `json:"at"`
	Seen   bool      `json:"seen"`
	IOC    *hitIOC   `json:"ioc,omitempty"`
	Item   *hitItem  `json:"item"`
	Lookup *hitLook  `json:"lookup"`
}

type hitIOC struct {
	ID      int64  `json:"id"`
	Type    string `json:"type"`
	Display string `json:"display"`
	Status  string `json:"status"`
}

type hitItem struct {
	ID           int64   `json:"id"`
	Title        string  `json:"title"`
	CanonicalURL *string `json:"canonical_url"`
	Source       string  `json:"source"`
}

type hitLook struct {
	Provider string   `json:"provider"`
	Verdict  *string  `json:"verdict"`
	Score    *float64 `json:"score"`
}

// iocGet answers GET /api/ioc-tracker/iocs/{id}: the indicator, the collected
// items that mention it (local data), the history of its lookups with the latest
// answer of each provider, and its hits.
func (q *request) iocGet() {
	cfg, ok := q.iocConfig()
	if !ok {
		return
	}
	id, ok := q.pathID()
	if !ok {
		return
	}
	v, ok := q.iocOne(id, true)
	if !ok {
		return
	}
	ctx := q.r.Context()
	fail := func(err error) {
		q.s.logger.Warn("a tracked indicator could not be read")
		_ = err
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
	}
	// Collected items that mention it.
	feedItems := []hitItem{}
	fr, err := q.s.pool.Query(ctx, `SELECT i.id, i.title, i.canonical_url, i.source_id
		  FROM tt.tracked_iocs t JOIN tt.iocs x ON x.type = t.type AND x.value_norm = t.value_norm
		  JOIN tt.item_iocs ii ON ii.ioc_id = x.id JOIN tt.items i ON i.id = ii.item_id AND i.fetched_at = ii.item_fetched_at
		 WHERE t.id = $1 ORDER BY i.fetched_at DESC, i.id DESC LIMIT 50`, id)
	if err != nil {
		fail(err)
		return
	}
	for fr.Next() {
		var h hitItem
		var src string
		if err := fr.Scan(&h.ID, &h.Title, &h.CanonicalURL, &src); err != nil {
			fr.Close()
			fail(err)
			return
		}
		h.Source = sourceOf(cfg, src).Name
		feedItems = append(feedItems, h)
	}
	fr.Close()
	// Lookups, newest first.
	lookups := []iocLookupView{}
	lr, err := q.s.pool.Query(ctx, `SELECT id, provider, checked_at, verdict, score::float8, summary_json, error
		  FROM tt.ioc_lookups WHERE tracked_ioc_id = $1 ORDER BY checked_at DESC, id DESC LIMIT 100`, id)
	if err != nil {
		fail(err)
		return
	}
	for lr.Next() {
		var l iocLookupView
		var sj []byte
		if err := lr.Scan(&l.ID, &l.Provider, &l.CheckedAt, &l.Verdict, &l.Score, &sj, &l.Error); err != nil {
			lr.Close()
			fail(err)
			return
		}
		l.Tags, l.Related = []string{}, []string{}
		if len(sj) > 0 {
			var s struct {
				Tags      []string   `json:"tags"`
				Related   []string   `json:"related"`
				FirstSeen *time.Time `json:"first_seen"`
				LastSeen  *time.Time `json:"last_seen"`
				Link      *string    `json:"link"`
			}
			if json.Unmarshal(sj, &s) == nil {
				if s.Tags != nil {
					l.Tags = s.Tags
				}
				if s.Related != nil {
					l.Related = s.Related
				}
				l.FirstSeen, l.LastSeen, l.Link = s.FirstSeen, s.LastSeen, s.Link
			}
		}
		lookups = append(lookups, l)
	}
	lr.Close()
	latest := map[string]iocLookupView{}
	for _, l := range lookups { // newest first: the first of a provider is its latest
		if _, seen := latest[l.Provider]; !seen {
			latest[l.Provider] = l
		}
	}
	hits, err := q.hitList(cfg, "WHERE h.tracked_ioc_id = $1", []any{id}, 100, 0, false)
	if err != nil {
		fail(err)
		return
	}
	jsonOK(q.w, map[string]any{"ioc": v, "feed_items": feedItems, "lookups": lookups, "latest": latest, "hits": hits})
}

// ── Edit, delete, bulk actions ────────────────────────────────────────────

func (q *request) iocEdit() {
	cfg, ok := q.iocConfig()
	if !ok {
		return
	}
	id, ok := q.pathID()
	if !ok {
		return
	}
	var in iocMeta
	if !q.decode(&in) {
		return
	}
	f, msg := in.resolve(cfg)
	if msg != "" {
		jsonError(q.w, 400, msg)
		return
	}
	var set []string
	var args []any
	add := func(col string, v any) {
		args = append(args, v)
		set = append(set, col+" = $"+strconv.Itoa(len(args)))
	}
	var fields []string
	if in.Tags != nil {
		add("tags", f.tags)
		fields = append(fields, "tags")
	}
	if in.Notes != nil {
		add("notes", f.notes)
		fields = append(fields, "notes")
	}
	if in.CaseName != nil {
		add("case_name", f.caseName)
		fields = append(fields, "case_name")
	}
	if in.RecheckInterval != nil {
		args = append(args, f.secs)
		set = append(set, "recheck_interval = make_interval(secs => $"+strconv.Itoa(len(args))+"::double precision)")
		fields = append(fields, "recheck_interval")
	}
	if in.Share != nil {
		add("share", f.share)
		fields = append(fields, "share")
	}
	if in.Status != nil {
		add("status", f.status)
		fields = append(fields, "status")
	}
	if len(set) == 0 {
		jsonError(q.w, 400, "nothing to change")
		return
	}
	args = append(args, id)
	missing := false
	if !q.transaction(func(tx pgx.Tx) error {
		tag, err := tx.Exec(q.r.Context(), `UPDATE tt.tracked_iocs SET `+strings.Join(set, ", ")+` WHERE id = $`+strconv.Itoa(len(args)), args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			missing = true
			return nil
		}
		return q.iocAudit(q.r.Context(), tx, "ioc.update", map[string]any{"count": 1, "ids": []int64{id}, "fields": fields})
	}) {
		return
	}
	if missing {
		jsonError(q.w, 404, "not found")
		return
	}
	v, ok := q.iocOne(id, true)
	if !ok {
		return
	}
	jsonOK(q.w, map[string]any{"ioc": v})
}

func (q *request) iocDelete() {
	if _, ok := q.iocConfig(); !ok {
		return
	}
	id, ok := q.pathID()
	if !ok {
		return
	}
	if !q.empty() {
		return
	}
	missing := false
	if !q.transaction(func(tx pgx.Tx) error {
		var typ string
		err := tx.QueryRow(q.r.Context(), `DELETE FROM tt.tracked_iocs WHERE id = $1 RETURNING type`, id).Scan(&typ)
		if errors.Is(err, pgx.ErrNoRows) {
			missing = true
			return nil
		}
		if err != nil {
			return err
		}
		return q.iocAudit(q.r.Context(), tx, "ioc.delete", map[string]any{"count": 1, "ids": []int64{id}, "types": map[string]int{typ: 1}})
	}) {
		return
	}
	if missing {
		jsonError(q.w, 404, "not found")
		return
	}
	jsonOK(q.w, map[string]string{"status": "deleted"})
}

// iocBulkAction answers POST /api/ioc-tracker/iocs/bulk-action
// {"ids": [...], "action": "archive" | "unarchive" | "recheck"}. A re-check is a
// request the worker acts on, and only for an indicator that is active and
// shared: the answer says how many were queued and how many were not shared.
func (q *request) iocBulkAction() {
	if _, ok := q.iocConfig(); !ok {
		return
	}
	var in struct {
		IDs    []int64 `json:"ids"`
		Action string  `json:"action"`
	}
	if !q.decode(&in) {
		return
	}
	if len(in.IDs) == 0 || len(in.IDs) > maxBulkIDs {
		jsonError(q.w, 400, "send between 1 and 500 ids")
		return
	}
	sort.Slice(in.IDs, func(i, j int) bool { return in.IDs[i] < in.IDs[j] })
	var stmt, action string
	switch in.Action {
	case "archive":
		stmt, action = `UPDATE tt.tracked_iocs SET status = 'archived' WHERE id = ANY($1) AND status = 'active'`, "ioc.archive"
	case "unarchive":
		stmt, action = `UPDATE tt.tracked_iocs SET status = 'active' WHERE id = ANY($1) AND status = 'archived'`, "ioc.unarchive"
	case "recheck":
		stmt, action = `UPDATE tt.tracked_iocs SET recheck_requested_at = now() WHERE id = ANY($1) AND status = 'active' AND share`, "ioc.recheck"
	default:
		jsonError(q.w, 400, "action must be archive, unarchive or recheck")
		return
	}
	var changed int64
	var notShared int
	if !q.transaction(func(tx pgx.Tx) error {
		tag, err := tx.Exec(q.r.Context(), stmt, in.IDs)
		if err != nil {
			return err
		}
		changed = tag.RowsAffected()
		if in.Action == "recheck" {
			if err := tx.QueryRow(q.r.Context(), `SELECT count(*) FROM tt.tracked_iocs WHERE id = ANY($1) AND status = 'active' AND NOT share`, in.IDs).Scan(&notShared); err != nil {
				return err
			}
		}
		return q.iocAudit(q.r.Context(), tx, action, map[string]any{"count": changed, "ids": in.IDs})
	}) {
		return
	}
	out := map[string]any{"requested": len(in.IDs), "changed": changed}
	if in.Action == "recheck" {
		out["queued"], out["not_shared"] = changed, notShared
	}
	jsonOK(q.w, out)
}

// ── Hits ──────────────────────────────────────────────────────────────────

func (q *request) hitList(cfg *config.Config, where string, args []any, limit, offset int, withIOC bool) ([]iocHitView, error) {
	args = append(append([]any{}, args...), limit, offset)
	rows, err := q.s.pool.Query(q.r.Context(), `SELECT h.id, h.kind, h.at, h.seen, t.id, t.type, t.value_norm, t.status,
		       i.id, i.title, i.canonical_url, i.source_id, l.provider, l.verdict, l.score::float8
		  FROM tt.ioc_hits h JOIN tt.tracked_iocs t ON t.id = h.tracked_ioc_id
		  LEFT JOIN tt.items i ON i.id = h.item_id
		  LEFT JOIN tt.ioc_lookups l ON l.id = h.lookup_id `+where+`
		 ORDER BY h.seen, h.at DESC, h.id DESC LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []iocHitView{}
	for rows.Next() {
		var h iocHitView
		var ii hitIOC
		var value string
		var itemID *int64
		var title, src, prov *string
		var url *string
		var verdict *string
		var score *float64
		if err := rows.Scan(&h.ID, &h.Kind, &h.At, &h.Seen, &ii.ID, &ii.Type, &value, &ii.Status, &itemID, &title, &url, &src, &prov, &verdict, &score); err != nil {
			return nil, err
		}
		if withIOC {
			ii.Display = defang(ii.Type, value)
			h.IOC = &ii
		}
		if itemID != nil && title != nil && src != nil {
			h.Item = &hitItem{ID: *itemID, Title: *title, CanonicalURL: url, Source: sourceOf(cfg, *src).Name}
		}
		if prov != nil {
			h.Lookup = &hitLook{Provider: *prov, Verdict: verdict, Score: score}
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// iocHits answers GET /api/ioc-tracker/hits?unseen=1&limit=&offset=: the hits of
// every tracked indicator, unseen first, newest first.
func (q *request) iocHits() {
	cfg, ok := q.iocConfig()
	if !ok {
		return
	}
	v := q.r.URL.Query()
	limit, offset := defaultPage, 0
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxPage {
			jsonError(q.w, 400, "limit must be 1 to 200")
			return
		}
		limit = n
	}
	if s := v.Get("offset"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 1000000 {
			jsonError(q.w, 400, "offset must be 0 or more")
			return
		}
		offset = n
	}
	where := ""
	if v.Get("unseen") == "1" {
		where = "WHERE NOT h.seen"
	}
	hits, err := q.hitList(cfg, where, nil, limit, offset, true)
	if err != nil {
		q.s.logger.Warn("ioc hits could not be listed")
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return
	}
	var unseen, total int
	if err := q.s.pool.QueryRow(q.r.Context(), `SELECT count(*) FILTER (WHERE NOT seen), count(*) FROM tt.ioc_hits`).Scan(&unseen, &total); err != nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return
	}
	jsonOK(q.w, map[string]any{"hits": hits, "unseen": unseen, "total": total, "limit": limit, "offset": offset})
}

// iocHitsSeen answers POST /api/ioc-tracker/hits/seen {"ids": [...]} or
// {"all": true}: marks hits seen (the one column web may write on a hit).
func (q *request) iocHitsSeen() {
	if _, ok := q.iocConfig(); !ok {
		return
	}
	var in struct {
		IDs []int64 `json:"ids"`
		All bool    `json:"all"`
	}
	if !q.decode(&in) {
		return
	}
	if in.All == (len(in.IDs) > 0) || len(in.IDs) > maxBulkIDs {
		jsonError(q.w, 400, "send ids (at most 500) or all")
		return
	}
	var n int64
	if !q.transaction(func(tx pgx.Tx) error {
		var tag interface{ RowsAffected() int64 }
		var err error
		if in.All {
			tag, err = tx.Exec(q.r.Context(), `UPDATE tt.ioc_hits SET seen = true WHERE NOT seen`)
		} else {
			tag, err = tx.Exec(q.r.Context(), `UPDATE tt.ioc_hits SET seen = true WHERE NOT seen AND id = ANY($1)`, in.IDs)
		}
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return q.iocAudit(q.r.Context(), tx, "ioc.hits.seen", map[string]any{"count": n, "all": in.All})
	}) {
		return
	}
	jsonOK(q.w, map[string]any{"marked": n})
}
