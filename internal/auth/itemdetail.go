package auth

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/grouping"
	"github.com/theomegabit/threat-tracker/internal/llm"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Bounds of the item detail answer. Extraction keeps at most 500 IOCs, 200 CVEs,
// 100 techniques and 50 actors per item (design §6.3); the lists here are
// capped well inside the answer's size budget, and a cap is reported, never
// silent.
const (
	maxListedIOCs   = 100 // per display group
	maxIOCRows      = 1000
	maxItemCVEs     = 200
	maxAlsoReported = 20
)

type itemSource struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Trust int    `json:"trust"`
}

type itemCVE struct {
	ID       string     `json:"id"`
	CVSSv3   *float64   `json:"cvss_v3"`
	CVSSv4   *float64   `json:"cvss_v4"`
	Severity *string    `json:"severity"`
	EPSS     *float64   `json:"epss"`
	EPSSPct  *float64   `json:"epss_percentile"`
	KEV      bool       `json:"kev"`
	KEVAdded *time.Time `json:"kev_added_at"`
	CWE      []string   `json:"cwe"`
	Vendors  []string   `json:"vendors"`
	Products []string   `json:"products"`
}

type itemActor struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type itemIOC struct {
	ID         int64    `json:"id"`
	Type       string   `json:"type"`
	ValueNorm  string   `json:"value_norm"`
	Display    string   `json:"display"`
	Confidence *float32 `json:"confidence"`
	Extraction string   `json:"extraction"`
	SeenIn     int      `json:"seen_in_other_items"`
}

type itemIOCGroup struct {
	Key   string    `json:"key"`
	One   string    `json:"label_one"`
	Other string    `json:"label_other"`
	Count int       `json:"count"`
	IOCs  []itemIOC `json:"iocs"`
	// Capped: Count is the whole, IOCs holds the first maxListedIOCs.
	Capped bool `json:"capped"`
}

// itemLLM says which model made a field, and when. Every LLM-made field of the
// answer carries llm: true so the page marks it (design §4.5).
type itemLLM struct {
	Provider string     `json:"provider,omitempty"`
	Model    string     `json:"model,omitempty"`
	At       *time.Time `json:"at,omitempty"`
}

type itemSummaryLLM struct {
	Text string `json:"text"`
	LLM  bool   `json:"llm"`
	itemLLM
}

type itemTagsLLM struct {
	Tags []string `json:"tags"`
	LLM  bool     `json:"llm"`
	itemLLM
}

// itemReviewLLM holds suggestions only; nothing extracted is changed by them.
type itemReviewLLM struct {
	Suggestions []llm.Suggestion `json:"suggestions"`
	LLM         bool             `json:"llm"`
	itemLLM
}

type itemRelated struct {
	ID           int64      `json:"id"`
	Title        string     `json:"title"`
	Source       string     `json:"source"`
	CanonicalURL *string    `json:"canonical_url"`
	PublishedAt  *time.Time `json:"published_at"`
	FetchedAt    time.Time  `json:"fetched_at"`
}

type itemDetailView struct {
	ID           int64           `json:"id"`
	Title        string          `json:"title"`
	CanonicalURL *string         `json:"canonical_url"`
	Domain       string          `json:"domain"`
	Source       itemSource      `json:"source"`
	PublishedAt  *time.Time      `json:"published_at"`
	FetchedAt    time.Time       `json:"fetched_at"`
	Summary      *string         `json:"summary"`
	SummaryLLM   *itemSummaryLLM `json:"summary_llm"`
	TagsLLM      *itemTagsLLM    `json:"tags_llm"`
	ReviewLLM    *itemReviewLLM  `json:"review_llm"`
	CVEs         []itemCVE       `json:"cves"`
	Actors       []itemActor     `json:"actors"`
	Techniques   []string        `json:"techniques"`
	IOCs         struct {
		Total  int            `json:"total"`
		Groups []itemIOCGroup `json:"groups"`
	} `json:"iocs"`
	AlsoReported struct {
		Mode  string        `json:"mode"`
		Items []itemRelated `json:"items"`
		More  bool          `json:"more"`
	} `json:"also_reported"`
	Watchlist struct {
		Matched bool     `json:"matched"`
		Reasons []string `json:"reasons"`
	} `json:"watchlist"`
	Discussions []itemDiscussionPlatform `json:"discussions"`
	Marks       itemMarks                `json:"marks"`
}

// itemDiscussion is one post found for the item (or a CVE it mentions).
type itemDiscussion struct {
	Title    *string    `json:"title"`
	Author   *string    `json:"author"`
	URL      string     `json:"url"`
	Score    *float64   `json:"score"`
	PostedAt *time.Time `json:"posted_at"`
	// Web search results only: the provider's snippet and the link's host.
	Snippet *string `json:"snippet,omitempty"`
	Host    string  `json:"host,omitempty"`
}

// itemDiscussionPlatform is one platform's section of "Where people are
// talking": the count, the best few posts and when the platform was last asked.
type itemDiscussionPlatform struct {
	Platform    string           `json:"platform"`
	Enabled     bool             `json:"enabled"`
	Count       int              `json:"count"`
	LastChecked *time.Time       `json:"last_checked"`
	Posts       []itemDiscussion `json:"posts"`
}

type itemMarks struct {
	Read   bool `json:"read"`
	Hidden bool `json:"hidden"`
}

type itemHead struct {
	id          int64
	fetchedAt   time.Time
	sourceID    string
	url         *string
	title       string
	publishedAt *time.Time
	text, llm   *string
	cluster     *string
}

// itemConfig reads the config file for what an item answer needs from it: the
// source names and trust, and the default grouping mode.
func (q *request) itemConfig() (*config.Config, bool) {
	api := q.s.items
	if api == nil {
		jsonError(q.w, 503, "items are unavailable")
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

// loadItemHead finds the item named in the path; it answers 404 itself.
func (q *request) loadItemHead() (*itemHead, bool) {
	id, err := strconv.ParseInt(q.r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		jsonError(q.w, 404, "item not found")
		return nil, false
	}
	h := &itemHead{}
	err = q.s.pool.QueryRow(q.r.Context(), `
		SELECT id, fetched_at, source_id, canonical_url, title, published_at, text_sanitized, summary_llm, cluster_key
		  FROM tt.items WHERE id = $1`, id).Scan(&h.id, &h.fetchedAt, &h.sourceID, &h.url, &h.title, &h.publishedAt, &h.text, &h.llm, &h.cluster)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		jsonError(q.w, 404, "item not found")
		return nil, false
	case err != nil:
		q.s.logger.Warn("item could not be read")
		jsonError(q.w, 503, "item unavailable")
		return nil, false
	}
	return h, true
}

func sourceOf(cfg *config.Config, id string) itemSource {
	for _, s := range cfg.Sources {
		if s.ID == id {
			name := s.Name
			if name == "" {
				name = id
			}
			return itemSource{ID: id, Name: name, Trust: s.Trust}
		}
	}
	return itemSource{ID: id, Name: id}
}

func domainOf(raw *string) string {
	if raw == nil {
		return ""
	}
	u, err := url.Parse(*raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// getItem answers GET /api/items/{id} (design §8.4).
//
//	mode  cve+title | actor | none: how "also reported by" picks the other items
//	      (default grouping.mode; write "+" as %2B)
func (q *request) getItem() {
	cfg, ok := q.itemConfig()
	if !ok {
		return
	}
	mode := cfg.Grouping.Mode
	if v := strings.ReplaceAll(q.r.URL.Query().Get("mode"), " ", "+"); v != "" {
		mode = v
	}
	if !grouping.ValidMode(mode) {
		jsonError(q.w, 400, "mode must be cve+title, actor or none")
		return
	}
	h, ok := q.loadItemHead()
	if !ok {
		return
	}
	v, err := q.buildItem(cfg, h, mode)
	if err != nil {
		q.s.logger.Warn("item could not be read")
		jsonError(q.w, 503, "item unavailable")
		return
	}
	jsonOK(q.w, v)
}

func (q *request) buildItem(cfg *config.Config, h *itemHead, mode string) (*itemDetailView, error) {
	ctx := q.r.Context()
	pool := q.s.pool
	v := &itemDetailView{
		ID: h.id, Title: h.title, CanonicalURL: h.url, Domain: domainOf(h.url), Source: sourceOf(cfg, h.sourceID),
		PublishedAt: h.publishedAt, FetchedAt: h.fetchedAt, Summary: h.text,
		CVEs: []itemCVE{}, Actors: []itemActor{}, Techniques: []string{},
	}
	if h.llm != nil && *h.llm != "" {
		v.SummaryLLM = &itemSummaryLLM{Text: *h.llm, LLM: true}
	}
	if err := q.itemLLMResults(h.id, v); err != nil {
		return nil, err
	}
	// LLM output is shown only while its feature is on (design §8.4): turning a
	// feature off hides what it made before, without deleting it.
	if !cfg.LLM.Features.Summaries.Enabled {
		v.SummaryLLM = nil
	}
	if !cfg.LLM.Features.Tagging.Enabled {
		v.TagsLLM = nil
	}
	if !cfg.LLM.Features.ExtractionReview.Enabled {
		v.ReviewLLM = nil
	}

	rows, err := pool.Query(ctx, `
		SELECT c.cve_id, c.cvss_v3::float8, c.cvss_v4::float8, c.severity, c.epss::float8, c.epss_percentile::float8,
		       c.kev, c.kev_added_at, c.cwe, c.vendors, c.products
		  FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id
		 WHERE ic.item_id = $1
		 ORDER BY c.kev DESC, c.cvss_v3 DESC NULLS LAST, c.cve_id
		 LIMIT $2`, h.id, maxItemCVEs)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c itemCVE
		if err := rows.Scan(&c.ID, &c.CVSSv3, &c.CVSSv4, &c.Severity, &c.EPSS, &c.EPSSPct, &c.KEV, &c.KEVAdded, &c.CWE, &c.Vendors, &c.Products); err != nil {
			rows.Close()
			return nil, err
		}
		v.CVEs = append(v.CVEs, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = pool.Query(ctx, `
		SELECT a.canonical_name, a.kind FROM tt.item_actors ia JOIN tt.actors a ON a.id = ia.actor_id
		 WHERE ia.item_id = $1 ORDER BY a.canonical_name LIMIT 50`, h.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a itemActor
		if err := rows.Scan(&a.Name, &a.Kind); err != nil {
			rows.Close()
			return nil, err
		}
		v.Actors = append(v.Actors, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = pool.Query(ctx, `SELECT technique_id FROM tt.item_techniques WHERE item_id = $1 ORDER BY technique_id LIMIT 100`, h.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return nil, err
		}
		v.Techniques = append(v.Techniques, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// IOC counts come from their own aggregate, not from the listed rows, so a
	// capped list still reports the whole.
	counts := map[string]int{}
	rows, err = pool.Query(ctx, `
		SELECT i.type, count(*) FROM tt.item_iocs ii JOIN tt.iocs i ON i.id = ii.ioc_id
		 WHERE ii.item_id = $1 GROUP BY i.type`, h.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			rows.Close()
			return nil, err
		}
		counts[t] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	list, err := q.itemIOCs(h.id, maxIOCRows)
	if err != nil {
		return nil, err
	}
	v.IOCs.Groups = make([]itemIOCGroup, len(iocGroups))
	for i, g := range iocGroups {
		out := itemIOCGroup{Key: g.key, One: g.one, Other: g.other, IOCs: []itemIOC{}}
		for _, t := range g.types {
			out.Count += counts[t]
		}
		if out.Count > 0 && sources.Broken("item-counts") {
			out.Count++ // fault for the end-to-end suite only (the brokensrc build)
		}
		v.IOCs.Total += out.Count
		v.IOCs.Groups[i] = out
	}
	for _, ioc := range list {
		i := groupOf(ioc.Type)
		if i < 0 {
			continue
		}
		g := &v.IOCs.Groups[i]
		if len(g.IOCs) < maxListedIOCs {
			g.IOCs = append(g.IOCs, ioc)
		}
	}
	for i := range v.IOCs.Groups {
		g := &v.IOCs.Groups[i]
		g.Capped = g.Count > len(g.IOCs)
	}

	v.AlsoReported.Mode = mode
	v.AlsoReported.Items = []itemRelated{}
	if mode != grouping.ModeNone {
		related, err := q.alsoReported(cfg, h, mode)
		if err != nil {
			return nil, err
		}
		if len(related) > maxAlsoReported {
			related, v.AlsoReported.More = related[:maxAlsoReported], true
		}
		v.AlsoReported.Items = related
	}

	v.Watchlist.Reasons = []string{}
	rows, err = pool.Query(ctx, `SELECT reason FROM tt.item_watch WHERE item_id = $1 ORDER BY reason LIMIT 50`, h.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			rows.Close()
			return nil, err
		}
		v.Watchlist.Reasons = append(v.Watchlist.Reasons, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var tracked bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tt.ioc_hits WHERE item_id = $1)`, h.id).Scan(&tracked); err != nil {
		return nil, err
	}
	if tracked {
		v.Watchlist.Reasons = append(v.Watchlist.Reasons, "tracked IOC")
	}
	v.Watchlist.Matched = len(v.Watchlist.Reasons) > 0

	if v.Discussions, err = q.itemDiscussions(cfg, h, v.CVEs); err != nil {
		return nil, err
	}

	err = pool.QueryRow(ctx, `SELECT read, hidden FROM tt.item_marks WHERE user_id = $1 AND item_id = $2`, q.user.id, h.id).Scan(&v.Marks.Read, &v.Marks.Hidden)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return v, nil
}

// itemIOCs reads the item's indicators, best first, with how many other items
// carry each.
func (q *request) itemIOCs(itemID int64, limit int) ([]itemIOC, error) {
	rows, err := q.s.pool.Query(q.r.Context(), `
		SELECT i.id, i.type, i.value_norm, ii.confidence, ii.source,
		       (SELECT count(*) FROM tt.item_iocs o WHERE o.ioc_id = i.id AND o.item_id <> ii.item_id)
		  FROM tt.item_iocs ii JOIN tt.iocs i ON i.id = ii.ioc_id
		 WHERE ii.item_id = $1
		 ORDER BY ii.confidence DESC NULLS LAST, i.type, i.value_norm
		 LIMIT $2`, itemID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []itemIOC{}
	for rows.Next() {
		var x itemIOC
		if err := rows.Scan(&x.ID, &x.Type, &x.ValueNorm, &x.Confidence, &x.Extraction, &x.SeenIn); err != nil {
			return nil, err
		}
		x.Display = defang(x.Type, x.ValueNorm)
		out = append(out, x)
	}
	return out, rows.Err()
}

// alsoReported lists the other items of the item's group: those that share a
// CVE or a title cluster (cve+title) or an actor (actor), newest first, without
// the ones this user hid. It asks for one more than it shows so the answer can
// say there are more.
func (q *request) alsoReported(cfg *config.Config, h *itemHead, mode string) ([]itemRelated, error) {
	cluster := ""
	if h.cluster != nil {
		cluster = *h.cluster
	}
	link := `SELECT a.item_id, a.item_fetched_at FROM tt.item_cves a
		 WHERE a.cve_id IN (SELECT cve_id FROM tt.item_cves WHERE item_id = $1) AND a.item_id <> $1
		 UNION
		SELECT t.id, t.fetched_at FROM tt.items t WHERE $3 <> '' AND t.cluster_key = $3 AND t.fetched_at >= $2 AND t.id <> $1`
	if mode == grouping.ModeActor {
		link = `SELECT a.item_id, a.item_fetched_at FROM tt.item_actors a
			 WHERE a.actor_id IN (SELECT actor_id FROM tt.item_actors WHERE item_id = $1) AND a.item_id <> $1`
	}
	rows, err := q.s.pool.Query(q.r.Context(), `
		WITH cand AS (`+link+`)
		SELECT i.id, i.title, i.source_id, i.canonical_url, i.published_at, i.fetched_at
		  FROM cand c JOIN tt.items i ON i.id = c.item_id AND i.fetched_at = c.item_fetched_at
		 WHERE NOT EXISTS (SELECT 1 FROM tt.item_marks m WHERE m.user_id = $4 AND m.item_id = i.id AND m.hidden)
		   AND $2::timestamptz IS NOT NULL AND $3::text IS NOT NULL -- every mode uses every parameter (the actor mode needs neither)
		 ORDER BY i.fetched_at DESC, i.id DESC
		 LIMIT $5`, h.id, h.fetchedAt.Add(-grouping.MaxWindow), cluster, q.user.id, maxAlsoReported+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []itemRelated{}
	for rows.Next() {
		var r itemRelated
		var src string
		if err := rows.Scan(&r.ID, &r.Title, &src, &r.CanonicalURL, &r.PublishedAt, &r.FetchedAt); err != nil {
			return nil, err
		}
		r.Source = sourceOf(cfg, src).Name
		out = append(out, r)
	}
	return out, rows.Err()
}

// putItemMarks answers PUT /api/items/{id}/marks {"read":bool,"hidden":bool}:
// either or both. It writes the signed-in user's marks only.
func (q *request) putItemMarks() {
	if q.s.items == nil {
		jsonError(q.w, 503, "items are unavailable")
		return
	}
	var in struct {
		Read   *bool `json:"read"`
		Hidden *bool `json:"hidden"`
	}
	if !q.decode(&in) {
		return
	}
	if in.Read == nil && in.Hidden == nil {
		jsonError(q.w, 400, "send read, hidden or both")
		return
	}
	h, ok := q.loadItemHead()
	if !ok {
		return
	}
	var out itemMarks
	if sources.Broken("item-marks-nowrite") {
		// Fault for the end-to-end suite only: answer as if saved, save nothing.
		out = itemMarks{Read: in.Read != nil && *in.Read, Hidden: in.Hidden != nil && *in.Hidden}
		jsonOK(q.w, out)
		return
	}
	// The user comes from the session, never from the request.
	userClause := "SELECT $1::bigint"
	if sources.Broken("item-marks-user") {
		userClause = "SELECT id FROM tt.users" // fault for the end-to-end suite only: everyone's marks
	}
	err := q.s.pool.QueryRow(q.r.Context(), `
		WITH w AS (
		  INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at, read, hidden)
		  SELECT u, $2::bigint, $3::timestamptz, coalesce($4::boolean, false), coalesce($5::boolean, false) FROM (`+userClause+`) AS t(u)
		  ON CONFLICT (user_id, item_id) DO UPDATE
		     SET read = coalesce($4::boolean, tt.item_marks.read), hidden = coalesce($5::boolean, tt.item_marks.hidden)
		  RETURNING user_id, read, hidden)
		SELECT read, hidden FROM w ORDER BY (user_id = $1) DESC LIMIT 1`,
		q.user.id, h.id, h.fetchedAt, in.Read, in.Hidden).Scan(&out.Read, &out.Hidden)
	if err != nil {
		q.s.logger.Warn("item marks could not be saved")
		jsonError(q.w, 503, "marks unavailable")
		return
	}
	jsonOK(q.w, out)
}

// itemIOCsCSV answers GET /api/items/{id}/iocs.csv: every indicator of the item,
// the raw (refanged, normalized) value and the defanged one in separate columns.
func (q *request) itemIOCsCSV() {
	h, list, ok := q.exportRows()
	if !ok {
		return
	}
	hd := q.w.Header()
	hd.Set("Content-Type", "text/csv; charset=utf-8")
	hd.Set("Content-Disposition", `attachment; filename="item-`+strconv.FormatInt(h.id, 10)+`-iocs.csv"`)
	w := csv.NewWriter(q.w)
	_ = w.Write([]string{"type", "value", "value_defanged", "confidence", "extraction", "seen_in_other_items"})
	for _, x := range list {
		conf := ""
		if x.Confidence != nil {
			conf = strconv.FormatFloat(float64(*x.Confidence), 'f', 2, 32)
		}
		_ = w.Write([]string{x.Type, csvSafe(x.ValueNorm), csvSafe(x.Display), conf, x.Extraction, strconv.Itoa(x.SeenIn)})
	}
	w.Flush()
}

// itemIOCsSTIX answers GET /api/items/{id}/iocs.stix.json: a STIX 2.1 bundle
// with one indicator per indicator that has a standard pattern, and a report
// that names them and points at the item's URL. Patterns carry the raw value.
func (q *request) itemIOCsSTIX() {
	cfg, ok := q.itemConfig()
	if !ok {
		return
	}
	h, list, ok := q.exportRows()
	if !ok {
		return
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	created := stamp(h.fetchedAt)
	objects := []map[string]any{}
	refs := []string{}
	for _, x := range list {
		value := x.ValueNorm
		if sources.Broken("item-export-defanged") {
			value = x.Display // fault for the end-to-end suite only
		}
		pattern := stixPatternFor(x.Type, value)
		if pattern == "" {
			continue
		}
		id := "indicator--" + uuid5("indicator:"+x.Type+":"+x.ValueNorm)
		ind := map[string]any{
			"type": "indicator", "spec_version": "2.1", "id": id, "created": created, "modified": created,
			"name": x.Type + ": " + x.ValueNorm, "pattern": pattern, "pattern_type": "stix", "pattern_version": "2.1",
			"valid_from": created, "indicator_types": []string{"malicious-activity"},
		}
		if x.Confidence != nil {
			ind["confidence"] = int(*x.Confidence*100 + 0.5)
		}
		objects = append(objects, ind)
		refs = append(refs, id)
	}
	if len(refs) > 0 {
		src := sourceOf(cfg, h.sourceID)
		ref := map[string]any{"source_name": src.Name}
		if h.url != nil {
			ref["url"] = *h.url
		}
		published := h.fetchedAt
		if h.publishedAt != nil {
			published = *h.publishedAt
		}
		report := map[string]any{
			"type": "report", "spec_version": "2.1", "id": "report--" + uuid5("report:"+strconv.FormatInt(h.id, 10)),
			"created": created, "modified": created, "name": h.title, "report_types": []string{"threat-report"},
			"published": stamp(published), "object_refs": refs, "external_references": []map[string]any{ref},
		}
		objects = append([]map[string]any{report}, objects...)
	}
	hd := q.w.Header()
	hd.Set("Content-Type", "application/stix+json;version=2.1")
	hd.Set("Content-Disposition", `attachment; filename="item-`+strconv.FormatInt(h.id, 10)+`-iocs.stix.json"`)
	jsonOK(q.w, map[string]any{"type": "bundle", "id": "bundle--" + uuid5("bundle:"+strconv.FormatInt(h.id, 10)), "objects": objects})
}

func (q *request) exportRows() (*itemHead, []itemIOC, bool) {
	if q.s.items == nil {
		jsonError(q.w, 503, "items are unavailable")
		return nil, nil, false
	}
	h, ok := q.loadItemHead()
	if !ok {
		return nil, nil, false
	}
	list, err := q.itemIOCs(h.id, 5000)
	if err != nil {
		q.s.logger.Warn("item indicators could not be read")
		jsonError(q.w, 503, "item unavailable")
		return nil, nil, false
	}
	return h, list, true
}

// maxDiscussionPosts is how many posts one platform lists for an item; the
// count is the whole.
const maxDiscussionPosts = 10

// discussionPlatforms are the discussion integrations, in the order of design
// §10, with the toggle of each in the configuration.
func discussionPlatforms(cfg *config.Config) []struct {
	id      string
	enabled bool
} {
	in := cfg.Integrations
	return []struct {
		id      string
		enabled bool
	}{{"x", in.X.Enabled}, {"bluesky", in.Bluesky.Enabled}, {"mastodon", in.Mastodon.Enabled}, {"reddit", in.Reddit.Enabled}, {"hackernews", in.HackerNews.Enabled}, {webPlatform, in.WebSearch.Enabled}}
}

// Web search stores its results with platform "web"; its runtime state is kept
// under the integration's id.
const webPlatform, webIntegration = "web", "websearch"

// stateID is the integration_state row of a platform.
func stateID(platform string) string {
	if platform == webPlatform {
		return webIntegration
	}
	return platform
}

// discussionKeys are the group keys an item's discussions are stored under:
// the CVE IDs it mentions and its canonical URL.
func discussionKeys(h *itemHead, cves []itemCVE) []string {
	keys := make([]string, 0, len(cves)+1)
	for _, c := range cves {
		keys = append(keys, c.ID)
	}
	if h.url != nil && *h.url != "" {
		keys = append(keys, *h.url)
	}
	return keys
}

// itemDiscussions lists, for every enabled discussion integration and every
// platform that has posts for the item, the count, the best posts (by score,
// then newest) and when the integration last ran. Only http(s) links are read.
func (q *request) itemDiscussions(cfg *config.Config, h *itemHead, cves []itemCVE) ([]itemDiscussionPlatform, error) {
	byID := map[string]*itemDiscussionPlatform{}
	out := []itemDiscussionPlatform{}
	for _, p := range discussionPlatforms(cfg) {
		if p.enabled {
			out = append(out, itemDiscussionPlatform{Platform: p.id, Enabled: true, Posts: []itemDiscussion{}})
		}
	}
	for i := range out {
		byID[out[i].Platform] = &out[i]
	}
	keys := discussionKeys(h, cves)
	rows, err := q.s.pool.Query(q.r.Context(), `
		WITH d AS (
		  SELECT DISTINCT ON (platform, url) platform, url, title, author, score::float8 AS score, posted_at, snippet
		    FROM tt.discussions
		   WHERE group_key = ANY($1) AND url ~ '^https?://'
		   ORDER BY platform, url, fetched_at DESC),
		r AS (
		  SELECT d.*, row_number() OVER (PARTITION BY platform ORDER BY score DESC NULLS LAST, posted_at DESC NULLS LAST, url) AS rn,
		         count(*) OVER (PARTITION BY platform) AS n
		    FROM d)
		SELECT r.platform, r.url, r.title, r.author, r.score, r.posted_at, r.snippet, r.n, s.last_run_at
		  FROM r LEFT JOIN tt.integration_state s ON s.integration_id = CASE r.platform WHEN $3 THEN $4 ELSE r.platform END
		 WHERE r.rn <= $2
		 ORDER BY r.platform, r.rn`, keys, maxDiscussionPosts, webPlatform, webIntegration)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var platform string
		var d itemDiscussion
		var n int
		var last *time.Time
		if err := rows.Scan(&platform, &d.URL, &d.Title, &d.Author, &d.Score, &d.PostedAt, &d.Snippet, &n, &last); err != nil {
			return nil, err
		}
		if platform == webPlatform {
			d.Score = nil // the provider's order, not a score to show
			if u, err := url.Parse(d.URL); err == nil {
				d.Host = u.Hostname()
			}
		}
		sec := byID[platform]
		if sec == nil { // an integration switched off now: its posts are not shown (design §8.4)
			continue
		}
		sec.Count, sec.LastChecked = n, last
		sec.Posts = append(sec.Posts, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// An integration without posts still says when it last ran.
	for i := range out {
		if out[i].LastChecked == nil {
			_ = q.s.pool.QueryRow(q.r.Context(), `SELECT last_run_at FROM tt.integration_state WHERE integration_id = $1`, stateID(out[i].Platform)).Scan(&out[i].LastChecked)
		}
	}
	return out, nil
}

// itemLLMResults adds what the LLM features stored for the item.
func (q *request) itemLLMResults(id int64, v *itemDetailView) error {
	rows, err := q.s.pool.Query(q.r.Context(), `SELECT feature, provider, model, created_at, result FROM tt.llm_results WHERE item_id = $1`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var feature string
		var by itemLLM
		var at time.Time
		var raw []byte
		if err := rows.Scan(&feature, &by.Provider, &by.Model, &at, &raw); err != nil {
			return err
		}
		by.At = &at
		var res struct {
			Tags        []string         `json:"tags"`
			Suggestions []llm.Suggestion `json:"suggestions"`
		}
		if json.Unmarshal(raw, &res) != nil {
			continue
		}
		switch {
		case feature == llm.Summaries && v.SummaryLLM != nil:
			v.SummaryLLM.itemLLM = by
		case feature == llm.Tagging && len(res.Tags) > 0:
			v.TagsLLM = &itemTagsLLM{Tags: res.Tags, LLM: true, itemLLM: by}
		case feature == llm.ExtractionReview && len(res.Suggestions) > 0:
			for i := range res.Suggestions {
				if s := &res.Suggestions[i]; s.Kind == "ioc" {
					s.Value = defang(s.Type, s.Value)
				}
			}
			v.ReviewLLM = &itemReviewLLM{Suggestions: res.Suggestions, LLM: true, itemLLM: by}
		}
	}
	return rows.Err()
}
