package sources

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// The two whole-feed lookups, EPSS and the CISA KEV catalog, share a schedule:
// a run at the configured interval (a day by default), and an early run when a
// CVE has never been checked against the feed, at most once per feedMinGap, so
// a CVE that arrives after the daily run does not wait a day. A failed run is
// retried with a growing wait (never longer than the interval).

const (
	// epssBatch is how many CVEs one EPSS request names. The API takes a
	// comma-separated list in the query string and its documentation limits the
	// URL, not the count, to about 2000 characters; 50 ids of at most 20
	// characters stay far below that.
	epssBatch = 50
	// epssMaxPerRun bounds one run to this many CVEs (so at most
	// epssMaxPerRun/epssBatch requests); the rest wait for the next run, oldest
	// refresh first.
	epssMaxPerRun = 2000
	epssMaxBody   = 2 << 20
	// kevMaxEntries and kevMaxBody bound the catalog (about 1,500 entries and
	// 1.5 MB at the time of writing).
	kevMaxEntries = 50000
	kevMaxBody    = 8 << 20
	// kevShrinkFloor and kevShrinkRatio: a catalog that would clear more than
	// half of at least this many flagged CVEs is refused as damaged.
	kevShrinkFloor = 20
	// kevMinEntries: a catalog with fewer valid entries than this is not the
	// real one (it has well over 1,000, and has only grown) and is refused, so
	// a stand-in with a handful of entries cannot clear the flags of a small
	// installation.
	kevMinEntries = 500
	// epssDailyCap and kevDailyCap are safety ceilings on the requests of one
	// UTC day (not settings). A full EPSS run is at most 40 requests and the
	// KEV catalog is one request per run, so normal use stays far below them.
	epssDailyCap = 2000
	kevDailyCap  = 500
)

// feedJob is one feed's schedule.
type feedJob struct {
	id       string
	started  bool
	next     time.Time
	lastTry  time.Time
	fails    int
	pendingQ string // counts the CVEs never checked against this feed
}

func (e *Enricher) runEPSS(ctx context.Context) {
	j := &feedJob{id: enrichEPSSID, pendingQ: `SELECT count(*) FROM tt.cves WHERE epss_updated_at IS NULL`}
	e.loop(ctx, j.id, func(ctx context.Context) {
		e.feedPass(ctx, j, func(c *config.Config) (bool, time.Duration) {
			return c.Enrichment.EPSS.Enabled, time.Duration(c.Enrichment.EPSS.Interval)
		}, e.epssRun)
	})
}

func (e *Enricher) runKEV(ctx context.Context) {
	j := &feedJob{id: enrichKEVID, pendingQ: `SELECT count(*) FROM tt.cves WHERE kev_checked_at IS NULL`}
	e.loop(ctx, j.id, func(ctx context.Context) {
		e.feedPass(ctx, j, func(c *config.Config) (bool, time.Duration) {
			return c.Enrichment.KEV.Enabled, time.Duration(c.Enrichment.KEV.Interval)
		}, e.kevRun)
	})
}

// feedPass runs the feed if it is due.
func (e *Enricher) feedPass(ctx context.Context, j *feedJob, settings func(*config.Config) (bool, time.Duration), run func(context.Context) error) {
	cfg := e.cfg()
	enabled, every := false, time.Duration(0)
	if cfg != nil {
		enabled, every = settings(cfg)
	}
	if broken("nodisable") && cfg != nil {
		enabled = true
		if every <= 0 {
			every = 24 * time.Hour
		}
	}
	if !enabled {
		j.started = false // turning it on again runs it at once
		return
	}
	interval := e.scaled(every)
	now := e.Now()
	if !j.started {
		j.started = true
		j.next, j.fails = now, 0
		// A restart does not repeat a run that has just happened.
		var last *time.Time
		var lastErr *string
		err := e.Pool.QueryRow(ctx, `SELECT last_run_at, last_error FROM tt.integration_state WHERE integration_id = $1`, j.id).Scan(&last, &lastErr)
		if err == nil && last != nil {
			j.next = last.Add(interval)
			if lastErr != nil {
				j.next = last.Add(min(e.scaled(feedRetryBase), interval))
			}
			j.lastTry = *last
		} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			j.started = false
			return
		}
	}
	if now.Before(j.next) {
		if now.Sub(j.lastTry) < e.scaled(feedMinGap) || j.fails > 0 {
			return
		}
		var pending int
		if err := e.Pool.QueryRow(ctx, j.pendingQ).Scan(&pending); err != nil || pending == 0 {
			return
		}
	}
	j.lastTry = now
	err := run(ctx)
	if ctx.Err() != nil {
		return
	}
	e.setError(ctx, j.id, err)
	if err == nil {
		j.fails = 0
		j.next = e.Now().Add(Jitter(interval, e.Random()))
		return
	}
	j.fails++
	delay := e.scaled(feedRetryBase)
	for i := 1; i < j.fails && delay < interval; i++ {
		delay *= 2
	}
	delay = max(min(delay, interval), retryAfterOf(err))
	j.next = e.Now().Add(delay)
	e.Logger.Warn("enrichment feed run failed", "job", j.id, "error", Describe(err), "retry_in", delay.Round(time.Second).String())
}

// ── EPSS ──────────────────────────────────────────────────────────────────

type epssDoc struct {
	Status any `json:"status"`
	Data   []struct {
		CVE        any `json:"cve"`
		EPSS       any `json:"epss"`
		Percentile any `json:"percentile"`
		Date       any `json:"date"`
	} `json:"data"`
}

// unit reads a number from 0 to 1.
func unit(v any) (float64, bool) {
	f, err := strconv.ParseFloat(scalarString(v), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1 {
		return 0, false
	}
	return f, true
}

// saneDate accepts an EPSS or KEV date (YYYY-MM-DD): not before 2000 and not
// more than two days ahead.
func saneDate(v any, now time.Time) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(scalarString(v)))
	if err != nil || t.Year() < 2000 || t.After(now.Add(48*time.Hour)) {
		return time.Time{}, false
	}
	return t, true
}

// epssRun refreshes the CVEs with the oldest EPSS value, in batches, and stops
// at the first failure. The stored values of a batch whose answer is not usable
// are left as they are.
func (e *Enricher) epssRun(ctx context.Context) error {
	rows, err := e.Pool.Query(ctx, `SELECT cve_id FROM tt.cves ORDER BY epss_updated_at NULLS FIRST, id LIMIT $1`, epssMaxPerRun)
	if err != nil {
		return &fetchError{catStore, "reading the CVE list failed"}
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return &fetchError{catStore, "reading the CVE list failed"}
		}
		if validCVE(id) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return &fetchError{catStore, "reading the CVE list failed"}
	}
	size := epssBatch
	if broken("epss-batch") {
		size = epssMaxPerRun
	}
	dropped := false
	for start := 0; start < len(ids); start += size {
		batch := ids[start:min(start+size, len(ids))]
		if start > 0 && !sleep(ctx, e.pause()) {
			return ctx.Err()
		}
		d, err := e.epssBatch(ctx, batch)
		if err != nil {
			return err
		}
		dropped = dropped || d
	}
	if dropped {
		return parseErr("some EPSS entries were not usable and were left out")
	}
	return nil
}

// pause is the wait between two requests of one feed run.
func (e *Enricher) pause() time.Duration {
	return time.Duration(float64(time.Second) / e.RateScale)
}

func (e *Enricher) epssBatch(ctx context.Context, batch []string) (dropped bool, err error) {
	var doc epssDoc
	if !e.reserve(ctx, enrichEPSSID, epssDailyCap) {
		return false, errNoAllowance()
	}
	u := enrichURL("epss", DefaultEPSSURL) + "?cve=" + strings.Join(batch, ",")
	if err := e.fetchJSON(ctx, u, nil, epssMaxBody, &doc); err != nil {
		return false, err
	}
	if !strings.EqualFold(scalarString(doc.Status), "OK") {
		return false, parseErr("the response is not an EPSS answer (status is not OK)")
	}
	if len(doc.Data) > 2*len(batch) {
		return false, parseErr("the response has more entries than were asked for")
	}
	asked := map[string]bool{}
	for _, id := range batch {
		asked[id] = true
	}
	now := e.Now()
	var ids, scores, pcts []string
	got := map[string]bool{}
	for _, d := range doc.Data {
		id := strings.ToUpper(strings.TrimSpace(scalarString(d.CVE)))
		s, okS := unit(d.EPSS)
		p, okP := unit(d.Percentile)
		if broken("novalidate") {
			if f, perr := strconv.ParseFloat(scalarString(d.EPSS), 64); perr == nil {
				s, okS = f, true
			}
		}
		_, okD := saneDate(d.Date, now)
		if !asked[id] || got[id] || !okS || !okP || !okD {
			dropped = true
			continue
		}
		got[id] = true
		ids = append(ids, id)
		scores = append(scores, strconv.FormatFloat(s, 'f', 5, 64))
		pcts = append(pcts, strconv.FormatFloat(p, 'f', 5, 64))
	}
	if len(doc.Data) > 0 && len(ids) == 0 {
		return false, parseErr("no EPSS entry in the response was usable")
	}
	err = pgx.BeginFunc(ctx, e.Pool, func(tx pgx.Tx) error {
		// Every CVE asked about counts as refreshed, including one EPSS has no
		// score for yet, so it is not asked about again in the next minutes.
		if _, err := tx.Exec(ctx, `UPDATE tt.cves SET epss_updated_at = $2 WHERE cve_id = ANY($1)`, batch, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE tt.cves c SET epss = v.s::numeric, epss_percentile = v.p::numeric, updated_at = $4
			FROM unnest($1::text[], $2::text[], $3::text[]) AS v(id, s, p) WHERE c.cve_id = v.id`, ids, scores, pcts, now)
		return err
	})
	if err != nil {
		e.Logger.Warn("enrichment could not save", "job", enrichEPSSID, "err", err)
		return false, &fetchError{catStore, "saving EPSS values failed"}
	}
	return dropped, nil
}

// ── KEV ───────────────────────────────────────────────────────────────────

type kevDoc struct {
	Vulnerabilities []struct {
		CVEID     any `json:"cveID"`
		DateAdded any `json:"dateAdded"`
	} `json:"vulnerabilities"`
}

// kevRun reads the CISA catalog and makes the kev flag of every tracked CVE
// match it: set (with the date CISA added it) for those listed, cleared for
// those that are not. A catalog with fewer than kevMinEntries usable entries, or
// one that would clear every flagged CVE (or more than half of many), is refused
// and nothing changes. A listed CVE whose date is missing or unusable stays
// listed and keeps its stored date.
func (e *Enricher) kevRun(ctx context.Context) error {
	var doc kevDoc
	if !e.reserve(ctx, enrichKEVID, kevDailyCap) {
		return errNoAllowance()
	}
	if err := e.fetchJSON(ctx, enrichURL("kev", DefaultKEVURL), nil, kevMaxBody, &doc); err != nil {
		return err
	}
	if doc.Vulnerabilities == nil {
		return parseErr("the response is not a CISA KEV catalog (no vulnerabilities list)")
	}
	if len(doc.Vulnerabilities) > kevMaxEntries {
		return parseErr("the KEV catalog has more entries than expected")
	}
	now := e.Now()
	seen := map[string]bool{}
	ids, dates := []string{}, []string{} // not nil: ANY(NULL) would match nothing
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(scalarString(v.CVEID)))
		if !validCVE(id) || seen[id] {
			continue
		}
		seen[id] = true
		// A missing or unusable date leaves "" here: the CVE still counts as
		// listed, and the date already stored for it is kept.
		date := ""
		if t, ok := saneDate(v.DateAdded, now); ok {
			date = t.Format("2006-01-02")
		}
		ids, dates = append(ids, id), append(dates, date)
	}
	if len(ids) == 0 && !broken("kev-empty") {
		return parseErr("the KEV catalog has no usable entry")
	}
	if len(ids) < kevMinEntries && !broken("kev-empty") && !broken("kev-floor") {
		return parseErr("the KEV catalog has too few entries to be the real one and was refused")
	}
	// The date written for a listed CVE: the catalog's, else the stored one.
	setDate := `COALESCE((NULLIF(v.d, '')::date)::timestamp AT TIME ZONE 'UTC', c.kev_added_at)`
	changed := `(NOT c.kev OR (v.d <> '' AND c.kev_added_at IS DISTINCT FROM (NULLIF(v.d, '')::date)::timestamp AT TIME ZONE 'UTC'))`
	if broken("kev-nulldate") {
		setDate = `(NULLIF(v.d, '')::date)::timestamp AT TIME ZONE 'UTC'`
		changed = `(NOT c.kev OR c.kev_added_at IS DISTINCT FROM (NULLIF(v.d, '')::date)::timestamp AT TIME ZONE 'UTC')`
	}
	err := pgx.BeginFunc(ctx, e.Pool, func(tx pgx.Tx) error {
		var before int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tt.cves WHERE kev`).Scan(&before); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tt.cves c SET kev = true, kev_added_at = `+setDate+`, updated_at = $3
			FROM unnest($1::text[], $2::text[]) AS v(id, d)
			WHERE c.cve_id = v.id AND `+changed, ids, dates, now); err != nil {
			return err
		}
		if !broken("kev-keep") {
			if _, err := tx.Exec(ctx, `UPDATE tt.cves SET kev = false, kev_added_at = NULL, updated_at = $2 WHERE kev AND NOT (cve_id = ANY($1))`, ids, now); err != nil {
				return err
			}
		}
		var after int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tt.cves WHERE kev`).Scan(&after); err != nil {
			return err
		}
		// A catalog that would clear every flagged CVE, however few there are, or
		// more than half of many, is refused (the transaction is rolled back).
		if before > 0 && after == 0 && !broken("kev-empty") && !broken("kev-clearall") {
			return errKEVClearAll
		}
		if before >= kevShrinkFloor && after*2 < before && !broken("kev-empty") {
			return errKEVShrank
		}
		_, err := tx.Exec(ctx, `UPDATE tt.cves SET kev_checked_at = $1`, now)
		return err
	})
	switch {
	case errors.Is(err, errKEVShrank):
		return parseErr("the KEV catalog would clear most flagged CVEs and was refused")
	case errors.Is(err, errKEVClearAll):
		return parseErr("the KEV catalog would clear every flagged CVE and was refused")
	case err != nil:
		e.Logger.Warn("enrichment could not save", "job", enrichKEVID, "err", err)
		return &fetchError{catStore, "saving KEV flags failed"}
	}
	return nil
}

var (
	errKEVShrank   = fmt.Errorf("kev catalog shrank")
	errKEVClearAll = fmt.Errorf("kev catalog would clear every flag")
)

// DefaultEPSSURL is the FIRST EPSS API.
const DefaultEPSSURL = "https://api.first.org/data/v1/epss"
