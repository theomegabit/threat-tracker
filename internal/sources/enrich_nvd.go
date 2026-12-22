package sources

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/egress"
)

// The NVD lookup reads one CVE per request (cves/2.0?cveId=…). What it stores:
//
//   - cvss_v3: the base score of the CVSS 3.1 metric, or of 3.0 when there is no
//     3.1. cvss_v4: the base score of the 4.0 metric. In either list the entry
//     the NVD marks "Primary" wins over the other sources' entries.
//   - severity: the band of the score of the newest CVSS version the CVE has
//     (4.0, then 3.1, 3.0, 2.0), written in lower case. It is computed from the
//     score and not copied from the response, so a hostile or inconsistent label
//     cannot be stored. CVSS 3/4 bands: 0.0 none, 0.1–3.9 low, 4.0–6.9 medium,
//     7.0–8.9 high, 9.0–10.0 critical; CVSS 2.0 has no critical band (7.0 and
//     above is high).
//   - cwe: the CWE-nnn ids of the weaknesses (NVD-CWE-Other and NVD-CWE-noinfo
//     are placeholders and are left out), sorted, at most 20.
//   - vendors and products: from the CPE 2.3 match strings of the configurations,
//     only entries marked vulnerable, as lower-case names (a "*" or "-" is no
//     name), deduplicated and sorted, at most 25 vendors and 50 products.
//
// A value the response does not carry never replaces a stored one.
const (
	nvdMaxBody     = 8 << 20 // some CVEs list thousands of CPE matches; the egress client's own cap is 10 MiB
	nvdMaxMetrics  = 20
	nvdMaxCPEs     = 5000
	nvdMaxWeakness = 100
	maxCWEs        = 20
	maxVendors     = 25
	maxProducts    = 50
)

type nvdCVEDoc struct {
	TotalResults    any `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVERecord `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVERecord struct {
	ID         any                    `json:"id"`
	Metrics    map[string][]nvdMetric `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value any `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []struct {
				Vulnerable any `json:"vulnerable"`
				Criteria   any `json:"criteria"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type nvdMetric struct {
	Type     any `json:"type"`
	CVSSData struct {
		BaseScore any `json:"baseScore"`
	} `json:"cvssData"`
}

// nvdRecord is what one CVE's answer is reduced to.
type nvdRecord struct {
	V3, V4   *float64
	Severity string
	CWE      []string
	Vendors  []string
	Products []string
}

var (
	cweRe    = regexp.MustCompile(`^CWE-[0-9]{1,6}$`)
	cpeNamRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._+~-]{0,63}$`)
)

// parseNVD reduces the NVD's answer for one CVE. found is false when the NVD
// has no such CVE. An answer that is not an answer for want, or whose values are
// out of range, is an error and nothing from it is used.
func parseNVD(doc *nvdCVEDoc, want string) (rec nvdRecord, found bool, err error) {
	if len(doc.Vulnerabilities) == 0 {
		if n, ok := parseCount(doc.TotalResults); ok && n == 0 {
			return rec, false, nil
		}
		return rec, false, parseErr("the response has no vulnerabilities list for the CVE")
	}
	var c *nvdCVERecord
	for i := range doc.Vulnerabilities {
		if strings.EqualFold(strings.TrimSpace(scalarString(doc.Vulnerabilities[i].CVE.ID)), want) {
			c = &doc.Vulnerabilities[i].CVE
			break
		}
	}
	if c == nil {
		return rec, false, parseErr("the response is for another CVE")
	}

	scoreOf := func(key string) (float64, bool, error) {
		list := c.Metrics[key]
		if len(list) > nvdMaxMetrics {
			list = list[:nvdMaxMetrics]
		}
		chosen := -1
		for i, m := range list {
			if strings.EqualFold(scalarString(m.Type), "primary") {
				chosen = i
				break
			}
			if chosen < 0 {
				chosen = i
			}
		}
		if chosen < 0 {
			return 0, false, nil
		}
		s, ok := cvssScore(list[chosen].CVSSData.BaseScore)
		if !ok {
			if broken("novalidate") {
				if f, perr := strconv.ParseFloat(scalarString(list[chosen].CVSSData.BaseScore), 64); perr == nil {
					return f, true, nil
				}
			}
			return 0, false, parseErr("a CVSS score is missing or outside 0 to 10")
		}
		return s, true, nil
	}
	v40, has40, err := scoreOf("cvssMetricV40")
	if err != nil {
		return rec, false, err
	}
	v31, has31, err := scoreOf("cvssMetricV31")
	if err != nil {
		return rec, false, err
	}
	v30, has30, err := scoreOf("cvssMetricV30")
	if err != nil {
		return rec, false, err
	}
	v20, has20, err := scoreOf("cvssMetricV2")
	if err != nil {
		return rec, false, err
	}
	if has40 {
		rec.V4 = &v40
	}
	switch {
	case has31:
		rec.V3 = &v31
	case has30:
		rec.V3 = &v30
	}
	switch {
	case has40:
		rec.Severity = cvssBand(v40)
	case has31:
		rec.Severity = cvssBand(v31)
	case has30:
		rec.Severity = cvssBand(v30)
	case has20:
		rec.Severity = cvss2Band(v20)
	}

	cwes := map[string]bool{}
	for i, w := range c.Weaknesses {
		if i >= nvdMaxWeakness {
			break
		}
		for _, d := range w.Description {
			if v := strings.ToUpper(strings.TrimSpace(scalarString(d.Value))); cweRe.MatchString(v) {
				cwes[v] = true
			}
		}
	}
	rec.CWE = sortedKeys(cwes, maxCWEs)

	vendors, products := map[string]bool{}, map[string]bool{}
	seen := 0
scan:
	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if seen++; seen > nvdMaxCPEs {
					break scan
				}
				if v, ok := m.Vulnerable.(bool); !ok || !v {
					if s, isStr := m.Vulnerable.(string); !isStr || s != "true" {
						continue
					}
				}
				vendor, product, ok := cpeNames(scalarString(m.Criteria))
				if !ok {
					continue
				}
				vendors[vendor], products[product] = true, true
			}
		}
	}
	rec.Vendors = sortedKeys(vendors, maxVendors)
	rec.Products = sortedKeys(products, maxProducts)
	return rec, true, nil
}

func parseCount(v any) (int, bool) {
	n, err := strconv.Atoi(scalarString(v))
	return n, err == nil && n >= 0
}

// cvssScore reads a base score: a number from 0 to 10, kept to one decimal.
func cvssScore(v any) (float64, bool) {
	f, err := strconv.ParseFloat(scalarString(v), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 10 {
		return 0, false
	}
	return math.Round(f*10) / 10, true
}

func cvssBand(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return "none"
}

func cvss2Band(s float64) string {
	switch {
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	}
	return "low"
}

// cpeNames returns the vendor and product of a CPE 2.3 formatted string
// ("cpe:2.3:a:vendor:product:version:…"), lower-cased. Colons inside a field are
// escaped with a backslash; escapes are removed from the name. A "*" or "-"
// (any, not applicable) is not a name.
const cpeFields = 13

func cpeNames(criteria string) (vendor, product string, ok bool) {
	if len(criteria) > 512 || !strings.HasPrefix(criteria, "cpe:2.3:") {
		return "", "", false
	}
	var fields []string
	var cur strings.Builder
	for i := 0; i < len(criteria); i++ {
		switch ch := criteria[i]; {
		case ch == '\\' && i+1 < len(criteria):
			i++
			cur.WriteByte(criteria[i])
		case ch == ':':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	fields = append(fields, cur.String())
	// A CPE 2.3 formatted string is "cpe:2.3:" and 11 more components, 13 in
	// all; anything else is not taken apart.
	if len(fields) != cpeFields && (!broken("cpeshort") || len(fields) < 5) {
		return "", "", false
	}
	vendor, product = strings.ToLower(fields[3]), strings.ToLower(fields[4])
	if !cpeNamRe.MatchString(vendor) || !cpeNamRe.MatchString(product) {
		return "", "", false
	}
	return vendor, product, true
}

func sortedKeys(m map[string]bool, limit int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ── The lookup loop ───────────────────────────────────────────────────────

// nvdJob is the NVD lookup's memory between passes: the times of the requests
// in the current rate-limit window, any back-off in force and the CVEs whose
// last answer was unusable.
type nvdJob struct {
	window       []time.Time
	blockedUntil time.Time
	fails        int
	badRun       int
	skip         map[string]time.Time
}

func (e *Enricher) runNVD(ctx context.Context) {
	j := &nvdJob{skip: map[string]time.Time{}}
	e.loop(ctx, enrichNVDID, func(ctx context.Context) { e.nvdPass(ctx, j) })
}

func (e *Enricher) nvdEnabled() bool {
	cfg := e.cfg()
	return cfg != nil && (cfg.Enrichment.NVD.Enabled || broken("nodisable"))
}

// rateWindow is the length of the NVD's rate-limit window.
func (e *Enricher) rateWindow() time.Duration {
	return time.Duration(float64(nvdRateWindow) / e.RateScale)
}

// pace waits until a request may be sent without passing limit requests in one
// window, then records it. It returns false when ctx ended first.
func (j *nvdJob) pace(ctx context.Context, e *Enricher, limit int) bool {
	if broken("nopace") {
		j.window = append(j.window, e.Now())
		return ctx.Err() == nil
	}
	win := e.rateWindow()
	for {
		now := e.Now()
		keep := j.window[:0]
		for _, t := range j.window {
			if now.Sub(t) < win {
				keep = append(keep, t)
			}
		}
		j.window = keep
		if len(j.window) < limit {
			j.window = append(j.window, now)
			return ctx.Err() == nil
		}
		if !sleep(ctx, win-now.Sub(j.window[0])+time.Millisecond) {
			return false
		}
	}
}

// block stops the lookup after a refusal: for as long as the server asked
// (Retry-After), or else an exponentially growing wait that starts at one rate
// window.
func (j *nvdJob) block(e *Enricher, err error) {
	j.fails++
	win := e.rateWindow()
	delay := win
	for i := 1; i < j.fails && delay < 20*win; i++ {
		delay *= 2
	}
	delay = min(delay, 20*win)
	if ra := retryAfterOf(err); ra > delay {
		delay = ra
	}
	j.blockedUntil = e.Now().Add(delay)
}

func (e *Enricher) nvdPass(ctx context.Context, j *nvdJob) {
	if !e.nvdEnabled() {
		j.blockedUntil, j.fails, j.badRun = time.Time{}, 0, 0
		return
	}
	for ctx.Err() == nil {
		cfg := e.cfg()
		if cfg == nil || !e.nvdEnabled() {
			return
		}
		if e.Now().Before(j.blockedUntil) {
			return
		}
		used, err := e.callsToday(ctx, enrichNVDID)
		if err != nil {
			if ctx.Err() == nil {
				e.Logger.Warn("enrichment could not read the call count", "job", enrichNVDID, "err", err)
			}
			return
		}
		remaining := cfg.Enrichment.NVD.DailyCap - used
		if broken("nocap") {
			remaining = nvdCandidateRows
		}
		if remaining <= 0 {
			return
		}
		ids, err := e.nvdCandidates(ctx, min(remaining, nvdCandidateRows), j)
		if err != nil {
			if ctx.Err() == nil {
				e.Logger.Warn("enrichment could not list CVEs to look up", "err", err)
			}
			return
		}
		if len(ids) == 0 {
			return
		}
		key := e.nvdKey(cfg)
		limit := nvdLimitNoKey
		if key != "" {
			limit = nvdLimitWithKey
		}
		for _, id := range ids {
			if ctx.Err() != nil || !e.nvdEnabled() || e.Now().Before(j.blockedUntil) {
				return
			}
			if !j.pace(ctx, e, limit) || !e.nvdEnabled() {
				return // the wait may have lasted a window: look at the config again
			}
			if !e.reserve(ctx, enrichNVDID, cfg.Enrichment.NVD.DailyCap) {
				return // the day's allowance is used up, or the count could not be saved
			}
			err := e.nvdLookup(ctx, id, key)
			if ctx.Err() != nil {
				return
			}
			e.setError(ctx, enrichNVDID, err)
			switch {
			case err == nil:
				j.fails, j.badRun = 0, 0
			case blocking(err):
				j.block(e, err)
				e.Logger.Warn("enrichment: the NVD is not usable right now", "job", enrichNVDID, "error", redact(Describe(err), key), "retry_in", j.blockedUntil.Sub(e.Now()).Round(time.Second).String())
				return
			default:
				// This CVE's answer is unusable; leave it alone for a while.
				if len(j.skip) >= nvdSkipMax {
					j.skip = map[string]time.Time{}
				}
				j.skip[id] = e.Now().Add(e.scaled(nvdSkipFor))
				j.badRun++
				if j.badRun >= nvdBadRun {
					j.block(e, err)
					j.badRun = 0
					return
				}
			}
		}
	}
}

// nvdCandidates lists the CVEs to look up: those never looked up, and those
// whose last answer is older than the TTL (a "not found" answer is kept for
// less, at most a day), newest-seen first.
func (e *Enricher) nvdCandidates(ctx context.Context, limit int, j *nvdJob) ([]string, error) {
	cfg := e.cfg()
	if cfg == nil {
		return nil, nil
	}
	now := e.Now()
	ttl := e.scaled(time.Duration(cfg.Enrichment.NVD.TTL))
	nfTTL := min(ttl, e.scaled(nvdNotFoundTTL))
	okCutoff, nfCutoff := now.Add(-ttl), now.Add(-nfTTL)
	if broken("nottl") {
		okCutoff = now.Add(time.Second) // always due
	}
	if broken("nonotfound") {
		nfCutoff = now.Add(time.Second)
	}
	skipped := []string{} // not nil: ANY(NULL) would match nothing
	for id, until := range j.skip {
		if now.Before(until) {
			skipped = append(skipped, id)
		} else {
			delete(j.skip, id)
		}
	}
	rows, err := e.Pool.Query(ctx, `SELECT c.cve_id FROM tt.cves c
		WHERE (c.nvd_checked_at IS NULL
		       OR (c.nvd_status = 'not_found' AND c.nvd_checked_at < $1)
		       OR (c.nvd_status = 'ok' AND c.nvd_checked_at < $2))
		  AND NOT (c.cve_id = ANY($3))
		ORDER BY (SELECT max(ic.item_fetched_at) FROM tt.item_cves ic WHERE ic.cve_id = c.id) DESC NULLS LAST, c.id DESC
		LIMIT $4`, nfCutoff, okCutoff, skipped, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if validCVE(id) {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// nvdLookup asks the NVD about one CVE and stores the answer.
func (e *Enricher) nvdLookup(ctx context.Context, id, key string) error {
	base, err := url.Parse(enrichURL("nvd", DefaultNVDURL))
	if err != nil {
		return configErr("the NVD url is not valid")
	}
	headers := map[string]string{}
	if key != "" && official("nvd", base, nvdHost) {
		headers["apiKey"] = key
	}
	q := base.Query()
	q.Set("cveId", id)
	base.RawQuery = q.Encode()
	var doc nvdCVEDoc
	if err := e.fetchJSON(ctx, base.String(), headers, nvdMaxBody, &doc); err != nil {
		var se *egress.StatusError
		if errors.As(err, &se) && se.Code == 404 {
			return e.nvdStore(ctx, id, nvdRecord{}, false)
		}
		return err
	}
	rec, found, err := parseNVD(&doc, id)
	if err != nil {
		return err
	}
	return e.nvdStore(ctx, id, rec, found)
}

func (e *Enricher) nvdStore(ctx context.Context, id string, rec nvdRecord, found bool) error {
	now := e.Now()
	if !found {
		_, err := e.Pool.Exec(ctx, `UPDATE tt.cves SET nvd_checked_at = $2, nvd_status = 'not_found' WHERE cve_id = $1`, id, now)
		return e.storeErr("nvd", err)
	}
	score := func(f *float64) *string {
		if f == nil {
			return nil
		}
		s := fmt.Sprintf("%.1f", *f)
		return &s
	}
	var sev *string
	if rec.Severity != "" {
		sev = &rec.Severity
	}
	query := `UPDATE tt.cves SET
			cvss_v3 = COALESCE($2::numeric, cvss_v3), cvss_v4 = COALESCE($3::numeric, cvss_v4),
			severity = COALESCE($4, severity),
			cwe = CASE WHEN cardinality($5::text[]) > 0 THEN $5::text[] ELSE cwe END,
			vendors = CASE WHEN cardinality($6::text[]) > 0 THEN $6::text[] ELSE vendors END,
			products = CASE WHEN cardinality($7::text[]) > 0 THEN $7::text[] ELSE products END,
			nvd_checked_at = $8, nvd_status = 'ok', updated_at = $8
		WHERE cve_id = $1`
	if broken("nullwipe") {
		query = `UPDATE tt.cves SET cvss_v3 = $2::numeric, cvss_v4 = $3::numeric, severity = $4,
			cwe = $5::text[], vendors = $6::text[], products = $7::text[],
			nvd_checked_at = $8, nvd_status = 'ok', updated_at = $8 WHERE cve_id = $1`
	}
	_, err := e.Pool.Exec(ctx, query, id, score(rec.V3), score(rec.V4), sev,
		nonNil(rec.CWE), nonNil(rec.Vendors), nonNil(rec.Products), now)
	return e.storeErr("nvd", err)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// storeErr turns a database error into the category stored for the run. The
// database's own message goes to the log (it holds nothing a server sent).
func (e *Enricher) storeErr(job string, err error) error {
	if err == nil {
		return nil
	}
	e.Logger.Warn("enrichment could not save", "job", job, "err", err)
	return &fetchError{catStore, "saving the enrichment failed"}
}
