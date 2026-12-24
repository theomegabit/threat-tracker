package auth

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/ioc"
)

// Import and export of tracked indicators: CSV and STIX 2.1. Both are read
// strictly (an unknown column, a malformed document or an unsupported pattern is
// refused or rejected row by row, never guessed at) and bounded.
//
// An import never turns sharing on from the file: share is the request's choice
// (default ioc_tracker.default_share), so a document cannot send indicators to
// providers by itself. Export therefore leaves share out of STIX and writes it
// to the CSV for the reader only; an import ignores that column.

// csvColumns are the columns of the export, and the only ones an import reads.
var csvColumns = []string{"type", "value", "value_defanged", "tags", "notes", "case_name", "recheck_interval", "share",
	"status", "added_at", "last_checked_at", "changed_at", "seen_in_feed_items"}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func timeCell(t *time.Time) string {
	if t == nil {
		return ""
	}
	return stamp(*t)
}

// csvEsc is csvSafe made reversible: a value that already starts with an
// apostrophe gets one more, so on import a leading apostrophe is always the
// escape and is removed (csvUnsafe), and every exported cell reads back as it
// was (a note "'=1+1" is exported with a second apostrophe in front).
func csvEsc(v string) string {
	if strings.HasPrefix(v, "'") {
		return "'" + v
	}
	return csvSafe(v)
}

// csvUnsafe undoes csvEsc: one leading apostrophe is the escape.
func csvUnsafe(v string) string {
	return strings.TrimPrefix(v, "'")
}

func (q *request) iocExportCSV() {
	if _, ok := q.iocConfig(); !ok {
		return
	}
	f, msg := q.parseFilter(false)
	if msg != "" {
		jsonError(q.w, 400, msg)
		return
	}
	list, _, err := q.iocQuery(f, true)
	if err != nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return
	}
	hd := q.w.Header()
	hd.Set("Content-Type", "text/csv; charset=utf-8")
	hd.Set("Content-Disposition", `attachment; filename="tracked-iocs.csv"`)
	w := csv.NewWriter(q.w)
	_ = w.Write(csvColumns)
	for _, v := range list {
		notes, caseName := "", ""
		if v.Notes != nil {
			notes = *v.Notes
		}
		if v.CaseName != nil {
			caseName = *v.CaseName
		}
		tags := make([]string, len(v.Tags))
		for i, t := range v.Tags {
			tags[i] = csvEsc(t)
		}
		_ = w.Write([]string{v.Type, csvEsc(v.Value), csvEsc(v.Display), strings.Join(tags, "|"), csvEsc(notes), csvEsc(caseName),
			v.RecheckInterval, strconv.FormatBool(v.Share), v.Status, stamp(v.AddedAt), timeCell(v.LastCheckedAt), timeCell(v.ChangedAt),
			strconv.Itoa(v.SeenInFeedItems)})
	}
	w.Flush()
}

func (q *request) iocExportSTIX() {
	if _, ok := q.iocConfig(); !ok {
		return
	}
	f, msg := q.parseFilter(false)
	if msg != "" {
		jsonError(q.w, 400, msg)
		return
	}
	list, _, err := q.iocQuery(f, true)
	if err != nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
		return
	}
	objects := []map[string]any{}
	for _, v := range list {
		pattern := stixPatternFor(v.Type, v.Value)
		if pattern == "" {
			continue // wallets have no standard observable: CSV only
		}
		created := stamp(v.AddedAt)
		ind := map[string]any{
			"type": "indicator", "spec_version": "2.1", "id": "indicator--" + uuid5("tracked:"+v.Type+":"+v.Value),
			"created": created, "modified": created, "name": v.Type + ": " + v.Value, "pattern": pattern,
			"pattern_type": "stix", "pattern_version": "2.1", "valid_from": created, "indicator_types": []string{"malicious-activity"},
			"x_tt_recheck_seconds": recheckSeconds(v.RecheckInterval), "x_tt_status": v.Status,
		}
		if len(v.Tags) > 0 {
			ind["labels"] = v.Tags
		}
		if v.Notes != nil {
			ind["description"] = *v.Notes
		}
		if v.CaseName != nil {
			ind["x_tt_case_name"] = *v.CaseName
		}
		objects = append(objects, ind)
	}
	hd := q.w.Header()
	hd.Set("Content-Type", "application/stix+json;version=2.1")
	hd.Set("Content-Disposition", `attachment; filename="tracked-iocs.stix.json"`)
	jsonOK(q.w, map[string]any{"type": "bundle", "id": "bundle--" + uuid5("tracked-bundle:"+strconv.Itoa(len(objects))+":"+stamp(time.Now())), "objects": objects})
}

func recheckSeconds(s string) int64 {
	secs, _ := parseRecheck(s)
	return secs
}

// importRow is one indicator read from a document, before it is checked.
type importRow struct {
	typ, value string
	meta       iocMeta
}

// ── CSV ───────────────────────────────────────────────────────────────────

func parseCSV(data string) ([]importRow, string) {
	data = strings.TrimPrefix(data, "\ufeff")
	r := csv.NewReader(strings.NewReader(data))
	r.FieldsPerRecord = 0 // every record has the header's width
	header, err := r.Read()
	if err != nil {
		return nil, "the CSV has no header row"
	}
	col := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(h))
		known := false
		for _, c := range csvColumns {
			known = known || c == h
		}
		if !known {
			return nil, "unknown column"
		}
		if _, dup := col[h]; dup {
			return nil, "duplicate column"
		}
		col[h] = i
	}
	vi, ok := col["value"]
	if !ok {
		return nil, "the CSV needs a value column"
	}
	var rows []importRow
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "the CSV is malformed"
		}
		if len(rows) >= maxImportRows {
			return nil, "more than 500 rows"
		}
		cell := func(name string) (string, bool) {
			i, ok := col[name]
			if !ok {
				return "", false
			}
			return csvUnsafe(rec[i]), true
		}
		row := importRow{value: csvUnsafe(rec[vi])}
		row.typ, _ = cell("type")
		if i, ok := col["tags"]; ok && rec[i] != "" { // each tag carries its own escape (csvEsc per tag)
			s := rec[i]
			t := []string{}
			for _, p := range strings.Split(s, "|") {
				t = append(t, csvUnsafe(p))
			}
			row.meta.Tags = &t
		}
		if s, ok := cell("notes"); ok {
			row.meta.Notes = &s
		}
		if s, ok := cell("case_name"); ok {
			row.meta.CaseName = &s
		}
		if s, ok := cell("recheck_interval"); ok && s != "" {
			row.meta.RecheckInterval = &s
		}
		if s, ok := cell("status"); ok && s != "" {
			row.meta.Status = &s
		}
		rows = append(rows, row)
	}
	return rows, ""
}

// ── STIX ──────────────────────────────────────────────────────────────────

var stixPattern = regexp.MustCompile(`^\[(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|email-addr:value|file:hashes\.(?:MD5|'SHA-1'|'SHA-256'|'SHA-512')|autonomous-system:number) = (?:'((?:[^'\\]|\\.)*)'|(\d{1,10}))\]$`)

var stixTypes = map[string]string{
	"ipv4-addr:value": "ipv4", "ipv6-addr:value": "ipv6", "domain-name:value": "domain", "url:value": "url", "email-addr:value": "email",
	"file:hashes.MD5": "md5", "file:hashes.'SHA-1'": "sha1", "file:hashes.'SHA-256'": "sha256", "file:hashes.'SHA-512'": "sha512",
	"autonomous-system:number": "asn",
}

var stixUnescape = strings.NewReplacer(`\\`, `\`, `\'`, `'`)

// stixIndicator is an indicator as an import reads it. Properties it does not
// name are ignored (STIX objects carry many); the ones it names must have the
// right type.
type stixIndicator struct {
	Type        string   `json:"type"`
	Pattern     string   `json:"pattern"`
	PatternType string   `json:"pattern_type"`
	Labels      []string `json:"labels"`
	Description *string  `json:"description"`
	CaseName    *string  `json:"x_tt_case_name"`
	Recheck     *int64   `json:"x_tt_recheck_seconds"`
	Status      *string  `json:"x_tt_status"`
}

func parseSTIX(data string) (rows []importRow, rej []rejected, skipped int, msg string) {
	var bundle struct {
		Type    string            `json:"type"`
		Objects []json.RawMessage `json:"objects"`
	}
	dec := json.NewDecoder(strings.NewReader(data))
	if err := dec.Decode(&bundle); err != nil || bundle.Type != "bundle" {
		return nil, nil, 0, "not a STIX 2.1 bundle"
	}
	if _, err := dec.Token(); err != io.EOF { // nothing may follow the bundle
		return nil, nil, 0, "not a STIX 2.1 bundle"
	}
	if len(bundle.Objects) > maxImportRows {
		return nil, nil, 0, "more than 500 objects"
	}
	for i, raw := range bundle.Objects {
		var o stixIndicator
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, nil, 0, "an object is malformed"
		}
		if o.Type != "indicator" {
			skipped++
			continue
		}
		m := stixPattern.FindStringSubmatch(o.Pattern)
		if o.PatternType != "stix" || m == nil {
			rej = append(rej, rejected{i, "the pattern is not a single supported comparison"})
			continue
		}
		row := importRow{typ: stixTypes[m[1]]}
		if m[3] != "" {
			n := strings.TrimLeft(m[3], "0")
			if n == "" {
				rej = append(rej, rejected{i, "not a supported ASN"})
				continue
			}
			row.value = "AS" + n
		} else {
			row.value = stixUnescape.Replace(m[2])
		}
		if len(o.Labels) > 0 {
			l := o.Labels
			row.meta.Tags = &l
		}
		row.meta.Notes = o.Description
		row.meta.CaseName = o.CaseName
		row.meta.Status = o.Status
		if o.Recheck != nil {
			s := strconv.FormatInt(*o.Recheck, 10) + "s"
			row.meta.RecheckInterval = &s
		}
		rows = append(rows, row)
	}
	return rows, rej, skipped, ""
}

// iocImport answers POST /api/ioc-tracker/import {"format": "csv" | "stix",
// "data": "...", "share": bool, "dry_run": bool}.
func (q *request) iocImport() {
	cfg, ok := q.iocWritable()
	if !ok {
		return
	}
	var in struct {
		Format string `json:"format"`
		Data   string `json:"data"`
		Share  *bool  `json:"share"`
		DryRun bool   `json:"dry_run"`
	}
	if !q.decode(&in) {
		return
	}
	if len(in.Data) > maxImportBytes {
		jsonError(q.w, 413, "the document is longer than 56 KiB")
		return
	}
	var rows []importRow
	var rej []rejected
	skipped := 0
	switch in.Format {
	case "csv":
		var msg string
		if rows, msg = parseCSV(in.Data); msg != "" {
			jsonError(q.w, 422, msg)
			return
		}
	case "stix":
		var msg string
		if rows, rej, skipped, msg = parseSTIX(in.Data); msg != "" {
			jsonError(q.w, 422, msg)
			return
		}
	default:
		jsonError(q.w, 400, "format must be csv or stix")
		return
	}
	type ready struct {
		typ, value string
		f          iocFields
	}
	var items []ready
	for i, r := range rows {
		m := r.meta
		m.Share = in.Share // never from the file
		f, msg := m.resolve(cfg)
		if msg != "" {
			rej = append(rej, rejected{i, msg})
			continue
		}
		var typ, value string
		if r.typ != "" {
			v, err := ioc.Normalize(q.s.iocs.ref, r.typ, r.value, cfg.Extraction.BenignDomains)
			if err != nil {
				rej = append(rej, rejected{i, iocReason(err)})
				continue
			}
			typ, value = r.typ, v
		} else {
			c, err := ioc.Detect(q.s.iocs.ref, r.value, cfg.Extraction.BenignDomains)
			if err != nil {
				rej = append(rej, rejected{i, iocReason(err)})
				continue
			}
			typ, value = c.Type, c.Value
		}
		items = append(items, ready{typ, value, f})
	}
	if in.DryRun {
		types := make([]string, len(items))
		for i, it := range items {
			types[i] = it.typ
		}
		jsonOK(q.w, map[string]any{"dry_run": true, "valid": len(items), "skipped": skipped, "rejected": rejectedList(rej), "types": typeCounts(types)})
		return
	}
	out := q.saveItems(cfg, func(yield func(typ, value string, f iocFields) bool) {
		for _, it := range items {
			if !yield(it.typ, it.value, it.f) {
				return
			}
		}
	}, "ioc.import")
	if out == nil {
		return
	}
	out["skipped"], out["rejected"] = skipped, rejectedList(rej)
	jsonOK(q.w, out)
}
