package sources

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// nvdConnector polls the NVD CVE API 2.0 for CVEs that changed since the last
// run. The stored cursor is the end of the last time window; a first run looks
// back nvdFirstLookback, and an idle source's gap is cut to nvdMaxLookback (the
// API refuses ranges over 120 days, and a feed reader wants recent items, not a
// backlog).
//
// One poll reads one page of nvdPageSize results. When a window holds more, the
// cursor keeps the window and the index to continue from ("start|end|index"), so
// the next poll carries on where this one stopped and nothing is skipped.
type nvdConnector struct{}

const (
	nvdPageSize      = MaxItemsPerFetch
	nvdFirstLookback = 6 * time.Hour
	nvdMaxLookback   = 7 * 24 * time.Hour
	nvdTimeLayout    = "2006-01-02T15:04:05.000"
)

type nvdPage struct {
	TotalResults    any `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           any `json:"id"`
			Published    any `json:"published"`
			LastModified any `json:"lastModified"`
			Descriptions []struct {
				Lang  any `json:"lang"`
				Value any `json:"value"`
			} `json:"descriptions"`
			Metrics map[string][]struct {
				CVSSData struct {
					BaseScore    any `json:"baseScore"`
					BaseSeverity any `json:"baseSeverity"`
				} `json:"cvssData"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func (nvdConnector) Fetch(ctx context.Context, env Env, src config.Source, st State) (*Result, error) {
	now := env.Now().UTC()
	start, end, index := nvdWindow(st.Cursor, now)
	base, err := url.Parse(FetchURL(src))
	if err != nil {
		return nil, configErr("the source url is not valid")
	}
	extra := map[string]string{}
	if env.NVDKey != "" && official("nvd", base, nvdHost) {
		extra["apiKey"] = env.NVDKey
	}
	q := base.Query()
	q.Set("lastModStartDate", start.Format(nvdTimeLayout)+"+00:00")
	q.Set("lastModEndDate", end.Format(nvdTimeLayout)+"+00:00")
	q.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
	q.Set("startIndex", strconv.Itoa(index))
	base.RawQuery = q.Encode()
	var doc nvdPage
	res, err := getJSON(ctx, env, src, State{}, base.String(), "", extra, &doc)
	if err != nil {
		return nil, err
	}
	for _, v := range doc.Vulnerabilities {
		c := v.CVE
		id := strings.TrimSpace(scalarString(c.ID))
		if !validCVE(id) {
			continue
		}
		desc := ""
		for _, d := range c.Descriptions {
			if scalarString(d.Lang) == "en" {
				desc = scalarString(d.Value)
				break
			}
		}
		title := id
		if desc != "" {
			title += ": " + firstSentence(desc, 140)
		}
		var b strings.Builder
		b.WriteString("<p>" + htmlText(desc) + "</p>")
		if s := nvdScore(c.Metrics); s != "" {
			b.WriteString("<p>" + htmlText(s) + "</p>")
		}
		res.Items = append(res.Items, Item{
			GUID:      "nvd:" + id,
			URL:       "https://nvd.nist.gov/vuln/detail/" + id,
			Title:     title,
			Summary:   b.String(),
			Published: parseTime(c.Published),
		})
	}
	res.CursorSet = true
	total, _ := strconv.Atoi(scalarString(doc.TotalResults))
	if next := index + len(doc.Vulnerabilities); len(doc.Vulnerabilities) > 0 && next < total {
		res.Cursor = fmt.Sprintf("%s|%s|%d", start.Format(time.RFC3339), end.Format(time.RFC3339), next)
	} else {
		res.Cursor = end.Format(time.RFC3339)
	}
	res.Items = newestFirst(res.Items)
	return res, nil
}

// nvdWindow reads the cursor: the window to ask for and the index to start at.
func nvdWindow(cursor string, now time.Time) (start, end time.Time, index int) {
	if parts := strings.Split(cursor, "|"); len(parts) == 3 {
		s, errS := time.Parse(time.RFC3339, parts[0])
		e, errE := time.Parse(time.RFC3339, parts[1])
		i, errI := strconv.Atoi(parts[2])
		if errS == nil && errE == nil && errI == nil && i >= 0 && e.After(s) {
			return s, e, i
		}
	}
	start = now.Add(-nvdFirstLookback)
	if t, err := time.Parse(time.RFC3339, cursor); err == nil {
		start = t
	}
	if floor := now.Add(-nvdMaxLookback); start.Before(floor) {
		start = floor
	}
	if start.After(now) {
		start = now
	}
	return start, now, 0
}

// nvdScore reports the best CVSS score in the metrics, newest version first.
func nvdScore(metrics map[string][]struct {
	CVSSData struct {
		BaseScore    any `json:"baseScore"`
		BaseSeverity any `json:"baseSeverity"`
	} `json:"cvssData"`
}) string {
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		if list := metrics[key]; len(list) > 0 {
			d := list[0].CVSSData
			label := map[string]string{"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}[key]
			out := fmt.Sprintf("CVSS %s base score %s", label, scalarString(d.BaseScore))
			if sev := scalarString(d.BaseSeverity); sev != "" {
				out += " (" + sev + ")"
			}
			return out + "."
		}
	}
	return ""
}

// firstSentence cuts s at its first sentence end, or at limit characters.
func firstSentence(s string, limit int) string {
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.Index(s, ". "); i > 0 && i < limit {
		return s[:i+1]
	}
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}
