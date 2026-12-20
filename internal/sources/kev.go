package sources

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// kevConnector reads the CISA Known Exploited Vulnerabilities catalog (one
// JSON file). Each vulnerability becomes an item whose date is the day CISA
// added it; the newest MaxItemsPerFetch are kept.
type kevConnector struct{}

type kevDocument struct {
	Vulnerabilities []struct {
		CVEID             any `json:"cveID"`
		VendorProject     any `json:"vendorProject"`
		Product           any `json:"product"`
		VulnerabilityName any `json:"vulnerabilityName"`
		DateAdded         any `json:"dateAdded"`
		ShortDescription  any `json:"shortDescription"`
		RequiredAction    any `json:"requiredAction"`
		DueDate           any `json:"dueDate"`
		Ransomware        any `json:"knownRansomwareCampaignUse"`
		Notes             any `json:"notes"`
	} `json:"vulnerabilities"`
}

func (kevConnector) Fetch(ctx context.Context, env Env, src config.Source, st State) (*Result, error) {
	var doc kevDocument
	res, err := getJSON(ctx, env, src, st, FetchURL(src), "", nil, &doc)
	if err != nil || res.NotModified {
		return res, err
	}
	if doc.Vulnerabilities == nil {
		return nil, parseErr("the response is not a CISA KEV catalog (no vulnerabilities list)")
	}
	for _, v := range doc.Vulnerabilities {
		id := strings.TrimSpace(scalarString(v.CVEID))
		if !validCVE(id) {
			continue
		}
		name := scalarString(v.VulnerabilityName)
		var b strings.Builder
		b.WriteString("<p>")
		fmt.Fprintf(&b, "%s %s: %s. ", htmlText(scalarString(v.VendorProject)), htmlText(scalarString(v.Product)), htmlText(scalarString(v.ShortDescription)))
		b.WriteString("</p>")
		if a := scalarString(v.RequiredAction); a != "" {
			b.WriteString("<p>Required action: " + htmlText(a))
			if d := scalarString(v.DueDate); d != "" {
				b.WriteString(" Due " + htmlText(d) + ".")
			}
			b.WriteString("</p>")
		}
		if r := scalarString(v.Ransomware); r != "" {
			b.WriteString("<p>Known ransomware campaign use: " + htmlText(r) + ".</p>")
		}
		res.Items = append(res.Items, Item{
			GUID:      "kev:" + id,
			URL:       "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + url.QueryEscape(id),
			Title:     id + " – " + name,
			Summary:   b.String(),
			Published: parseTime(v.DateAdded),
		})
	}
	res.Items = newestFirst(res.Items)
	return res, nil
}
