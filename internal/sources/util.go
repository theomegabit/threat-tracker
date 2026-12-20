package sources

import (
	"encoding/json"
	"html"
	"regexp"
	"sort"
	"strconv"
	"time"
)

func sortStable(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].Published, items[j].Published
		if a.IsZero() != b.IsZero() {
			return !a.IsZero()
		}
		return a.After(b)
	})
}

// scalarString renders a JSON scalar as text; objects, arrays and null come
// back empty.
func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

var timeLayouts = []string{
	time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04:05.000", "2006-01-02 15:04:05",
	time.RFC1123Z, time.RFC1123, time.RFC822Z, time.RFC822, "2006-01-02", "2006/01/02", "Jan 2, 2006", "2 Jan 2006",
}

// parseTime reads the date formats feeds and APIs use, and Unix seconds or
// milliseconds. The zero time means unparseable.
func parseTime(v any) time.Time {
	s := scalarString(v)
	if s == "" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && len(s) >= 9 {
		switch {
		case len(s) <= 11:
			return time.Unix(n, 0).UTC()
		case len(s) <= 14:
			return time.UnixMilli(n).UTC()
		}
		return time.Time{}
	}
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,12}$`)

func validCVE(id string) bool { return cveRe.MatchString(id) }

// htmlText escapes untrusted text before it is put into the HTML a connector
// builds (the sanitizer runs over the result anyway).
func htmlText(s string) string { return html.EscapeString(s) }
