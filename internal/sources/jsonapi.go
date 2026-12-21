package sources

import (
	"context"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/jsonpath"
)

// jsonAPIConnector reads a generic JSON endpoint. mapping.items selects the
// entries from the document; the other mapping paths are evaluated against each
// entry (so "$.headline" is the entry's headline field). A path only selects
// data; it cannot run anything (internal/jsonpath).
type jsonAPIConnector struct{}

func (jsonAPIConnector) Fetch(ctx context.Context, env Env, src config.Source, st State) (*Result, error) {
	m := src.Mapping
	if m == nil {
		return nil, configErr("the source has no mapping")
	}
	paths := map[string]*jsonpath.Path{}
	for name, expr := range map[string]string{"items": m.Items, "title": m.Title, "link": m.Link, "published": m.Published, "body": m.Body} {
		if expr == "" {
			continue
		}
		p, err := jsonpath.Parse(expr)
		if err != nil {
			return nil, configErr("mapping." + name + " is not a valid path")
		}
		paths[name] = p
	}
	if paths["items"] == nil || paths["title"] == nil || paths["link"] == nil {
		return nil, configErr("mapping needs items, title and link")
	}
	var doc any
	res, err := getJSON(ctx, env, src, st, src.URL, "", nil, &doc)
	if err != nil || res.NotModified {
		return res, err
	}
	entries := paths["items"].Select(doc)
	if len(entries) > 20*MaxItemsPerFetch {
		entries = entries[:20*MaxItemsPerFetch]
	}
	for _, e := range entries {
		get := func(name string) any {
			if p := paths[name]; p != nil {
				if v, ok := p.First(e); ok {
					return v
				}
			}
			return nil
		}
		it := Item{
			Title:     scalarString(get("title")),
			URL:       scalarString(get("link")),
			Summary:   scalarString(get("body")),
			Published: parseTime(get("published")),
		}
		it.GUID = it.URL
		if it.Title == "" && it.URL == "" {
			continue
		}
		res.Items = append(res.Items, it)
	}
	res.Items = newestFirst(res.Items)
	return res, nil
}
