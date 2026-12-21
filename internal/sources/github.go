package sources

import (
	"context"
	"net/url"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// githubConnector reads the GitHub Security Advisories REST API: the 100 most
// recently updated reviewed advisories per poll (the API's own paging is not
// followed; the next poll sees the next changes). A token from
// integrations.github is sent when set; it raises the rate limit.
type githubConnector struct{}

type ghAdvisory struct {
	GHSAID      any `json:"ghsa_id"`
	CVEID       any `json:"cve_id"`
	HTMLURL     any `json:"html_url"`
	Summary     any `json:"summary"`
	Description any `json:"description"`
	Severity    any `json:"severity"`
	PublishedAt any `json:"published_at"`
	Vulns       []struct {
		Package struct {
			Ecosystem any `json:"ecosystem"`
			Name      any `json:"name"`
		} `json:"package"`
		Range any `json:"vulnerable_version_range"`
	} `json:"vulnerabilities"`
}

func (githubConnector) Fetch(ctx context.Context, env Env, src config.Source, st State) (*Result, error) {
	base, err := url.Parse(FetchURL(src))
	if err != nil {
		return nil, configErr("the source url is not valid")
	}
	q := base.Query()
	if q.Get("per_page") == "" {
		q.Set("per_page", "100")
	}
	if q.Get("type") == "" {
		q.Set("type", "reviewed")
	}
	if q.Get("sort") == "" {
		q.Set("sort", "updated")
		q.Set("direction", "desc")
	}
	base.RawQuery = q.Encode()
	extra := map[string]string{"X-GitHub-Api-Version": "2022-11-28"}
	if env.GitHubToken != "" && src.Auth == nil && official("github", base, githubHost) {
		extra["Authorization"] = "Bearer " + env.GitHubToken
	}
	var list []ghAdvisory
	res, err := getJSON(ctx, env, src, st, base.String(), "application/vnd.github+json", extra, &list)
	if err != nil || res.NotModified {
		return res, err
	}
	for _, a := range list {
		ghsa := scalarString(a.GHSAID)
		if ghsa == "" {
			continue
		}
		ids := ghsa
		if cve := scalarString(a.CVEID); cve != "" {
			ids = cve + " / " + ghsa
		}
		title := scalarString(a.Summary)
		if title == "" {
			title = ghsa
		}
		var b strings.Builder
		b.WriteString("<p>" + htmlText(ids) + " · severity " + htmlText(scalarString(a.Severity)) + "</p>")
		for _, v := range a.Vulns {
			name := scalarString(v.Package.Name)
			if name == "" {
				continue
			}
			b.WriteString("<p>" + htmlText(scalarString(v.Package.Ecosystem)) + " " + htmlText(name) + " " + htmlText(scalarString(v.Range)) + "</p>")
		}
		b.WriteString("<p>" + htmlText(scalarString(a.Description)) + "</p>")
		res.Items = append(res.Items, Item{
			GUID:      "ghsa:" + ghsa,
			URL:       scalarString(a.HTMLURL),
			Title:     title + " (" + ids + ")",
			Summary:   b.String(),
			Published: parseTime(a.PublishedAt),
		})
	}
	res.Items = newestFirst(res.Items)
	return res, nil
}
