package auth

import (
	"context"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/integrations"
)

// The discussion widgets (design §8.2, §10): "most discussed" ranks items by
// how many posts the discussion integrations found for them, and "social"
// lists the newest posts of the social queries. Both read what the worker
// stored; neither makes a request, and neither shows a post whose link is not
// http or https.

const socialPrefix = "social:"

// discussedKeys is the SQL list of group keys an item f's discussions are
// stored under: the CVE IDs it mentions and its canonical URL.
const discussedKeys = `(SELECT coalesce(array_agg(c.cve_id), '{}') FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id WHERE ic.item_id = f.id)
	|| coalesce((SELECT array_agg(i.canonical_url) FROM tt.items i WHERE i.id = f.id AND i.fetched_at = f.fetched_at AND i.canonical_url IS NOT NULL), '{}')`

// rankedByDiscussion answers top-list with rank_by=discussed: the items of the
// scope with the most posts, then the newest.
// Only posts from the same window count (posted then, or found then when the
// platform gives no time).
func (q *request) rankedByDiscussion(ctx context.Context, f widgetFilters, b *qb, cte, lim string, since time.Time) (any, error) {
	from := b.add(since)
	rows, err := q.s.pool.Query(ctx, cte+`SELECT `+itemCols+`, dc.n, dc.p FROM f
		CROSS JOIN LATERAL (SELECT count(*) AS n, count(DISTINCT platform) AS p
		                      FROM (SELECT DISTINCT d.platform, d.url FROM tt.discussions d
		                             WHERE d.group_key = ANY(`+discussedKeys+`) AND d.url ~ '^https?://'
		                               AND coalesce(d.posted_at, d.fetched_at) >= `+from+`) u) dc
		WHERE dc.n > 0 ORDER BY dc.n DESC, f.fetched_at DESC, f.id DESC LIMIT `+lim, b.args...)
	if err != nil {
		return nil, err
	}
	items, err := scanItems(rows, func(it *widgetItem) []any { return []any{&it.Discussions, &it.Platforms} })
	if err != nil {
		return nil, err
	}
	return map[string]any{"rank_by": f.rankBy, "items": items}, nil
}

// widgetMostDiscussed answers the most-discussed widget.
func (q *request) widgetMostDiscussed(ctx context.Context, f widgetFilters, now time.Time) (any, error) {
	b := &qb{}
	since := now.Add(-f.window)
	cte := f.scoped(b, since, now, q.user.id)
	f.rankBy = "discussed"
	return q.rankedByDiscussion(ctx, f, b, cte, b.add(f.limit), since)
}

type socialPost struct {
	Platform string     `json:"platform"`
	Query    string     `json:"query"`
	Title    *string    `json:"title"`
	Author   *string    `json:"author"`
	URL      string     `json:"url"`
	Score    *float64   `json:"score"`
	PostedAt *time.Time `json:"posted_at"`
}

// widgetSocial answers the social-feed widget: the newest posts of the social
// queries (group keys "social:<query>") posted within the window.
//
// Only the queries configured now, on the platforms switched on now, are shown:
// switching a platform off or deleting a query hides its posts at once.
func (q *request) widgetSocial(ctx context.Context, f widgetFilters, cfg *config.Config, now time.Time) (any, error) {
	since := now.Add(-f.window)
	var platforms, keys []string
	in := cfg.Integrations
	for _, p := range []struct {
		id      string
		on      bool
		queries []string
	}{{"x", in.X.Enabled, in.X.SocialQueries}, {"bluesky", in.Bluesky.Enabled, in.Bluesky.SocialQueries}, {"mastodon", in.Mastodon.Enabled, in.Mastodon.SocialQueries}} {
		if !p.on {
			continue
		}
		for _, sq := range integrations.SocialQueries(p.queries) {
			platforms = append(platforms, p.id)
			keys = append(keys, socialPrefix+sq)
		}
	}
	if len(keys) == 0 {
		return map[string]any{"since": since.UTC(), "posts": []socialPost{}}, nil
	}
	rows, err := q.s.pool.Query(ctx, `
		SELECT platform, substr(group_key, $1), title, author, url, score::float8, posted_at FROM (
		  SELECT DISTINCT ON (platform, url) platform, group_key, title, author, url, score, posted_at
		    FROM tt.discussions
		   WHERE group_key LIKE 'social:%' AND url ~ '^https?://' AND coalesce(posted_at, fetched_at) >= $2
		     AND (platform, group_key) IN (SELECT * FROM unnest($4::text[], $5::text[]))
		   ORDER BY platform, url, fetched_at DESC) d
		 ORDER BY coalesce(posted_at, '-infinity') DESC, platform, url LIMIT $3`, len(socialPrefix)+1, since, f.limit, platforms, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	posts := []socialPost{}
	for rows.Next() {
		var p socialPost
		if err := rows.Scan(&p.Platform, &p.Query, &p.Title, &p.Author, &p.URL, &p.Score, &p.PostedAt); err != nil {
			return nil, err
		}
		posts = append(posts, p)
	}
	return map[string]any{"since": since.UTC(), "posts": posts}, rows.Err()
}
