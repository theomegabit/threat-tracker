package grouping

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Bounds of the read API.
const (
	// MaxScanItems is how many items one request groups (the newest in the
	// window); a window with more is cut and the answer says so.
	MaxScanItems = 20000
	// MaxWindow is the widest `since` window.
	MaxWindow = 30 * 24 * time.Hour
	// DefaultLimit and MaxLimit bound the groups per page.
	DefaultLimit = 50
	MaxLimit     = 200
	// MaxGroupItems is how many items of one group are listed (count is whole).
	MaxGroupItems = 100
)

// ErrBadCursor is returned for a cursor that is not one this package made.
var ErrBadCursor = errors.New("invalid cursor")

// Query is one request for grouped items.
type Query struct {
	Mode   string
	Since  time.Time
	Limit  int
	Cursor string
	UserID int64
	// Extra is an optional extra condition on the item alias "i", written as
	// " AND ..." (the widgets' shared filters); ExtraArgs are its arguments,
	// numbered from $4. It must come from code, never from a request.
	Extra     string
	ExtraArgs []any
	// ScanLimit, when positive and below MaxScanItems, is how many of the newest
	// items in the window are grouped (a widget that shows the newest groups
	// does not need the whole window). The answer says Truncated when it cut.
	ScanLimit int
	// NoMarks leaves the users' hidden marks out of the query: for the worker,
	// which has no access to them.
	NoMarks bool
}

// Item is one item of a group.
type Item struct {
	ID           int64      `json:"id"`
	Title        string     `json:"title"`
	Source       string     `json:"source"`
	CanonicalURL *string    `json:"canonical_url"`
	PublishedAt  *time.Time `json:"published_at"`
	FetchedAt    time.Time  `json:"fetched_at"`
	Watchlist    bool       `json:"watchlist"`
}

// Group is a set of items that share a key.
type Group struct {
	Key         string    `json:"key"`
	Count       int       `json:"count"`
	SourceCount int       `json:"source_count"`
	NewestAt    time.Time `json:"newest_at"`
	CVEs        []string  `json:"cves"`
	Actors      []string  `json:"actors"`
	Items       []Item    `json:"items"`
}

// Result is the answer to a Query.
type Result struct {
	Mode       string    `json:"mode"`
	Since      time.Time `json:"since"`
	Groups     []Group   `json:"groups"`
	NextCursor string    `json:"next_cursor,omitempty"`
	// Truncated: the window held more than MaxScanItems items; the oldest were
	// left out.
	Truncated bool `json:"truncated"`
}

type row struct {
	Item
	cluster *string
	cves    []string
	actors  []string
	sources []string
}

// Run reads the newest items since the query's time (the ones the user has not
// hidden) and groups them in the mode. It only reads.
func Run(ctx context.Context, pool *pgxpool.Pool, q Query) (*Result, error) {
	if !ValidMode(q.Mode) {
		return nil, fmt.Errorf("unknown mode %q", q.Mode)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	limit = min(limit, MaxLimit)
	after, err := decodeCursor(q.Cursor)
	if err != nil {
		return nil, err
	}
	scan := MaxScanItems
	if q.ScanLimit > 0 && q.ScanLimit < scan {
		scan = q.ScanLimit
	}
	user := q.UserID
	if broken("api-hidden") {
		user = 0 // the old behaviour: nobody's hidden marks are looked at
	}
	notHidden := `
		   AND NOT EXISTS (SELECT 1 FROM tt.item_marks m WHERE m.user_id = $2 AND m.item_id = i.id AND m.hidden)`
	if q.NoMarks {
		notHidden = `
		   AND $2::bigint = 0`
		user = 0
	}
	rows, err := pool.Query(ctx, `
		SELECT i.id, i.title, i.source_id, i.canonical_url, i.published_at, i.fetched_at, i.cluster_key,
		       coalesce((SELECT array_agg(c.cve_id ORDER BY c.cve_id) FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id WHERE ic.item_id = i.id), '{}'),
		       coalesce((SELECT array_agg(a.canonical_name ORDER BY a.canonical_name) FROM tt.item_actors ia JOIN tt.actors a ON a.id = ia.actor_id WHERE ia.item_id = i.id), '{}'),
		       coalesce((SELECT array_agg(s.source_id) FROM tt.item_sources s WHERE s.item_id = i.id), '{}'),
		       (EXISTS (SELECT 1 FROM tt.item_watch w WHERE w.item_id = i.id) OR EXISTS (SELECT 1 FROM tt.ioc_hits h WHERE h.item_id = i.id))
		  FROM tt.items i
		 WHERE i.fetched_at >= $1`+notHidden+q.Extra+`
		 ORDER BY i.fetched_at DESC, i.id DESC
		 LIMIT $3`, append([]any{q.Since, user, scan + 1}, q.ExtraArgs...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.ID, &r.Title, &r.Source, &r.CanonicalURL, &r.PublishedAt, &r.FetchedAt, &r.cluster,
			&r.cves, &r.actors, &r.sources, &r.Watchlist); err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	res := &Result{Mode: q.Mode, Since: q.Since.UTC(), Groups: []Group{}}
	if len(items) > scan {
		items, res.Truncated = items[:scan], true
	}
	groups := build(items, q.Mode)
	// Newest group first; the key breaks ties, so a cursor names one position.
	sort.Slice(groups, func(i, j int) bool {
		if !groups[i].NewestAt.Equal(groups[j].NewestAt) {
			return groups[i].NewestAt.After(groups[j].NewestAt)
		}
		return groups[i].minID > groups[j].minID
	})
	start := 0
	if after != nil {
		start = sort.Search(len(groups), func(i int) bool {
			g := groups[i]
			return g.NewestAt.UnixMicro() < after.newest || (g.NewestAt.UnixMicro() == after.newest && g.minID < after.minID)
		})
	}
	end := min(start+limit, len(groups))
	for _, g := range groups[start:end] {
		res.Groups = append(res.Groups, g.Group)
	}
	if end < len(groups) && end > start {
		last := groups[end-1]
		res.NextCursor = encodeCursor(last.NewestAt.UnixMicro(), last.minID)
	}
	return res, nil
}

type built struct {
	Group
	minID int64
}

// build groups the items. cve+title joins items that share a CVE or a title
// cluster (and, through them, transitively); actor joins items that share an
// actor; none keeps every item alone. An item with no key of the mode's kind
// stays alone. The key of a group is the mode and the lowest item id in it.
func build(items []row, mode string) []built {
	uf := newUnion(len(items))
	if mode != ModeNone {
		first := map[string]int{}
		join := func(key string, i int) {
			if j, ok := first[key]; ok {
				uf.union(i, j)
			} else {
				first[key] = i
			}
		}
		for i, it := range items {
			switch mode {
			case ModeCVETitle:
				for _, c := range it.cves {
					join("c:"+c, i)
				}
				if it.cluster != nil && *it.cluster != "" {
					join("t:"+*it.cluster, i)
				}
			case ModeActor:
				for _, a := range it.actors {
					join("a:"+a, i)
				}
			}
		}
	}
	byRoot := map[int][]int{}
	var order []int
	for i := range items {
		r := uf.find(i)
		if _, ok := byRoot[r]; !ok {
			order = append(order, r)
		}
		byRoot[r] = append(byRoot[r], i)
	}
	out := make([]built, 0, len(order))
	for _, r := range order {
		members := byRoot[r] // newest first, as the rows were read
		var g built
		cves, actors, srcs := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for n, m := range members {
			it := items[m]
			if n == 0 || it.ID < g.minID {
				g.minID = it.ID
			}
			if n == 0 {
				g.NewestAt = it.FetchedAt
			}
			for _, c := range it.cves {
				cves[c] = true
			}
			for _, a := range it.actors {
				actors[a] = true
			}
			srcs[it.Source] = true
			for _, s := range it.sources {
				srcs[s] = true
			}
			if len(g.Items) < MaxGroupItems {
				g.Items = append(g.Items, it.Item)
			}
		}
		g.Count = len(members)
		g.SourceCount = len(srcs)
		g.CVEs, g.Actors = sortedKeys(cves), sortedKeys(actors)
		g.Key = mode + ":" + strconv.FormatInt(g.minID, 10)
		out = append(out, g)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type union struct{ parent []int }

func newUnion(n int) *union {
	u := &union{parent: make([]int, n)}
	for i := range u.parent {
		u.parent[i] = i
	}
	return u
}

func (u *union) find(i int) int {
	for u.parent[i] != i {
		u.parent[i] = u.parent[u.parent[i]]
		i = u.parent[i]
	}
	return i
}

// union joins the sets of a and b, keeping the lower index (the newer item) as
// the root so that members stay in newest-first order within a set.
func (u *union) union(a, b int) {
	ra, rb := u.find(a), u.find(b)
	if ra == rb {
		return
	}
	if ra < rb {
		u.parent[rb] = ra
	} else {
		u.parent[ra] = rb
	}
}

type cursor struct{ newest, minID int64 }

func encodeCursor(newest, minID int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(newest, 10) + ":" + strconv.FormatInt(minID, 10)))
}

func decodeCursor(s string) (*cursor, error) {
	if s == "" {
		return nil, nil
	}
	if len(s) > 64 {
		return nil, ErrBadCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, ErrBadCursor
	}
	a, b, ok := strings.Cut(string(raw), ":")
	if !ok {
		return nil, ErrBadCursor
	}
	n, err1 := strconv.ParseInt(a, 10, 64)
	m, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil {
		return nil, ErrBadCursor
	}
	return &cursor{newest: n, minID: m}, nil
}
