package extract

import (
	"context"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ItemRow is a stored item as extraction reads it.
type ItemRow struct {
	ID           int64
	FetchedAt    time.Time
	SourceID     string
	Title        string
	CanonicalURL string
	HTML         string
}

// itemColumns reads at most 1 Mi characters of an item's stored text: a hostile
// multi-megabyte value is cut in Postgres, not in the worker's memory.
const itemColumns = `id, fetched_at, source_id, title, coalesce(canonical_url, ''), coalesce(left(text_sanitized, 1048576), '')`

func scanItem(rows pgx.Rows) ([]ItemRow, error) {
	var out []ItemRow
	for rows.Next() {
		var r ItemRow
		if err := rows.Scan(&r.ID, &r.FetchedAt, &r.SourceID, &r.Title, &r.CanonicalURL, &r.HTML); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LoadItems reads the items with the given ids.
func LoadItems(ctx context.Context, pool *pgxpool.Pool, ids []int64) ([]ItemRow, error) {
	rows, err := pool.Query(ctx, `SELECT `+itemColumns+` FROM tt.items WHERE id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanItem(rows)
}

// LoadPending reads up to limit items whose extracted_version is below version,
// newest first, leaving out the ids in skip (items that failed to save earlier).
func LoadPending(ctx context.Context, pool *pgxpool.Pool, version, limit int, skip []int64) ([]ItemRow, error) {
	rows, err := pool.Query(ctx, `SELECT `+itemColumns+` FROM tt.items
		WHERE extracted_version < $1 AND id <> ALL($3) ORDER BY id DESC LIMIT $2`, version, limit, skip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanItem(rows)
}

// Save replaces the item's extraction links with res, in one transaction, and
// stamps the item with the extractor version.
//
// It owns the rows the extractor makes: the item's CVE, technique and actor
// links (those tables have no source column and only the extractor writes them
// today) and the item_iocs rows with source = 'regex'. Rows with source = 'llm'
// are never deleted, and a regex value that an llm row already links is left to
// that row (the primary key is (item, ioc)).
func Save(ctx context.Context, pool *pgxpool.Pool, it ItemRow, res Result) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// CVEs.
		if _, err := tx.Exec(ctx, `INSERT INTO tt.cves (cve_id) SELECT unnest($1::text[]) ON CONFLICT (cve_id) DO NOTHING`, sortedCopy(res.CVEs)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM tt.item_cves WHERE item_id = $1`, it.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
			SELECT $1, $2, id FROM tt.cves WHERE cve_id = ANY($3) ON CONFLICT DO NOTHING`, it.ID, it.FetchedAt, res.CVEs); err != nil {
			return err
		}
		// Techniques.
		if _, err := tx.Exec(ctx, `DELETE FROM tt.item_techniques WHERE item_id = $1`, it.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tt.item_techniques (item_id, item_fetched_at, technique_id)
			SELECT $1, $2, unnest($3::text[]) ON CONFLICT DO NOTHING`, it.ID, it.FetchedAt, res.Techniques); err != nil {
			return err
		}
		// Actors and campaigns.
		if _, err := tx.Exec(ctx, `DELETE FROM tt.item_actors WHERE item_id = $1`, it.ID); err != nil {
			return err
		}
		actors := append([]ActorHit(nil), res.Actors...)
		sort.Slice(actors, func(i, j int) bool { return actors[i].Name < actors[j].Name })
		for _, a := range actors {
			aliases := a.Aliases
			if aliases == nil {
				aliases = []string{}
			}
			if _, err := tx.Exec(ctx, `WITH a AS (
					INSERT INTO tt.actors (canonical_name, aliases, kind) VALUES ($1, $2, $3)
					ON CONFLICT (canonical_name) DO UPDATE SET aliases = EXCLUDED.aliases, kind = EXCLUDED.kind
					RETURNING id)
				INSERT INTO tt.item_actors (item_id, item_fetched_at, actor_id) SELECT $4, $5, id FROM a ON CONFLICT DO NOTHING`,
				a.Name, aliases, a.Kind, it.ID, it.FetchedAt); err != nil {
				return err
			}
		}
		// IOCs. Sorted, so concurrent writers take the iocs rows in one order.
		iocs := append([]IOC(nil), res.IOCs...)
		sort.Slice(iocs, func(i, j int) bool {
			if iocs[i].Type != iocs[j].Type {
				return iocs[i].Type < iocs[j].Type
			}
			return iocs[i].Value < iocs[j].Value
		})
		del := `DELETE FROM tt.item_iocs WHERE item_id = $1 AND source = 'regex'`
		if broken("delete-llm") {
			del = `DELETE FROM tt.item_iocs WHERE item_id = $1`
		}
		if _, err := tx.Exec(ctx, del, it.ID); err != nil {
			return err
		}
		if len(iocs) > 0 {
			types := make([]string, len(iocs))
			values := make([]string, len(iocs))
			confs := make([]float32, len(iocs))
			for i, c := range iocs {
				types[i], values[i], confs[i] = c.Type, c.Value, c.Confidence
			}
			if _, err := tx.Exec(ctx, `WITH inp AS (
					SELECT * FROM unnest($3::text[], $4::text[], $5::real[]) AS t(type, value_norm, confidence)),
				ins AS (
					INSERT INTO tt.iocs (type, value_norm) SELECT type, value_norm FROM inp
					ON CONFLICT (type, value_norm) DO UPDATE SET last_seen_at = now()
					RETURNING id, type, value_norm)
				INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, confidence, source)
				SELECT $1, $2, ins.id, inp.confidence, 'regex' FROM ins JOIN inp USING (type, value_norm)
				ON CONFLICT (item_id, ioc_id) DO NOTHING`, it.ID, it.FetchedAt, types, values, confs); err != nil {
				return err
			}
		}
		// The links just written are what the watchlist is checked against, so
		// the item's watchlist result is stale: reset its epoch in this same
		// transaction (the grouping worker evaluates it again).
		upd := `UPDATE tt.items SET extracted_version = $3, watch_epoch = 0 WHERE id = $1 AND fetched_at = $2`
		if broken("keep-watch-epoch") {
			upd = `UPDATE tt.items SET extracted_version = $3 WHERE id = $1 AND fetched_at = $2`
		}
		_, err := tx.Exec(ctx, upd, it.ID, it.FetchedAt, Version)
		return err
	})
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}
