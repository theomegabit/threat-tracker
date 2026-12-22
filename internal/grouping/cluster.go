package grouping

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type pending struct {
	id        int64
	fetchedAt time.Time
}

func scanPending(rows pgx.Rows) ([]pending, error) {
	defer rows.Close()
	var out []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.fetchedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// clusterPending clusters up to passMax items that have no cluster for the
// current settings, oldest first (an item compares itself only with earlier
// ones, so they must be clustered first). Items never clustered are all taken;
// items whose cluster came from other settings only when they are recent. Items
// waiting for a retry or given up on are left out. It returns how many it
// clustered; an item that failed or was not reached is not counted. An item
// that failed in this pass is not selected again in it, tracked or not.
func (e *Engine) clusterPending(ctx context.Context, set Settings, epoch int) int {
	deadline := time.Now().Add(passBudget)
	done, attempts := 0, 0
	var failedNow []int64
	for attempts < passMax && time.Now().Before(deadline) && ctx.Err() == nil {
		rows, err := e.Pool.Query(ctx, `SELECT id, fetched_at FROM tt.items
			WHERE (grouping_epoch = 0 OR (grouping_epoch < $1 AND fetched_at >= now() - $2::interval)) AND id <> ALL($4)
			ORDER BY fetched_at, id LIMIT $3`,
			epoch, interval(recomputeHorizon), pendingBatch, append(e.skipList(time.Now()), failedNow...))
		if err != nil {
			if ctx.Err() == nil {
				e.Logger.Warn("grouping could not read pending items")
			}
			return done
		}
		batch, err := scanPending(rows)
		if err != nil || len(batch) == 0 {
			return done
		}
		ok, failed := e.clusterAll(ctx, batch, set, epoch, deadline)
		done += ok
		attempts += ok + len(failed)
		failedNow = append(failedNow, failed...)
		if ok+len(failed) == 0 {
			return done // nothing was attempted (out of budget)
		}
	}
	return done
}

// clusterAll clusters the items in order and stops at the pass deadline (the
// rest stay pending for the next turn). It returns how many it clustered and
// the ids of those that failed; items it did not reach are in neither.
func (e *Engine) clusterAll(ctx context.Context, items []pending, set Settings, epoch int, deadline time.Time) (ok int, failed []int64) {
	for _, it := range items {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return ok, failed
		}
		done, err := e.clusterItem(ctx, it, set, epoch, deadline)
		if err != nil {
			if time.Now().After(deadline) {
				return ok, failed // cut short by the pass budget, not a failure of this item
			}
			if ctx.Err() == nil {
				e.markFailed(it.id, time.Now())
				failed = append(failed, it.id)
			}
			continue
		}
		if done {
			delete(e.failures, it.id)
			ok++
		}
	}
	return ok, failed
}

// markFailed records a clustering failure: the item is tried again after a
// delay that doubles, and given up after maxClusterTries failures (logged once;
// the item keeps its place in the list views, ungrouped by title).
func (e *Engine) markFailed(id int64, now time.Time) {
	f := e.failures[id]
	if f == nil {
		if len(e.failures) >= failuresTracked {
			e.Logger.Warn("grouping could not cluster an item", "item", id)
			return
		}
		f = &failure{}
		e.failures[id] = f
	}
	f.tries++
	if f.tries >= maxClusterTries {
		f.gaveUp = true
		e.Logger.Warn("grouping gave up clustering an item", "item", id, "tries", f.tries)
		return
	}
	f.next = now.Add(retryBase << (f.tries - 1))
	e.Logger.Warn("grouping could not cluster an item, will retry", "item", id, "tries", f.tries)
}

// skipList returns the items the pending scan leaves out now: given up on, or
// waiting for their next try.
func (e *Engine) skipList(now time.Time) []int64 {
	out := make([]int64, 0, len(e.failures))
	for id, f := range e.failures {
		if f.gaveUp || f.next.After(now) {
			out = append(out, id)
		}
	}
	return out
}

// clusterItem puts the item in the cluster of the most similar earlier item
// whose fetched_at lies within the window before its own (similarity of the
// normalised titles at least the configured value), or starts a new cluster
// named after the item. At most clusterCandidates earlier items (the newest in
// the window that the trigram index returns) are compared.
func (e *Engine) clusterItem(ctx context.Context, it pending, set Settings, epoch int, deadline time.Time) (bool, error) {
	left := time.Until(deadline)
	if left <= 0 {
		return false, nil // out of budget: the item stays pending
	}
	sctx, cancel := context.WithTimeout(ctx, min(5*time.Second, left))
	defer cancel()
	window, sim := set.Window, set.Similarity
	if broken("window-ignored") {
		window = 3650 * 24 * time.Hour // the old behaviour: any earlier item counts
	}
	if broken("sim-ignored") {
		sim = 0.3 // the old behaviour: the configured value is not used
	}
	err := pgx.BeginFunc(sctx, e.Pool, func(tx pgx.Tx) error {
		// The % operator (GIN index) uses this threshold; the exact test below
		// compares as real, as the operator does.
		if _, err := tx.Exec(sctx, `SELECT set_config('pg_trgm.similarity_threshold', $1, true)`, formatFloat(sim)); err != nil {
			return err
		}
		var title string
		if err := tx.QueryRow(sctx, `SELECT title_norm FROM tt.items WHERE id = $1 AND fetched_at = $2`, it.id, it.fetchedAt).Scan(&title); err != nil {
			if err == pgx.ErrNoRows {
				return nil // deleted meanwhile
			}
			return err
		}
		var key *string
		err := tx.QueryRow(sctx, `SELECT cluster_key FROM (
				SELECT c.cluster_key, c.fetched_at, c.id, tt.similarity(c.title_norm, $1) AS s FROM tt.items c
				WHERE c.title_norm OPERATOR(tt.%) $1
				  AND tt.similarity(c.title_norm, $1) >= $5::real
				  AND c.fetched_at >= $2::timestamptz - $3::interval AND c.fetched_at <= $2
				  AND (c.fetched_at < $2 OR c.id < $4)
				  AND c.cluster_key IS NOT NULL
				ORDER BY c.fetched_at DESC, c.id DESC LIMIT `+itoa(clusterCandidates)+`) cand
			ORDER BY s DESC, fetched_at DESC, id DESC LIMIT 1`,
			title, it.fetchedAt, interval(window), it.id, sim).Scan(&key)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		own := "t" + itoa(int(it.id))
		if key != nil && *key != "" {
			own = *key
		}
		_, err = tx.Exec(sctx, `UPDATE tt.items SET cluster_key = $3, grouping_epoch = $4 WHERE id = $1 AND fetched_at = $2`,
			it.id, it.fetchedAt, own, epoch)
		return err
	})
	return err == nil, err
}
