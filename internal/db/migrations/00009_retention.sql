-- +goose Up
-- Retention (contract "Grants" / design §13): delete items and their link rows
-- older than a cutoff, skipping watchlist hits, and drop empty monthly
-- partitions entirely older than the cutoff. SECURITY DEFINER, owned by
-- tt_migrate, executable only by tt_worker.
-- +goose StatementBegin
CREATE FUNCTION tt.retention_delete_items(older_than interval)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = tt, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    cutoff  timestamptz := now() - older_than;
    deleted bigint := 0;
    part    record;
    cnt     bigint;
BEGIN
    IF older_than IS NULL THEN
        RAISE EXCEPTION 'retention_delete_items: older_than must not be NULL';
    END IF;

    -- The config floor for retention.items is 7 days (design §13: "7d to 7y").
    -- A zero or negative interval would otherwise turn the cutoff into "now" or
    -- the future and delete everything not linked to a watchlist hit.
    IF older_than < interval '7 days' THEN
        RAISE EXCEPTION 'retention_delete_items: older_than must be at least 7 days (retention.items minimum), got %', older_than;
    END IF;

    -- Serialise against concurrent inserts and other retention/partition
    -- maintenance so the count/delete/drop below never races a writer.
    LOCK TABLE tt.items IN SHARE ROW EXCLUSIVE MODE;

    -- Delete items older than the cutoff, skipping watchlist hits (items linked
    -- to an ioc_hits row). Link rows (item_marks, item_cves, item_actors,
    -- item_techniques, item_iocs) are removed by their ON DELETE CASCADE
    -- foreign keys to tt.items (id, fetched_at).
    DELETE FROM items i
    WHERE i.fetched_at < cutoff
      AND NOT EXISTS (SELECT 1 FROM ioc_hits h WHERE h.item_id = i.id);

    GET DIAGNOSTICS deleted = ROW_COUNT;

    -- Drop empty monthly partitions whose entire range is older than the cutoff.
    -- The upper bound is parsed from the partition's bound expression (the
    -- DEFAULT partition reports 'DEFAULT' and is skipped, never dropped).
    --
    -- A partition is dropped only when empty: the DELETE above skips watchlist
    -- hits, so an old partition can still hold a kept hit. The partition is
    -- DETACHed before DROP because the link tables' ON DELETE CASCADE foreign
    -- keys to tt.items attach to each partition, and DROP TABLE alone would be
    -- blocked by those dependencies.
    FOR part IN
        SELECT c.relname AS name,
               (regexp_match(
                   pg_get_expr(c.relpartbound, c.oid),
                   'TO \(''([^'']+)''\)'
               ))[1]::timestamptz AS upper_bound
        FROM pg_catalog.pg_inherits inh
        JOIN pg_catalog.pg_class c ON c.oid = inh.inhrelid
        JOIN pg_catalog.pg_class p ON p.oid = inh.inhparent
        JOIN pg_catalog.pg_namespace n ON n.oid = p.relnamespace
        WHERE n.nspname = 'tt'
          AND p.relname = 'items'
          AND c.relispartition
          AND pg_get_expr(c.relpartbound, c.oid) <> 'DEFAULT'
    LOOP
        IF part.upper_bound <= cutoff THEN
            EXECUTE format('SELECT count(*) FROM tt.%I', part.name) INTO cnt;
            IF cnt = 0 THEN
                EXECUTE format('ALTER TABLE tt.items DETACH PARTITION tt.%I', part.name);
                EXECUTE format('DROP TABLE tt.%I', part.name);
            END IF;
        END IF;
    END LOOP;

    RETURN deleted;
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION tt.retention_delete_items(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.retention_delete_items(interval) TO tt_worker;

-- +goose Down
DROP FUNCTION tt.retention_delete_items(interval);
