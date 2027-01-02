# PostgreSQL upgrades and collations

A newer PostgreSQL base image can carry newer libraries. Your data volume is
kept. CI starts a database from the previous base on the new image and checks
its indexes (`make postgres-upgrade-e2e` does it locally).

ThreatTracker itself uses only the database's default collation. If you added
your own objects with ICU or other custom collations, a newer library can change
how text sorts, and indexes on those columns must be rebuilt. Find changed
collations, rebuild what uses them, and only then record the new version
([PostgreSQL guidance](https://www.postgresql.org/docs/17/sql-altercollation.html)):

```sql
SELECT collname FROM pg_collation
WHERE collversion IS DISTINCT FROM pg_collation_actual_version(oid);
REINDEX DATABASE threattracker;
ALTER COLLATION "name-from-the-first-query" REFRESH VERSION;
```

Refreshing the version without rebuilding only hides the warning.
