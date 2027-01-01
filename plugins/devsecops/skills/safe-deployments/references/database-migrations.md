# Database migrations without downtime

## Expand, migrate, contract

Each numbered line is a separate deployment. Rollback is possible until the last one.

Rename `name` to `full_name`:

1. Add `full_name`, nullable.
2. The code writes both columns and reads the old one.
3. Backfill in batches, then check that no row differs.
4. The code reads the new column and still writes both.
5. The code stops using the old column.
6. Once no running version uses it, drop `name`.

Dropping a column: remove it from the code first, including ORM models, which often select every mapped column.

## PostgreSQL

| Operation | Risk | Safer |
|---|---|---|
| `CREATE INDEX` | Blocks writes | `CREATE INDEX CONCURRENTLY`, outside a transaction. A failure leaves an `INVALID` index to drop |
| `ADD COLUMN ... DEFAULT constant` | Fast since version 11 | A volatile default such as `gen_random_uuid()` rewrites the table |
| `SET NOT NULL` | Full scan under an exclusive lock | `CHECK (col IS NOT NULL) NOT VALID`, then `VALIDATE CONSTRAINT`, then `SET NOT NULL` |
| `ADD FOREIGN KEY` | Locks both tables during the check | `NOT VALID`, then `VALIDATE CONSTRAINT` |
| `ALTER COLUMN TYPE` | Usually rewrites the table | New column and expand/contract. `varchar` to `text` is immediate |
| Any `ALTER TABLE` | Waits behind a long query, and blocks every query after it | `SET lock_timeout = '3s'` and retry |

Frameworks often wrap migrations in a transaction. For `CONCURRENTLY`, disable it: `disable_ddl_transaction!` (Rails), `atomic = False` with `AddIndexConcurrently` (Django), `autocommit_block()` (Alembic).

## MySQL

DDL commits implicitly, so a migration that fails halfway is not rolled back. State the algorithm to get an error instead of a surprise lock: `ALTER TABLE t ADD COLUMN c INT, ALGORITHM=INSTANT`. Otherwise `ALGORITHM=INPLACE, LOCK=NONE`, or `gh-ost` / `pt-online-schema-change` for large tables.

## Backfill

- Batches of a few thousand rows by primary key range, one transaction each, with a pause. Not `OFFSET`, which gets slower and slower.
- Idempotent and resumable: `WHERE full_name IS NULL`.
- Watch replication lag, locks and disk space.
- Outside the migration that runs at deployment time.

## Before production

- Row count and size of the table: the same command is harmless on 1,000 rows and an outage on 100 million.
- Tested on a copy of realistic size, with the duration measured.
- Recent backup, and a restore that has been tested.
- The old version of the code works with the new schema.
- A `down` migration that recreates a dropped column does not bring the data back.
