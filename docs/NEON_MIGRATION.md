# Neon PostgreSQL Migration Runbook

This document describes how to move VulnCult from Turso/libSQL to Neon PostgreSQL.

## What is already prepared in the code

- `VV_DATABASE_URL` is the single source of database configuration.
- Supported URL schemes are `postgresql://`, `postgres://`, `sqlite://`, and `sqlite3://`.
- Turso/libSQL runtime handling and `VV_TURSO_AUTH_TOKEN` were removed.
- Local tests continue to use SQLite unless `VV_DATABASE_URL` is set.

## Credentials you need

From Neon, collect:
- a pooled connection string for running apps:
  `postgresql://USER:PASSWORD@HOST-POOLER/DBNAME?sslmode=require&channel_binding=require`
- a direct connection string for migrations/imports:
  `postgresql://USER:PASSWORD@HOST/DBNAME?sslmode=require&channel_binding=require`

Use the pooled URL for Fly secrets. Use the direct URL for psql/migrations if needed.

## Set Fly secrets

Set the same Neon database URL for the site and admin apps if they share one database:

```bash
fly secrets set VV_DATABASE_URL='postgresql://...' --app vulncult
fly secrets set VV_DATABASE_URL='postgresql://...' --app vulncult-admin
```

Do not commit connection strings into the repository.

## Migrate schema

From a machine with the repository checked out and `VV_DATABASE_URL` set:

```bash
python manage.py migrate --noinput
python manage.py makemigrations --check --dry-run
python manage.py check
python manage.py test scanner
```

## Data migration from Turso

Turso is SQLite-compatible. Export a dump, then import it into Neon.

```bash
turso db shell vulncult-db .dump > vulncult-dump.sql
psql "$VV_DATABASE_URL_DIRECT" -f vulncult-dump.sql
```

If the dump contains SQLite-only statements that psql rejects, restore into a local SQLite file first, then use `pgloader` or a small ETL script to copy tables into Postgres. Verify row counts for `scanner_run`, `scanner_checkresult`, `scanner_finding`, `scanner_subscription`, and auth user tables before cutover.

## Cutover order

1. Put the site into maintenance mode if a long import is required.
2. Finish the Neon import and schema migration.
3. Run checks/tests and read-only smoke tests.
4. Set `VV_DATABASE_URL` on both Fly apps.
5. Deploy site first: `fly deploy --config fly.toml --app vulncult`
6. Deploy admin separately only if needed: `fly deploy --config fly.admin.toml --app vulncult-admin`
7. Verify `https://vulncult.fly.dev/api/health`, `/api/modules`, `/api/plans`, and auth session endpoints.
8. After at least one clean verification window, remove Turso secrets explicitly.

## Secret cleanup

Do **not** remove `VV_TURSO_AUTH_TOKEN` or any Turso-related Fly secret until the user explicitly confirms the cutover is complete. Recommended command when confirmed:

```bash
fly secrets unset VV_TURSO_AUTH_TOKEN --app vulncult
fly secrets unset VV_TURSO_AUTH_TOKEN --app vulncult-admin
```
