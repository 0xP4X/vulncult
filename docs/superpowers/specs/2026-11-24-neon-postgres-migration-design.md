# Neon PostgreSQL Migration — Design

Date: 2026-11-24

## Intent

VulnCult currently supports SQLite locally and Turso/libSQL remotely. The user wants to standardize on Neon PostgreSQL, remove Turso-specific configuration and dependencies, prepare all environments for Neon connection details, and make error/timeout behavior predictable. No live Fly secrets will be deleted in this design; deletion requires a separate explicit confirmation.

## Chosen approach

**Prepare code/config + migration steps.** Replace the database selection layer with Django's native PostgreSQL backend, update templates and Fly config comments/env expectations, add Neon data-migration documentation, and ensure local tests still run on SQLite unless `VV_DATABASE_URL` is a PostgreSQL URL. No live database connection is required for implementation.

## Goals

- Add first-class support for `VV_DATABASE_URL=postgresql://...` / `postgres://...` using `django.db.backends.postgresql`.
- Remove `django-libsql-backend`, `VV_TURSO_AUTH_TOKEN`, `libsql://` handling, and Turso-specific test/config branches from runtime code.
- Keep SQLite as the default local/test database so `python manage.py test scanner` works without Neon credentials.
- Update Fly templates and `.env` templates to document Neon variables and SSL/pooling requirements.
- Add a runbook for exporting data from Turso and importing into Neon using standard `sqlite3`/`pg_dump`/`psql` workflows, including verification checks.
- Keep site and admin deployments separate.

## Non-goals

- No live secret deletion or rotation.
- No live database cutover or data migration in this task.
- No Django admin redesign.
- No change to app business logic beyond database compatibility.

## Configuration contract

- `VV_DATABASE_URL` is the single source of database connection truth.
- Supported values:
  - empty → local SQLite file (`runs/vulncult.sqlite3` or current default)
  - `sqlite:///...` → SQLite
  - `postgres://...` or `postgresql://...` → Neon PostgreSQL
- `VV_DATABASE_CONN_MAX_AGE` applies to PostgreSQL.
- `VV_TURSO_AUTH_TOKEN` is no longer read by runtime code.
- `django-libsql-backend` is removed from `requirements.txt`.
- PostgreSQL connections use Django's standard backend with SSL required by the connection string (`?sslmode=require` recommended in templates).

## Compatibility details

- NVD float normalization: keep the conversion helper but rename docs/comments from Turso-specific to generic database parameter safety.
- `DatabaseConfigTests` must be rewritten:
  - default SQLite
  - postgres URL builds Django config
  - invalid scheme rejected
  - no libsql token branch
- `server/database.py` no longer imports or references libSQL.
- `.env.example` and `.env.production.template` document Neon variables, not Turso.
- `fly.toml` and `fly.admin.toml` comments change from Turso secrets to `VV_DATABASE_URL` only.
- Deployment docs mention `fly secrets set VV_DATABASE_URL='postgresql://...'` but do not execute it.

## Migration runbook (to document)

1. Create Neon database and obtain pooled + direct connection strings.
2. Export Turso SQLite data using Turso CLI / `sqlite3 .dump`.
3. Transform/import into Neon with `psql`.
4. Run `python manage.py migrate --noinput`.
5. Run verification checks: `python manage.py check`, migrations check, backend tests, smoke endpoints.
6. Deploy with `VV_DATABASE_URL` set to the Neon pooled connection string.
7. Only after verification, remove stale Turso secrets in a separate explicit action.

## Approaches considered

1. **Native Django PostgreSQL config (chosen).** Lowest risk and removes Turso-specific backend cleanly.
2. **Keep dual Turso/Neon support.** Safer short-term for rollback but leaves Turso code and secrets in the system, contrary to user request.
3. **Use a third-party pooler/sidecar.** Adds infrastructure complexity; Neon pooling through the connection string is sufficient.

## Verification

- `python manage.py check`
- `python manage.py makemigrations --check --dry-run`
- `python manage.py test scanner`
- `npm run build --prefix frontend` only if frontend files are touched (they should not be for this migration)
- `grep -Rni "turso\|libsql"` shows only historical docs or explicitly retained migration-runbook references; runtime code is clean.
