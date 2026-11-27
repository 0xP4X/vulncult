# Neon PostgreSQL Migration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace Turso/libSQL runtime configuration with native Django PostgreSQL/Neon support and prepare environment templates plus a migration runbook without performing a live cutover.

**Architecture:** Database selection is centralized in `server/database.py`, consumed by `server/settings.py`. Tests pin the accepted URL schemes and resulting Django `DATABASES` config. Templates and docs are updated separately. No live secrets are touched.

**Tech Stack:** Django 5.2, Python 3.14, PostgreSQL/Neon, psycopg, Fly.io.

**Spec:** `docs/superpowers/specs/2026-11-24-neon-postgres-migration-design.md`

## Global Constraints

- `VV_DATABASE_URL` is the single source of database connection truth.
- Supported values: empty → SQLite; `sqlite:///...` → SQLite; `postgres://...` or `postgresql://...` → Neon PostgreSQL.
- `VV_TURSO_AUTH_TOKEN` is no longer read by runtime code.
- Remove `django-libsql-backend` from `requirements.txt`.
- Keep SQLite as the default local/test database.
- Do not delete Fly secrets, deploy, or perform a live data migration.
- Preserve all business logic except database URL parsing/config.
- Do not touch frontend or Django admin UI.

## Review Focus

- **PostgreSQL URL parsing must accept both `postgres://` and `postgresql://`.** Test: `DatabaseConfigTests` asserts both build `django.db.backends.postgresql`.
- **Unknown schemes must fail clearly.** Test: `libsql://` and other unsupported schemes raise `ImproperlyConfigured` with a useful message.
- **No hidden Turso runtime dependency remains.** Check: `grep -Rni "turso\|libsql" server scanner requirements.txt fly.toml fly.admin.toml .env.example .env.production.template` shows no runtime references except historical docs/runbook explanation.
- **Local tests must remain SQLite-backed.** Test: `python manage.py test scanner` passes without a database URL.
- **Migration docs must not encourage premature secret deletion.** Check: runbook says delete only after explicit confirmation.

---

### Task 1: Database config and tests

**Files:**
- Modify: `server/database.py`
- Modify: `server/settings.py`
- Test: `scanner/tests.py` (`DatabaseConfigTests`)

**Interfaces:**
- Consumes: environment variables `VV_DATABASE_URL`, `VV_DATABASE_CONN_MAX_AGE`.
- Produces: `database_config()` returning a Django `DATABASES["default"]` dict.

- [ ] **Step 1: Write failing tests for supported and rejected schemes**

In `scanner/tests.py`, update `DatabaseConfigTests` to assert:
- empty URL → SQLite engine
- `sqlite:///...` → SQLite engine
- `postgres://user:pass@host/db` → `django.db.backends.postgresql`
- `postgresql://user:pass@host/db` → `django.db.backends.postgresql`
- `libsql://...` raises `ImproperlyConfigured`
Remove the old Turso token tests.

- [ ] **Step 2: Run tests to verify RED**

Run: `python manage.py test scanner.tests.DatabaseConfigTests --verbosity=2`
Expected: FAIL because current config accepts/expects libSQL.

- [ ] **Step 3: Implement native PostgreSQL config**

In `server/database.py`, remove `LIBURL_SCHEMES`, libSQL config builder, auth-token handling, and `django_libsql` engine. Parse only empty/sqlite/postgres/postgresql. For PostgreSQL, return `ENGINE: django.db.backends.postgresql` and pass the URL through Django's `URL` field or explicit fields. Keep `CONN_MAX_AGE` from `VV_DATABASE_CONN_MAX_AGE`.

In `server/settings.py`, stop setting `VV_TURSO_AUTH_TOKEN` and stop passing it to the config builder.

- [ ] **Step 4: Verify GREEN and full suite**

Run: `python manage.py test scanner.tests.DatabaseConfigTests --verbosity=2`
Run: `python manage.py test scanner --verbosity=1`
Expected: PASS; full suite green.

---

### Task 2: Dependencies, templates, Fly config, runbook

**Files:**
- Modify: `requirements.txt`
- Modify: `.env.example`
- Modify: `.env.production.template`
- Modify: `fly.toml`
- Modify: `fly.admin.toml`
- Create: `docs/NEON_MIGRATION.md`
- Modify: `scanner/management/commands/import_nvd_cves.py` comments only

**Interfaces:**
- Consumes: Task 1 config contract.
- Produces: deployment docs and templates using `VV_DATABASE_URL` only.

- [ ] **Step 1: Remove libSQL dependency**

Remove `django-libsql-backend>=0.1.3,<0.2` from `requirements.txt`.

- [ ] **Step 2: Update env templates**

In `.env.example` and `.env.production.template`, replace Turso/LibSQL sections with Neon PostgreSQL:
- `VV_DATABASE_URL=postgresql://user:password@host.neon.tech/dbname?sslmode=require`
- comments explaining pooled vs direct connections
- remove `VV_TURSO_AUTH_TOKEN`

- [ ] **Step 3: Update Fly config comments**

In `fly.toml` and `fly.admin.toml`, replace comments mentioning `VV_TURSO_AUTH_TOKEN` with `VV_DATABASE_URL` set via secrets. No behavior change.

- [ ] **Step 4: Add Neon migration runbook**

Create `docs/NEON_MIGRATION.md` with steps:
1. create Neon database
2. export Turso data (`turso db shell ... .dump` or sqlite export)
3. import into Neon (`psql "$VV_DATABASE_URL" -f dump.sql`)
4. run migrations/checks/tests
5. set Fly secret (`fly secrets set VV_DATABASE_URL='postgresql://...'`)
6. deploy site and admin separately as needed
7. verify endpoints
8. remove Turso secrets only after explicit confirmation

- [ ] **Step 5: Clean Turso-specific comments in runtime code**

In `scanner/management/commands/import_nvd_cves.py`, change comments from “Turso HTTP API compatibility” / “libSQL/Turso backend” to generic “database parameter compatibility”. No logic change.

---

### Task 3: Final verification

- [ ] **Step 1: Run checks**

Run:
- `python manage.py check`
- `python manage.py makemigrations --check --dry-run`
- `python manage.py test scanner`

Expected: all pass.

- [ ] **Step 2: Audit runtime references**

Run: `grep -Rni "turso\|libsql" server scanner requirements.txt fly.toml fly.admin.toml .env.example .env.production.template`
Expected: no runtime/config references. Historical docs may retain context.

- [ ] **Step 3: Report**

Report changed files, test results, and confirm no secret deletion/deploy was performed.
