# VulnCult Production Hardening - Complete Implementation Summary

## Overview
This document summarizes all code changes made to harden VulnCult for production deployment on Fly.io with Turso (libSQL).

---

## Files Modified

### 1. `/home/astra/Desktop/vulncult/Dockerfile`
**Changes:**
- Made Gunicorn workers configurable via `WEB_CONCURRENCY` environment variable (default: 4)
- Added proper timeout and graceful shutdown settings
- Used shell form for CMD to allow env var expansion

**Before:** Fixed 2 workers
**After:** `${WEB_CONCURRENCY:-4}` workers (configurable per environment)

### 2. `/home/astra/Desktop/vulncult/server/settings.py`
**Major Changes:**

#### Redis Cache & Rate Limiting
- Added full Redis configuration with connection pooling
- Separate cache aliases for default and sessions
- Session backend switched to Redis when available
- Rate limiting backend auto-detects Redis

#### Security Headers & Middleware
- Added `AdminIPAllowlistMiddleware` for IP-based admin access control
- Added `SecurityTxtMiddleware` for `/.well-known/security.txt`
- CSP now supports `report-uri` via `VV_CSP_REPORT_URI`
- Expect-CT header support via `VV_EXPECT_CT`
- HSTS preload enabled by default in production

#### Session Management
- Site sessions: 8 hours (configurable via `VV_SESSION_AGE`)
- Admin sessions: 15 minutes (configurable via `VV_ADMIN_SESSION_AGE`)
- Separate session cookie name for admin

#### Email Configuration
- Default port changed to 587 (TLS)
- `EMAIL_USE_TLS` defaulted to `True`
- Added `EMAIL_TIMEOUT`, `SERVER_EMAIL`
- `REQUIRE_VERIFIED_EMAIL` defaults to `True` in production

#### Database (Turso) Optimization
- `CONN_MAX_AGE` increased from 60 to 300 seconds
- Health checks enabled

#### Logging
- Structured JSON logging in production
- Request ID correlation via `RequestIDFilter`
- Configurable log level and format

#### New Environment Variables Added
| Variable | Default | Description |
|----------|---------|-------------|
| `VV_REDIS_URL` | "" | Redis connection URL |
| `VV_RATE_LIMIT_BACKEND` | "memory" | "memory" or "cache" |
| `VV_ALLOWED_ADMIN_IPS` | "" | Comma-separated IPs/CIDRs for admin |
| `VV_CSP_REPORT_URI` | "" | CSP violation report endpoint |
| `VV_EXPECT_CT` | false | Enable Expect-CT header |
| `VV_ADMIN_SESSION_AGE` | 900 | Admin session timeout (seconds) |
| `VV_ADMIN_SESSION_COOKIE_NAME` | "vv_admin_session" | Admin session cookie name |
| `VV_EMAIL_PORT` | 587 | SMTP port |
| `VV_EMAIL_USE_TLS` | true | Use TLS for email |
| `VV_EMAIL_TIMEOUT` | 30 | Email timeout seconds |
| `VV_REQUIRE_VERIFIED_EMAIL` | true (prod) | Require email verification |
| `VV_SECURITY_TXT_ENABLED` | true | Enable security.txt endpoint |
| `VV_LOG_LEVEL` | INFO/DEBUG | Log level |
| `VV_LOG_FORMAT` | json/console | Log format |
| `VV_HEALTH_CHECK_ENABLED` | true | Enable health endpoint |

### 3. `/home/astra/Desktop/vulncult/requirements.txt`
**Added Dependencies:**
- `python-json-logger>=2.0,<3` - Structured JSON logging
- `django-two-factor-auth>=1.15,<2` - TOTP/2FA for admin
- `django-webauthn>=0.5,<1` - WebAuthn/Passkeys support
- `qrcode[pil]>=7.4,<8` - QR codes for 2FA setup

### 4. `/home/astra/Desktop/vulncult/scanner/middleware.py`
**New Middleware Classes:**

#### `RequestIDFilter`
- Adds request ID to log records from thread-local storage

#### `AdminIPAllowlistMiddleware`
- Restricts admin access to configured IPs/CIDRs
- Supports both individual IPs and CIDR ranges
- Fail-open during setup (no allowlist = allow all)

#### `SecurityTxtMiddleware`
- Serves `/.well-known/security.txt` and `/security.txt`
- Configurable via `VV_SECURITY_TXT_ENABLED`

#### Enhanced `SecurityHeadersMiddleware`
- CSP `report-uri` support
- Expect-CT header support
- Maintains all existing security headers

### 5. `/home/astra/Desktop/vulncult/scanner/performance.py`
**Enhanced Health Checks:**
- Added `check_dependencies()` function
- Checks database connectivity and latency
- Checks Redis/cache connectivity and latency
- Returns structured health status for Fly.io health checks

### 6. `/home/astra/Desktop/vulncult/scanner/views.py`
**Updated Health Endpoint:**
- Basic `/health` returns service info
- `/health?detailed=true` includes dependency checks
- Returns 503 if dependencies unhealthy (for Fly.io health checks)

### 7. `/home/astra/Desktop/vulncult/scanner/admin_site.py`
**2FA Integration:**
- Attempts to use 2FA-enabled admin site from `admin_2fa.py`
- Falls back to standard AdminSite if 2FA not installed
- Adds `two_factor_enabled` to template context

### 8. `/home/astra/Desktop/vulncult/scanner/admin.py`
**2FA User Admin:**
- Uses `UserAdminWith2FA` when available (shows TOTP, Static, WebAuthn inlines)
- Falls back to standard UserAdmin
- Adds 2FA status column to user list

### 9. `/home/astra/Desktop/vulncult/scanner/admin_2fa.py` (NEW)
**Complete 2FA Implementation:**
- `VulnCultAdminSite` with OTP required mixin
- Inlines for TOTPDevice, StaticDevice, WebAuthnCredential
- Admin models for managing 2FA devices (superuser only)
- `has_2fa` column in user list display

---

## Files Created

### 10. `/home/astra/Desktop/vulncult/.env.production.template`
**Complete production environment template with all variables documented and placeholder values.**

### 11. `/home/astra/Desktop/vulncult/scripts/set_fly_secrets.sh`
**Script to bulk-set Fly.io secrets from .env file:**
- Excludes variables managed in fly.toml
- Skips placeholder values
- Stages secrets for deployment

### 12. `/home/astra/Desktop/vulncult/scripts/deploy_fly.sh`
**Deployment script with health verification:**
- Builds frontend assets
- Deploys site and/or admin
- Verifies health endpoints

### 13. `/home/astra/Desktop/vulncult/fly.toml` (UPDATED)
**Production site configuration:**
- Multi-region: sin, hkg, nrt, iad, ord
- 2 vCPU performance VM, 2GB RAM
- min_machines_running = 1 (no cold starts)
- Health checks on `/health`
- Rolling deploy strategy

### 14. `/home/astra/Desktop/vulncult/fly.admin.toml` (UPDATED)
**Admin app configuration:**
- Single region (sin)
- 1 vCPU performance VM, 1GB RAM
- 15-minute session timeout
- Health checks on `/health`

---

## Deployment Checklist

### Prerequisites (Do First)
```bash
# 1. Create Upstash Redis
fly redis create --name vulncult-redis --region sin

# 2. Get Redis connection URL
fly redis connect vulncult-redis
# Copy the redis:// URL

# 3. Get Turso credentials
turso db show vulncult-db --url
turso db tokens create vulncult-db
```

### Set Secrets
```bash
# 1. Fill in .env.production.template with real values
cp .env.production.template .env.production
# Edit .env.production with your actual values

# 2. Set secrets for site
./scripts/set_fly_secrets.sh vulncult .env.production

# 3. Set secrets for admin
./scripts/set_fly_secrets.sh vulncult-admin .env.production
```

### Deploy
```bash
# Deploy both apps
./scripts/deploy_fly.sh all

# Or individually
./scripts/deploy_fly.sh site
./scripts/deploy_fly.sh admin
```

### Verify
```bash
# Check health endpoints
curl https://vulncult.fly.dev/health
curl https://vulncult.fly.dev/health?detailed=true

curl https://vulncult-admin.fly.dev/health
curl https://vulncult-admin.fly.dev/health?detailed=true

# Check security.txt
curl https://vulncult.fly.dev/.well-known/security.txt

# Check admin 2FA
# Visit https://vulncult-admin.fly.dev/admin/ and verify 2FA setup works
```

### Post-Deploy
```bash
# 1. Set up custom domains
fly certs add vulncult.com www.vulncult.com -a vulncult
fly certs add admin.vulncult.com -a vulncult-admin

# 2. Configure DNS (at your registrar)
# CNAME vulncult.com -> vulncult.fly.dev
# CNAME www.vulncult.com -> vulncult.fly.dev
# CNAME admin.vulncult.com -> vulncult-admin.fly.dev

# 3. Set up Cloudflare (optional but recommended)
# - Add domain to Cloudflare
# - Enable proxy (orange cloud)
# - Enable WAF Managed Ruleset
# - Page Rule: Cache /static/* for 1 year
# - Set SSL to "Full (Strict)"

# 4. Submit to HSTS preload list
# https://hstspreload.org/ (after Cloudflare SSL verified)

# 5. Configure admin IP allowlist
fly secrets set VV_ALLOWED_ADMIN_IPS="YOUR_OFFICE_IP/32" -a vulncult-admin
```

---

## Environment Variable Quick Reference

### Required for Production
| Variable | Source | Example |
|----------|--------|---------|
| `VV_SECRET_KEY` | Generate: `openssl rand -base64 32` | `abc123...` |
| `VV_DATABASE_URL` | `turso db show` | `libsql://...turso.io` |
| `VV_TURSO_AUTH_TOKEN` | `turso db tokens create` | `eyJhbGciOi...` |
| `VV_REDIS_URL` | `fly redis connect` | `redis://default:pwd@host:6379` |
| `VV_EMAIL_HOST_PASSWORD` | SendGrid/Resend API key | `SG.xxx...` |

### Recommended for Security
| Variable | Example |
|----------|---------|
| `VV_ALLOWED_ADMIN_IPS` | `203.0.113.0/24,198.51.100.5/32` |
| `VV_CSP_REPORT_URI` | `https://report-uri.com/...` |

### Optional
| Variable | Default | Description |
|----------|---------|-------------|
| `VV_EXPECT_CT` | `false` | Enable after HSTS preload |
| `VV_NVD_API_KEY` | - | NVD API for vuln intelligence |
| `VV_PAYSTACK_SECRET_KEY` | - | Enable payments |
| `VV_OPENSEARCH_ENABLED` | `false` | Enable search analytics |

---

## Architecture After Changes

```
┌─────────────────────────────────────────────────────────────────┐
│                        Cloudflare (Free)                        │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐  │
│  │ vulncult.com    │  │ admin.vulncult. │  │ api.vulncult.com│  │
│  │ (Site + API)    │  │ com (Admin)     │  │ (API Keys)      │  │
│  └────────┬────────┘  └────────┬────────┘  └────────┬────────┘  │
│           │                    │                    │             │
│           ▼                    ▼                    ▼             │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │           Cloudflare WAF + Rate Limit + Cache              │  │
│  └────────────────────────────┬───────────────────────────────┘  │
│                               │                                   │
└───────────────────────────────┼───────────────────────────────────┘
                                │
         ┌──────────────────────┼──────────────────────┐
         ▼                      ▼                      ▼
   ┌──────────┐           ┌──────────┐           ┌──────────┐
   │ Fly: SIN │           │ Fly: HKG │           │ Fly: IAD │
   │ Site +   │           │ Site     │           │ Site     │
   │ Admin    │           │ (read)   │           │ (read)   │
   └────┬─────┘           └────┬─────┘           └────┬─────┘
        │                      │                      │
        └──────────────────────┼──────────────────────┘
                               ▼
                    ┌──────────────────────┐
                    │    Turso (libSQL)    │
                    │  Primary: SIN        │
                    │  Replicas: HKG, IAD  │
                    └──────────────────────┘
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
              ┌──────────┐           ┌──────────┐
              │ Upstash  │           │  Celery  │
              │ Redis    │           │ Workers  │
              │ (Rate    │           │ (Scanner,│
              │  Limit,  │           │  Email,  │
              │  Cache,  │           │  Reports)│
              │  Queue)  │           └──────────┘
              └──────────┘
```

---

## Key Security Improvements

| Area | Before | After |
|------|--------|-------|
| **Rate Limiting** | In-memory (lost on deploy) | Redis-backed (persistent, shared) |
| **Admin Access** | Same domain, no IP restrict | Separate app, IP allowlist, 2FA |
| **2FA** | None | TOTP + WebAuthn + Backup codes |
| **Sessions** | 8hr for all | 8hr site / 15min admin |
| **Cache** | LocMemCache | Redis with connection pooling |
| **Workers** | Fixed 2 | Configurable (4 default) |
| **Health Checks** | Basic | Dependency-aware (DB, Redis) |
| **Logging** | Basic | Structured JSON + Request ID |
| **Security.txt** | Manual endpoint | Automatic via middleware |
| **CSP** | No reporting | report-uri support |
| **HSTS** | Basic | Preload + subdomains |
| **Email** | Console backend | Production SMTP + TLS |
| **Cold Starts** | Scale to 0 | min_machines_running=1 |

---

## Next Steps (After Deploy)

1. **Enable 2FA for all admin users** - Visit `/admin/` and set up TOTP/WebAuthn
2. **Configure admin IP allowlist** - Add your office/home IPs
3. **Set up Cloudflare** - WAF, CDN, DDoS protection
4. **Submit to HSTS preload** - After SSL verified
5. **Enable Turso read replicas** - For multi-region reads
6. **Set up Celery workers** - For async scanning (separate Fly app)
7. **Configure observability** - Grafana Loki + Tempo (or Datadog)
8. **Run load tests** - Verify scaling behavior
9. **Schedule pen test** - Before launching to customers

---

*Generated: 2026-11-09*  
*All changes ready for deployment*