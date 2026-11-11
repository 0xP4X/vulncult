# VulnCult Stress Test Analysis & Modernization Recommendations
## Updated for Actual Production Stack: Fly.io + Turso

---

## Executive Summary

After analyzing the VulnCult codebase and **actual production configuration** (Fly.io dual-app deployment with Turso/libSQL), here's the precise gap analysis and modernization roadmap.

---

## 1. YOUR ACTUAL PRODUCTION STACK

| Component | Configuration | Status |
|-----------|---------------|--------|
| **Platform** | Fly.io (2 apps: `vulncult` + `vulncult-admin`) | ✅ Deployed |
| **Region** | Singapore (`sin`) | ✅ Single region |
| **Database** | Turso (libSQL) `vulncult-db-vulncult.aws-ap-southeast-1.turso.io` | ✅ Connected via `django-libsql-backend` |
| **Compute** | 1GB shared CPU, 1 vCPU, auto-scale to 0 | ⚠️ Limited |
| **Workers** | Gunicorn 2 × Uvicorn workers | ⚠️ Underprovisioned |
| **Static Assets** | Fly.io statics (`/code/static` → `/static/`) | ⚠️ No CDN |
| **Rate Limiting** | In-memory (`VV_RATE_LIMIT_BACKEND=memory`) | 🔴 **Critical gap** |
| **Cache** | LocMemCache (no Redis) | 🔴 **Critical gap** |
| **Email** | Console backend (dev) | 🔴 Not production |
| **Secrets** | Fly.io secrets (env vars) | ⚠️ Basic |
| **TLS/HTTPS** | Fly.io force_https + HSTS | ✅ Good |
| **Admin Isolation** | Separate app (`vulncult-admin`), `VV_SURFACE=admin` | ✅ Good architecture |

---

## 2. CRITICAL GAPS IN CURRENT PRODUCTION

### 🔴 **Immediate Action Required (This Week)**

| # | Gap | Current | Fix | Effort |
|---|-----|---------|-----|--------|
| 1 | **No Redis for rate limiting** | `VV_RATE_LIMIT_BACKEND=memory` | Add Upstash Redis (Fly.io native) or Redis Cloud; set `VV_REDIS_URL` + `VV_RATE_LIMIT_BACKEND=cache` | 1 day |
| 2 | **No connection pooling for Turso** | `CONN_MAX_AGE=60` only | Turso HTTP-based; add `CONN_HEALTH_CHECKS=True` (already in `database.py:66`) | Config only |
| 3 | **2 workers on 1 vCPU** | `gunicorn --workers 2` | Increase to 3-4 workers OR upgrade VM to 2 vCPU | 1 hour |
| 4 | **No CDN for static assets** | Fly.io statics only | Add Cloudflare (free) in front; cache static assets globally | 2 hours |
| 5 | **Admin not on custom domain** | `vulncult-admin.fly.dev` | Map `admin.vulncult.com` with DNS + TLS | 1 hour |
| 6 | **Email not production** | `console.EmailBackend` | Configure SendGrid/Postmark/Resend via Fly secrets | 2 hours |
| 7 | **Single region (SIN)** | `primary_region = 'sin'` | Add `iad`, `ord` for US latency; `hkg`, `nrt` for APAC | Fly config |

### 🟡 **High Priority (Month 1)**

| # | Gap | Current | Fix | Effort |
|---|-----|---------|-----|--------|
| 8 | **No horizontal scaling for scanner** | Semaphore `MAX_CONCURRENT=2` | Deploy scanner workers as separate Fly apps with queue (Redis + Celery) | 1-2 weeks |
| 9 | **No structured logging/observability** | Basic middleware | Add Vector/Fluent Bit → Loki; OpenTelemetry → Tempo | 3-5 days |
| 10 | **No WAF** | Fly.io basic DDoS only | Cloudflare WAF (free managed ruleset) | 1 day |
| 11 | **No 2FA for admin** | Django auth only | `django-two-factor-auth` + WebAuthn | 3 days |
| 12 | **No backup strategy for Turso** | Turso replicates | Verify Turso replication; add Point-in-Time Recovery config | 1 day |
| 13 | **No API Gateway** | Direct to Django | Kong/Traefik on Fly (or Cloudflare Workers for edge auth) | 1 week |

---

## 3. FLY.IO-SPECIFIC OPTIMIZATIONS

### Current `fly.toml` Issues

```toml
# PROBLEMATIC
min_machines_running = 0          # Cold starts on first request
processes = ['app']               # Single process type
[[vm]]                            # 1GB shared CPU = burstable, not guaranteed
  memory = '1gb'
  cpu_kind = 'shared'
  cpus = 1
```

### Recommended Fly Config

```toml
# fly.toml (site)
app = 'vulncult'
primary_region = 'sin'
# Add backup regions for latency
regions = ['sin', 'hkg', 'nrt', 'iad', 'ord']

[build]

[deploy]
  release_command = 'python manage.py migrate --noinput'
  strategy = 'rolling'  # zero-downtime

[env]
  PORT = '8000'
  VV_ENV = 'production'
  VV_DEBUG = 'false'
  VV_SURFACE = 'site'
  VV_SITE_URL = 'https://vulncult.com'
  VV_ALLOWED_HOSTS = 'vulncult.com,www.vulncult.com'
  VV_CSRF_TRUSTED_ORIGINS = 'https://vulncult.com,https://www.vulncult.com'
  VV_SECURE_COOKIES = 'true'
  VV_SSL_REDIRECT = 'true'
  VV_TRUST_PROXY = 'true'
  # DATABASE_URL set via fly secrets
  VV_RATE_LIMIT_BACKEND = 'cache'      # CHANGED
  VV_REDIS_URL = 'redis://...'         # ADD (Upstash)
  VV_SESSION_AGE = '3600'              # 1hr for site
  VV_HSTS_PRELOAD = 'true'             # ENABLE
  VV_HSTS_INCLUDE_SUBDOMAINS = 'true'  # ENABLE

[http_service]
  internal_port = 8000
  force_https = true
  auto_stop_machines = 'stop'
  auto_start_machines = true
  min_machines_running = 1            # CHANGED: always warm
  processes = ['app']

[[vm]]
  memory = '2gb'                      # UPGRADED
  cpu_kind = 'performance'            # CHANGED: dedicated CPU
  cpus = 2                            # CHANGED: 2 vCPU

[[statics]]
  guest_path = '/code/static'
  url_prefix = '/static/'

# ADD: Health checks
[checks]
  [checks.http]
    path = "/health"
    interval = "10s"
    timeout = "5s"
    grace_period = "30s"
    method = "GET"
    protocol = "http"
```

```toml
# fly.admin.toml (admin) - SEPARATE APP, SEPARATE DOMAIN
app = 'vulncult-admin'
primary_region = 'sin'

[env]
  VV_SURFACE = 'admin'
  VV_SITE_URL = 'https://admin.vulncult.com'
  VV_ALLOWED_HOSTS = 'admin.vulncult.com'
  VV_CSRF_TRUSTED_ORIGINS = 'https://admin.vulncult.com'
  VV_SESSION_AGE = '900'              # 15 min for admin
  # ... rest same
```

---

## 4. TURSO-SPECIFIC CONSIDERATIONS

### Current Configuration (Good)
```python
# database.py:61-68 - Already correct
return {
    "ENGINE": "django_libsql",
    "NAME": cleaned,
    "AUTH_TOKEN": token,
    "CONN_MAX_AGE": max(0, int(conn_max_age)),
    "CONN_HEALTH_CHECKS": True,      # ✅ Prevents stale connections
    "OPTIONS": {"timeout": timeout},  # ✅ 30s default
}
```

### Optimizations Needed

| Setting | Current | Recommended | Why |
|---------|---------|-------------|-----|
| `CONN_MAX_AGE` | 60 | 300 | Reduce connection overhead |
| `timeout` | 30s | 10s | Fail fast on Turso latency |
| Read replicas | None | Add `replica` regions | Turso supports read replicas |

### Turso Limitations to Plan Around
- **HTTP-based** (not wire protocol) → higher latency per query
- **No native connection pooling** → rely on `CONN_MAX_AGE` + health checks
- **Write latency** to primary region → keep writes in SIN, reads can be global
- **10k req/day free tier** → monitor usage; production will exceed

---

## 5. REVISED ARCHITECTURE FOR FLY.IO + TURSO

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Cloudflare (Free Tier)                       │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐  │
│  │ vulncult.com     │  │ admin.vulncult.com│  │ api.vulncult.com  │  │
│  │ (Site + API)     │  │ (Admin Only)     │  │ (API Keys)       │  │
│  └────────┬─────────┘  └────────┬─────────┘  └────────┬─────────┘  │
│           │                     │                     │             │
│           ▼                     ▼                     ▼             │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │              Cloudflare WAF + Rate Limiting + Cache           │  │
│  └──────────────────────────┬────────────────────────────────────┘  │
│                             │                                        │
└─────────────────────────────┼────────────────────────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
        ┌──────────┐    ┌──────────┐    ┌──────────┐
        │ Fly: SIN │    │ Fly: HKG │    │ Fly: IAD │  (Regional apps)
        │ Site +   │    │ Site     │    │ Site     │
        │ Admin    │    │ (read)   │    │ (read)   │
        └────┬─────┘    └────┬─────┘    └────┬─────┘
             │               │               │
             └───────────────┼───────────────┘
                             ▼
                    ┌──────────────────┐
                    │   Turso (libSQL) │
                    │  Primary: SIN    │
                    │  Replicas: HKG,  │
                    │  IAD, ORD, NRT   │
                    └──────────────────┘
                             │
                    ┌────────┴────────┐
                    ▼                 ▼
              ┌──────────┐      ┌──────────┐
              │ Upstash  │      │  Celery  │
              │ Redis    │      │ Workers  │
              │ (Rate    │      │ (Scanner,│
              │  Limit,  │      │  Email,  │
              │  Cache,  │      │  Reports)│
              │  Queue)  │      └──────────┘
              └──────────┘
```

---

## 6. PRIORITIZED ACTION PLAN (FLY.IO + TURSO EDITION)

### 🚨 **WEEK 1 - PRODUCTION CRITICAL**

| Task | Command/Action | Verification |
|------|----------------|--------------|
| **Add Redis (Upstash)** | `fly redis create` or Upstash console; set `VV_REDIS_URL` secret | `VV_RATE_LIMIT_BACKEND=cache` works |
| **Enable 2FA for admin** | `pip install django-two-factor-auth django-webauthn`; configure | Admin login requires TOTP |
| **Custom domain for admin** | `fly certs add admin.vulncult.com`; DNS CNAME | `https://admin.vulncult.com` loads |
| **Increase workers** | Update `Dockerfile`: `--workers 4` or upgrade VM to 2 vCPU | `fly scale vm performance-2x` |
| **Min machines = 1** | `fly scale count 1 --app vulncult` | No cold starts |
| **Production email** | Add SendGrid/Resend secrets; update `VV_EMAIL_BACKEND` | Test password reset flow |
| **HSTS preload** | `VV_HSTS_PRELOAD=true` + `VV_HSTS_INCLUDE_SUBDOMAINS=true` | Submit to hstspreload.org |

### 🔥 **WEEK 2-3 - SCALING & OBSERVABILITY**

| Task | Implementation |
|------|----------------|
| **Cloudflare in front** | Add domain to Cloudflare; proxy DNS; enable WAF managed ruleset; cache static assets 1yr |
| **Separate scanner workers** | New Fly app `vulncult-scanner` with `celery -A scanner worker -Q scans`; Redis queue |
| **Structured logging** | Add `python-json-logger`; configure Vector sidecar → Grafana Loki (free tier) |
| **Health endpoint** | Add `/health` view checking DB, Redis, Turso; configure Fly `[checks]` |
| **Turso read replicas** | In Turso dashboard: add replicas in HKG, IAD; update `VV_DATABASE_URL` for read pools |

### ⚡ **MONTH 2 - HARDENING**

| Task | Implementation |
|------|----------------|
| **API Gateway at edge** | Cloudflare Workers for: JWT validation, rate limiting per key, request routing |
| **Audit logging** | Immutable log (Cloudflare Logpush → R2/S3) for all admin actions |
| **Chaos testing** | `fly machine stop` random instances; verify auto-recovery |
| **Load test** | `locust` from multiple regions against Cloudflare edge |
| **Pen test** | Authenticated test against `admin.vulncult.com` and API |

---

## 7. COST ESTIMATE (FLY.IO + TURSO STACK)

| Component | Current | Optimized | Monthly Delta |
|-----------|---------|-----------|---------------|
| **Fly.io Site (2 vCPU perf)** | ~$29 (1 shared) | ~$85 (2 perf) | +$56 |
| **Fly.io Admin (1 vCPU perf)** | ~$15 (1 shared) | ~$43 (1 perf) | +$28 |
| **Fly.io Scanner Workers** | N/A | ~$60 (2 × 1 perf) | +$60 |
| **Turso** | Free tier | ~$29 (starter) | +$29 |
| **Upstash Redis** | N/A | Free → $25 (payg) | +$0-25 |
| **Cloudflare** | N/A | Free (WAF, CDN, DNS) | $0 |
| **SendGrid/Resend** | N/A | Free → $15 | +$0-15 |
| **Grafana Cloud (Logs/Metrics)** | N/A | Free → $49 | +$0-49 |
| **Total** | **~$44/mo** | **~$200-350/mo** | **+$156-306** |

---

## 8. SECURITY CHECKLIST FOR YOUR STACK

### Fly.io Specific
- [ ] **Secrets in Fly Vault** (not `.env`): `fly secrets set VV_SECRET_KEY=... VV_TURSO_AUTH_TOKEN=...`
- [ ] **Private networking** for Redis: `fly private-ips allocate` + internal DNS
- [ ] **Machine isolation**: Each app on separate Fly org if possible
- [ ] **Release commands**: `release_command = 'python manage.py migrate --noinput'` ✅ Already set

### Turso Specific
- [ ] **Auth token rotation**: Turso CLI `turso db tokens rotate`
- [ ] **IP allowlist** in Turso dashboard (Fly.io egress IPs)
- [ ] **Read replica lag monitoring**: Alert if >5s

### Django Specific (Current Code)
- [ ] **`SECURE_PROXY_SSL_HEADER`** ✅ Already in `settings.py:162-163`
- [ ] **`CSRF_TRUSTED_ORIGINS`** per domain ✅ In fly.toml
- [ ] **`SESSION_COOKIE_DOMAIN`** for subdomain sharing: `.vulncult.com`

---

## 9. IMMEDIATE NEXT STEPS (Copy-Paste Ready)

```bash
# 1. Provision Upstash Redis (free tier)
fly redis create --name vulncult-redis --region sin
# → Copy REDIS_URL, then:
fly secrets set VV_REDIS_URL="redis://..." VV_RATE_LIMIT_BACKEND=cache --app vulncult
fly secrets set VV_REDIS_URL="redis://..." VV_RATE_LIMIT_BACKEND=cache --app vulncult-admin

# 2. Upgrade VMs to performance
fly scale vm performance-2x --app vulncult
fly scale vm performance-1x --app vulncult-admin
fly scale count 1 --app vulncult
fly scale count 1 --app vulncult-admin

# 3. Add custom domains
fly certs add vulncult.com www.vulncult.com --app vulncult
fly certs add admin.vulncult.com --app vulncult-admin

# 4. Configure DNS (at your registrar)
# CNAME vulncult.com → vulncult.fly.dev
# CNAME www.vulncult.com → vulncult.fly.dev
# CNAME admin.vulncult.com → vulncult-admin.fly.dev

# 5. Enable Cloudflare (after DNS propagates)
# - Add site to Cloudflare
# - Enable "Full (Strict)" SSL
# - Turn on Proxy (orange cloud)
# - Enable WAF Managed Ruleset
# - Page Rules: Cache static/* for 1 year

# 6. Deploy 2FA for admin
pip install django-two-factor-auth django-webauthn qrcode[pil]
# Add to settings.py INSTALLED_APPS and MIDDLEWARE
# Run migrations
```

---

## 10. CONCLUSION

**Your stack is solid but under-provisioned.** Fly.io + Turso is a modern, capable combination. The fixes are **configuration and scaling**, not re-architecture.

| Priority | Action | Time |
|----------|--------|------|
| 🔴 P0 | Redis + Rate limiting backend switch | 2 hrs |
| 🔴 P0 | 2FA for admin | 4 hrs |
| 🔴 P0 | Custom admin domain + min_machines=1 | 2 hrs |
| 🟠 P1 | Cloudflare (WAF + CDN + DNS) | 4 hrs |
| 🟠 P1 | Performance VMs + worker count | 1 hr |
| 🟡 P2 | Scanner workers as separate app | 1 week |
| 🟡 P2 | Observability (Loki + Tempo) | 3 days |
| 🟢 P3 | Turso read replicas + multi-region | 1 week |

**Total engineering time to production-hardened: ~2 weeks**
**Monthly cost increase: ~$200-300/mo**

The codebase is ready — it's the **infrastructure configuration** that needs the work.

---

*Generated: 2026-11-09*  
*Analysis based on actual production configs: `/home/astra/Desktop/vulncult/fly.toml`, `fly.admin.toml`, `server/database.py`, `server/settings.py`*