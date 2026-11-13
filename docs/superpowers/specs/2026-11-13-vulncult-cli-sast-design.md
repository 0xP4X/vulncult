# VulnCult CLI — Local SAST Scanner Design

**Date:** 2026-11-13  
**Status:** Draft — awaiting approval  
**Author:** Claude Code (on behalf of user)

---

## 1. Intent & Why

Developers live in their terminals. They want to run security scans on their **local source code** (white-box/SAST) — not just black-box HTTP scans of deployed URLs — because source-level analysis catches issues the network scanner can't: hardcoded secrets, crypto misuse in code, auth logic flaws, dangerous patterns in unreachable code paths, supply chain risks in dependencies.

The CLI should:
- Run locally on the developer's machine (fast, private, no code upload)
- Analyze source code with semantic understanding (AST, data flow)
- Sync findings to their VulnCult account via API key (centralized dashboard, credits, history)
- Feel like `claude` or `cargo` — fast, composable, scriptable

---

## 2. Goals

| Goal | Success Metric |
|------|----------------|
| **Local SAST** | Scan a typical repo (50k LOC) in < 10s |
| **Language support v1** | Rust, JavaScript/TypeScript, Python |
| **Rule parity** | Port 10+ existing VulnCult checks (crypto, auth, secrets, etc.) as source-level rules |
| **API sync** | `vulncult scan --push` posts findings to user's account |
| **DX** | `vulncult init`, `vulncult scan`, `vulncult auth login` — zero config to start |
| **CI/CD ready** | Exit codes, SARIF/JSON output, GitHub Actions example |

---

## 3. Non-Goals (v1)

- No binary analysis / compiled artifact scanning
- No IDE plugin (separate project)
- No interactive TUI (just clean CLI output)
- No custom rule DSL (hardcoded rules first; DSL v2)
- No auto-fix / rewrites (read-only analysis)
- No cross-repo / monorepo orchestration (single workspace)

---

## 4. Anti-Goals (What Makes This a Failure)

- Slower than `cargo check` / `ruff check` — developers won't use it
- False positive rate > 15% — trust evaporates
- Requires Docker / heavy runtime — defeats "local CLI" purpose
- Uploads source code — privacy violation
- Duplicates `cargo audit` / `npm audit` / `bandit` without adding value

---

## 5. Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                        vulncult (Rust CLI)                    │
├─────────────────────────────────────────────────────────────┤
│  CLI Layer (clap)                                            │
│  ├─ auth login / logout / status                             │
│  ├─ init                                                     │
│  ├─ scan [path] [--profile] [--format] [--push]              │
│  └─ rules list / show                                        │
├─────────────────────────────────────────────────────────────┤
│  Core Engine                                                  │
│  ├─ Workspace Discovery (gitignore, Cargo.toml, package.json)│
│  ├─ Language Dispatcher (per-language parser + rules)        │
│  ├─ Rule Engine (AST visitors, data flow, pattern matching)  │
│  └─ Finding Aggregator (dedup, severity, location)           │
├─────────────────────────────────────────────────────────────┤
│  Language Adapters (tree-sitter)                             │
│  ├─ Rust     → tree-sitter-rust + syn (for macros)           │
│  ├─ JS/TS    → tree-sitter-javascript / typescript           │
│  └─ Python   → tree-sitter-python + ruff AST (optional)      │
├─────────────────────────────────────────────────────────────┤
│  Rules (portable across languages where possible)            │
│  ├─ Secrets Detection (entropy + regex + context)            │
│  ├─ Crypto Weaknesses (hardcoded keys, weak algos, IV reuse) │
│  ├─ Insecure Auth (hardcoded creds, weak session, JWT issues)│
│  ├─ Injection Risks (SQL, command, path, format string)      │
│  ├─ Supply Chain (dependency confusion, typosquatting)       │
│  └─ Dangerous APIs (eval, exec, deserialize, reflection)     │
├─────────────────────────────────────────────────────────────┤
│  Output & Sync                                                │
│  ├─ Human (colored, grouped by file/severity)                │
│  ├─ JSON / SARIF                                              │
│  └─ API Client (authenticated POST to /api/cli/findings)     │
└─────────────────────────────────────────────────────────────┘
```

---

## 6. CLI Interface

```bash
# Authentication
vulncult auth login           # Opens browser for OAuth / prompts for API key
vulncult auth status          # Shows linked account, plan, credits
vulncult auth logout

# Project setup
vulncult init                 # Creates .vulncult.toml (optional config)

# Scanning
vulncult scan                 # Scan current dir, human output
vulncult scan --json          # Machine-readable
vulncult scan --sarif         # SARIF for GitHub/GitLab
vulncult scan --push          # Also sync to VulnCult account
vulncult scan --profile full  # Profile: quick | full | crypto | auth | secrets
vulncult scan ./src --exclude tests/

# Rules
vulncult rules list           # All available rules with IDs
vulncult rules show RUST-CRYPTO-001  # Rule detail + examples
```

---

## 7. Configuration (`.vulncult.toml`)

```toml
# Optional — all fields have sensible defaults
[scan]
include = ["**/*.rs", "**/*.js", "**/*.ts", "**/*.py"]
exclude = ["**/target/**", "**/node_modules/**", "**/.git/**", "**/dist/**"]
profile = "full"              # quick | full | crypto | auth | secrets
follow_symlinks = false
max_file_size = "1MB"

[rules]
# Disable specific rules
disable = ["JS-SECRETS-001"]  # Rule IDs to skip

# Severity overrides
severity_overrides = { "RUST-CRYPTO-003" = "high" }

[output]
format = "human"              # human | json | sarif
color = "auto"                # auto | always | never
group_by = "file"             # file | rule | severity

[api]
endpoint = "https://vulncult.fly.dev"
push_on_scan = false          # If true, --push is default
```

---

## 8. Rule Design (Porting Existing Checks)

| Existing Web Check | CLI Source Rule(s) | Approach |
|--------------------|-------------------|----------|
| `crypto_weaknesses` | `RUST-CRYPTO-*`, `JS-CRYPTO-*`, `PY-CRYPTO-*` | AST pattern matching: `DES`, `RC4`, `MD5`, `SHA1`, hardcoded keys, static IVs, ECB mode |
| `insecure_auth_patterns` | `*-AUTH-*` | Detect hardcoded passwords, weak session configs, JWT `none` alg, missing `HttpOnly`/`Secure` |
| `secrets_exposure` | `*-SECRETS-*` | High-entropy strings + context (API key patterns, AWS keys, GitHub tokens, private keys) |
| `jwt_issues` | `*-JWT-*` | Alg confusion, missing verification, weak secrets, `exp` too far |
| `prototype_pollution` | `JS-PROTO-*` | `__proto__` assignment, `Object.assign` with user input |
| `dom_clobbering` | (N/A — browser only) | Skip |
| `supply_chain_risks` | `*-SUPPLY-*` | `package.json`/`Cargo.toml` analysis: typosquatting, unmaintained, known malicious |
| `client_side_validation` | (N/A — browser only) | Skip |
| `ai_feature_risks` | `*-AI-*` | Detect LLM prompt injection patterns, unsafe output rendering |

**Rule structure (Rust):**
```rust
pub struct Rule {
    pub id: &'static str,           // "RUST-CRYPTO-001"
    pub title: &'static str,        // "Hardcoded cryptographic key"
    pub severity: Severity,         // Critical | High | Medium | Low | Info
    pub languages: &'static [Language],
    pub tags: &'static [&'static str], // ["crypto", "owasp:a02", "cwe:798"]
    pub matcher: fn(&AstNode, &Context) -> Option<Finding>,
}
```

---

## 9. API Sync Specification

**Endpoint:** `POST /api/cli/findings` (new — add to Django)

**Auth:** `Authorization: Bearer <api_key>` (user-scoped, from Account → API page)

**Payload:**
```json
{
  "workspace": {
    "root_hash": "sha256-of-git-root-or-path",
    "language_stats": { "rust": 12000, "typescript": 8000 }
  },
  "scan_metadata": {
    "profile": "full",
    "duration_ms": 3400,
    "rules_run": 47,
    "cli_version": "0.1.0"
  },
  "findings": [
    {
      "rule_id": "RUST-CRYPTO-001",
      "file": "src/crypto.rs",
      "line": 42,
      "column": 12,
      "end_line": 42,
      "end_column": 45,
      "severity": "high",
      "message": "Hardcoded AES-256 key detected",
      "code_snippet": "let key = b\"0123456789abcdef0123456789abcdef\";",
      "remediation": "Load keys from environment variables or a key management system."
    }
  ]
}
```

**Response:** `201 Created` with `{ "scan_id": "uuid", "credits_used": 1 }`

---

## 10. Tech Stack

| Layer | Choice | Rationale |
|-------|--------|-----------|
| CLI Framework | `clap` (derive API) | Standard, composable, great help generation |
| Async Runtime | `tokio` | Ecosystem standard |
| HTTP Client | `reqwest` | Native TLS, JSON, multipart |
| Parsing | `tree-sitter` + language grammars | Fast, incremental, multi-language |
| Rust AST (extra) | `syn` | Macro expansion, attribute parsing |
| Python AST (optional) | `ruff_python_ast` | Faster than tree-sitter for Python |
| Serialization | `serde` + `serde_json` | Standard |
| Colored Output | `anstyle` / `owo-colors` | No-std compatible, fast |
| Config | `toml` + `config-rs` | Layered config (file + env + CLI) |
| Error Handling | `anyhow` + `thiserror` | Context-rich errors |
| Testing | `insta` (snapshot) + `tempfile` | Golden-file testing for findings |

---

## 11. Project Structure

```
vulncult-cli/
├── Cargo.toml
├── Cargo.lock
├── crates/
│   ├── vulncult-cli/           # Binary: main(), CLI commands
│   ├── vulncult-core/          # Engine: scanner, dispatcher, aggregator
│   ├── vulncult-rules/         # Rule definitions (language-agnostic + per-lang)
│   ├── vulncult-lang-rust/     # Rust adapter (tree-sitter-rust + syn)
│   ├── vulncult-lang-js/       # JS/TS adapter (tree-sitter-js/ts)
│   ├── vulncult-lang-python/   # Python adapter (tree-sitter-python + ruff)
│   ├── vulncult-api/           # API client, auth, sync
│   └── vulncult-config/        # Config loading, .vulncult.toml
├── tests/
│   ├── fixtures/               # Test code samples per rule
│   ├── integration/            # End-to-end scan tests
│   └── snapshots/              # Insta snapshots
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── release.yml
├── README.md
├── LICENSE
└── .gitignore
```

---

## 12. Phased Delivery

### Phase 1: Foundation (Week 1-2)
- [ ] Cargo workspace + `vulncult-cli` binary with `clap`
- [ ] `auth login/status/logout` (API key storage in keyring/keychain)
- [ ] Workspace discovery (git root, language detection)
- [ ] Config system (`.vulncult.toml` + env + CLI precedence)
- [ ] Tree-sitter infrastructure + language dispatcher

### Phase 2: Rust Rules (Week 2-3)
- [ ] `vulncult-lang-rust` adapter
- [ ] Port 5 crypto rules (`RUST-CRYPTO-001` to `005`)
- [ ] Port 3 secrets rules (`RUST-SECRETS-001` to `003`)
- [ ] Human + JSON output
- [ ] Snapshot tests for each rule

### Phase 3: JS/TS + Python (Week 3-4)
- [ ] `vulncult-lang-js` + `vulncult-lang-python` adapters
- [ ] Port equivalent rules for each language
- [ ] Supply chain rules (Cargo.toml, package.json, pyproject.toml)

### Phase 4: API Sync + Polish (Week 4-5)
- [ ] `/api/cli/findings` endpoint on Django side
- [ ] `vulncult-api` crate: push, auth refresh, error handling
- [ ] SARIF output
- [ ] GitHub Action template
- [ ] Release packaging (GitHub Releases + `cargo install`)

---

## 13. Open Questions (Builder Check)

| # | Question | Impact |
|---|----------|--------|
| 1 | **API key storage**: OS keyring (libsecret/Keychain/WinCred) vs `~/.config/vulncult/credentials.toml`? | Security vs portability |
| 2 | **Python AST**: Use `ruff_python_ast` (fast, Rust) or `tree-sitter-python` (consistent)? | Speed vs maintenance |
| 3 | **Rule DSL**: Hardcoded Rust fns for v1 — when to add a declarative DSL (YAML/TOML)? | Extensibility timeline |
| 4 | **Incremental scanning**: Cache ASTs by file hash for re-scans? | Perf for large repos |
| 5 | **Monorepo support**: Single scan vs per-package? | UX for npm/yarn/pnpm workspaces |
| 6 | **License**: MIT? Apache-2.0? Dual-license for commercial? | Distribution |

---

## 14. Approval

**Human partner:** Review this design. Reply with:
- "Approved" — I'll invoke `superpowers:writing-plans` for implementation plan
- "Changes needed: ..." — I'll update the doc
- Questions on specific sections

Once approved, this doc is committed to `docs/superpowers/specs/2026-11-13-vulncult-cli-sast-design.md`.