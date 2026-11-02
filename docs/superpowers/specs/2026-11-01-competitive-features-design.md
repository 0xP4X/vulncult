# Competitive Features Design — Nuclei / Nmap / Msfvenom / SearchSploit Parity

## Intent
VulnCult currently has 32 passive web checks. To compete with Nuclei (template exploits), Nmap (network scanning), Msfvenom (payload generation), and SearchSploit (exploit search), we need active capabilities that produce evidence-backed findings.

## Goals
- **Active exploit verification**: Template-driven checks that execute safe PoCs and confirm exploitability
- **Network reconnaissance**: Port scanning, service detection, OS fingerprinting
- **Payload generation**: Encoded shellcodes, reverse/bind shells, staging
- **Exploit search**: CVE → exploit mapping, Exploit-DB integration
- **Credential testing**: Safe password spraying, default cred checks
- **Fuzzing**: Directory, parameter, API endpoint discovery

## Non-Goals
- Full Metasploit framework replacement
- Weaponized exploits without safe guards
- Persistent agent implantation

## Architecture
Each capability is a **module** registered in `verifier.py:MODULE_CATALOG` with:
- `id`: unique identifier
- `checks`: list of check IDs in `MODULE_CHECK_IDS`
- `run(target, options)`: async function returning check results with evidence

Modules are orchestrated by `orchestrator.py` and exposed via API.

## Module Categories

### 1. Active Exploit Checks (Nuclei-like)
| Module | Checks | Description |
|--------|--------|-------------|
| `active_exploits_web` | `cve_2021_44228_log4j`, `cve_2022_22965_spring4shell`, `cve_2023_23752_joomla`, `cve_2024_3400_paloalto` | Safe PoC execution for high-profile web CVEs |
| `active_exploits_cms` | `wp_xmlrpc_brute`, `drupal_geddon`, `magento_rce` | CMS-specific exploit verification |
| `active_exploits_infra` | `ssh_auth_bypass`, `rdp_bluekeep`, `smb_eternalblue` | Infrastructure service exploits |

### 2. Network Scanning (Nmap-like)
| Module | Checks | Description |
|--------|--------|-------------|
| `port_scan` | `tcp_syn_scan`, `udp_top_ports` | Fast SYN scan, top 1000 ports |
| `service_detection` | `service_version`, `ssl_cert`, `http_title` | Banner grab, TLS cert, HTTP title |
| `os_fingerprint` | `os_detection` | TCP/IP stack fingerprinting |

### 3. Payload Generation (Msfvenom-like)
| Module | Checks | Description |
|--------|--------|-------------|
| `payload_gen` | `reverse_shell`, `bind_shell`, `meterpreter_stager` | Generate encoded payloads for testing |
| `encoder` | `shikata_ga_nai`, `xor_encoder` | Payload encoding/obfuscation |

### 4. Exploit Search (SearchSploit-like)
| Module | Checks | Description |
|--------|--------|-------------|
| `exploit_search` | `cve_to_exploit`, `edb_search`, `github_poc_search` | Map CVEs to public exploits/PoCs |

### 5. Credential Testing
| Module | Checks | Description |
|--------|--------|-------------|
| `cred_test` | `ssh_default_creds`, `ftp_anon`, `rdp_brute`, `http_basic_brute` | Safe credential validation |

### 6. Fuzzing
| Module | Checks | Description |
|--------|--------|-------------|
| `fuzz_dirs` | `dir_bruteforce` | Directory/file discovery |
| `fuzz_params` | `param_fuzz` | Parameter discovery |
| `fuzz_api` | `graphql_introspection`, `rest_endpoint_discovery` | API endpoint fuzzing |

## Safety Guards
- **Scope enforcement**: All active checks respect `VV_ALLOWED_CIDRS` / `VV_VERIFY_SCOPE`
- **Rate limiting**: Per-target request budgets
- **No persistence**: No implants, no lateral movement
- **Evidence-only**: Every finding must include request/response evidence
- **Opt-in**: Active modules only run with explicit profile (`active`, `intrusive`)

## Implementation Phases

### Phase 1: Data Foundation (Week 1)
- [ ] Complete NVD/EPSS/CVE.org imports
- [ ] Add `severity`, `cvss_score`, `epss_score` to advisories
- [ ] Enable `critical` count on dashboard

### Phase 2: Active Exploit Templates (Week 2)
- [ ] Template engine (YAML/JSON like Nuclei)
- [ ] 10 high-value web CVE templates
- [ ] `active_exploits_web` module

### Phase 3: Network Scanning (Week 3)
- [ ] Async port scanner (masscan-style)
- [ ] Service detection module
- [ ] `port_scan` + `service_detection` modules

### Phase 4: Payload & Exploit Search (Week 4)
- [ ] Payload generator with encoders
- [ ] Exploit-DB / GitHub PoC indexer
- [ ] `payload_gen` + `exploit_search` modules

### Phase 5: Credential & Fuzzing (Week 5)
- [ ] Credential test module
- [ ] Directory/parameter fuzzing
- [ ] `cred_test` + `fuzz_*` modules

## UI Integration
- New profiles: `active`, `intrusive`, `comprehensive`
- Stat cards: Critical/High/Medium/Low counts from enriched advisories
- Exploit availability badge on advisory detail
- Payload generator page (admin only)

## Success Metrics
- Dashboard shows >0 critical/high advisories after enrichment
- Active scan finds ≥1 real vulnerability on test targets
- Payload generator produces working reverse shells
- Exploit search returns ≥5 PoCs for top 20 CVEs

## Risks
- Active checks may trigger WAF/IDS → rate limiting, scope gating
- Payload generation requires admin gating → RBAC
- Network scanning needs raw sockets → container capabilities