"""Posture grade: how exposed is this target, based on evidence.

Principle: a grade measures how likely the target is to be compromised from
what we could prove, not how many best-practice boxes are unticked. A large,
well-defended site that skips a header or shows a server banner is not weak.

Two kinds of results:

* Exposures: something an attacker can use now (no HTTPS, a leaked secret, an
  open database, an exposed file, an injection flaw). They drive the grade,
  weighted by severity and by how well they were proven (confirmed > failed >
  unconfirmed warning), with diminishing weight for each additional one.
* Hardening gaps: missing defence-in-depth (headers, banners, email policy,
  older TLS versions). They are grouped by root cause, so one missing header
  set counts once, and together they can lower the grade by at most
  HARDENING_CAP points. Hardening alone can never produce a C, D or F.

Caps keep the letter honest: a proven critical exposure means F; a proven
high exposure means at most D; unconfirmed exposures alone cannot go below C.
If content checks were blocked (WAF challenge) or the address only forwards
elsewhere, there is no grade: the assessment is incomplete.

Version matches (`vuln_*` checks: a detected product version listed against
known CVEs) are what VulnCult can see, not what it proved, so they never touch
the score, grade, headline or stored risk. They are reported separately as
`possible_vulns` counts.

Version: vulncult-posture/v3. Pure Python, no Django, used by the web report,
the PDF, exports and the scanner's stored risk level.
"""
from __future__ import annotations

from typing import Any, Iterable

METHOD = "vulncult-posture/v3"
VULN_PREFIX = "vuln_"
# Checks that never count toward the grade or the "too many checks could not run" ratio.
UNGRADED_IDS = {"software_inventory"}
HARDENING_CAP = 15.0
ACTIONABLE = {"fail", "warn", "confirmed"}
PROVEN = {"fail", "confirmed"}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Root-cause families for hardening checks.
HARDENING_FAMILIES: dict[str, str] = {
    # Browser security headers and cookie flags
    "security_headers": "headers",
    "csp_deep": "headers",
    "clickjacking": "headers",
    "hsts": "headers",
    "hsts_preload": "headers",
    "cache_control": "headers",
    "subresource_integrity": "headers",
    "mixed_content": "headers",
    "cookies": "cookies",
    "cookie_attributes_deep": "cookies",
    "insecure_auth_patterns": "cookies",
    # Transport configuration
    "tls_protocols": "transport",
    "tls_certificate": "transport",
    "redirect_chain": "transport",
    "http_methods": "transport",
    "http_methods_deep": "transport",
    "cdn_waf": "transport",
    # Information disclosure
    "server_disclosure": "disclosure",
    "tech_fingerprint": "disclosure",
    "service_version": "disclosure",
    "service_http_title": "disclosure",
    "service_tls": "disclosure",
    "os_fingerprint_tcp": "disclosure",
    "robots_txt": "disclosure",
    "security_txt": "disclosure",
    "api_discovery": "disclosure",
    "info_leak": "disclosure",
    "js_dependencies": "disclosure",
    "dns_records": "disclosure",
    "dns_subdomains": "disclosure",
    "supply_chain_risks": "disclosure",
    "version": "disclosure",
    "deployment": "disclosure",
    # Email spoofing protection
    "email_authentication": "email",
    # Indicators read from page code (not proven exploitable)
    "client_side_validation": "page code",
    "dom_clobbering": "page code",
    "prototype_pollution": "page code",
    "crypto_weaknesses": "page code",
}

FAMILY_LABEL = {
    "headers": "Browser security headers",
    "cookies": "Session and cookie settings",
    "transport": "TLS and transport settings",
    "disclosure": "Information disclosure",
    "email": "Email spoofing protection",
    "page code": "Page code patterns",
    "other": "Other hardening",
}

# Checks that mean the content-based assessment did not really happen.
INCOMPLETE_MARKERS = {
    "access_control": "The site answered with a firewall challenge or access block, so most checks could not run.",
    "redirect_elsewhere": "This address only forwards visitors to another host. Assess that host for a grade.",
}

EXPOSURE_WEIGHT = {"critical": 45.0, "high": 22.0, "medium": 9.0, "low": 3.0, "info": 0.0}
STATUS_FACTOR = {"confirmed": 1.0, "fail": 0.9, "warn": 0.45}
HARDENING_WEIGHT = {"critical": 6.0, "high": 6.0, "medium": 4.0, "low": 1.5, "info": 0.0}
DIMINISH = 0.6

GRADE_LABEL = {"A": "Strong", "B": "Good", "C": "Fair", "D": "Weak", "F": "Critical"}


def grade_for(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def classify(check: dict[str, Any]) -> tuple[str, str]:
    """('exposure' | 'hardening', family) for one check."""
    family = HARDENING_FAMILIES.get(str(check.get("id") or ""))
    if family and str(check.get("severity")) != "critical":
        return "hardening", family
    return "exposure", "exposure"


def is_version_match(check: dict[str, Any]) -> bool:
    return str(check.get("id") or "").startswith(VULN_PREFIX)


def _graded(check: dict[str, Any]) -> bool:
    return not is_version_match(check) and str(check.get("id") or "") not in UNGRADED_IDS


def _actionable(checks: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        c
        for c in checks
        if isinstance(c, dict)
        and _graded(c)
        and c.get("status") in ACTIONABLE
        and not isinstance(c.get("_exception"), dict)
        and c.get("severity") in EXPOSURE_WEIGHT
    ]


def exposure_risk(checks: Iterable[dict[str, Any]]) -> str:
    """Highest severity among proven exposures, for the stored risk badge."""
    proven = [c for c in _actionable(checks) if c.get("status") in PROVEN and classify(c)[0] == "exposure"]
    for severity in SEVERITY_ORDER:
        if any(c.get("severity") == severity for c in proven):
            return severity
    return "info"


def possible_vulns(checks: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Counts of version-matched CVEs: products, CVEs (listed + unlisted), KEV among the listed."""
    products = cves = kev = 0
    for check in checks:
        if not isinstance(check, dict) or not is_version_match(check):
            continue
        evidence = check.get("evidence") if isinstance(check.get("evidence"), dict) else {}
        listed = [c for c in evidence.get("cves") or [] if isinstance(c, dict)]
        try:
            more = max(0, int(evidence.get("more") or 0))
        except (TypeError, ValueError):
            more = 0
        products += 1
        cves += len(listed) + more
        kev += sum(1 for c in listed if c.get("kev"))
    return {"products": products, "cves": cves, "kev": kev}


def assess(checks: Iterable[dict[str, Any]]) -> dict[str, Any]:
    checks = [c for c in checks if isinstance(c, dict)]
    ids = {str(c.get("id")) for c in checks}
    incomplete = next((reason for marker, reason in INCOMPLETE_MARKERS.items() if marker in ids), "")
    graded = [c for c in checks if _graded(c)]
    if not incomplete and graded:
        not_run = sum(1 for c in graded if c.get("status") == "unknown")
        if not_run / len(graded) > 0.4:
            incomplete = "Too many checks could not run from outside to grade this target fairly."

    exposures: list[dict[str, Any]] = []
    families: dict[str, dict[str, Any]] = {}
    for check in _actionable(checks):
        kind, family = classify(check)
        if kind == "exposure":
            exposures.append(check)
            continue
        entry = families.setdefault(family, {"family": family, "label": FAMILY_LABEL.get(family, family), "checks": [], "weight": 0.0})
        entry["checks"].append(str(check.get("id")))
        factor = 1.0 if check.get("status") in PROVEN else 0.8
        entry["weight"] = max(entry["weight"], HARDENING_WEIGHT.get(str(check.get("severity")), 0.0) * factor)

    # Exposures: severity x proof, each further one weighing less.
    weights = sorted(
        (EXPOSURE_WEIGHT[str(c.get("severity"))] * STATUS_FACTOR.get(str(c.get("status")), 0.45) for c in exposures),
        reverse=True,
    )
    exposure_penalty = sum(w * (DIMINISH**i) for i, w in enumerate(weights))
    hardening_penalty = min(HARDENING_CAP, sum(f["weight"] for f in families.values()))
    score = 100.0 - exposure_penalty - hardening_penalty

    proven = [c for c in exposures if c.get("status") in PROVEN]
    proven_sev = {str(c.get("severity")) for c in proven}
    if "critical" in proven_sev:
        score = min(score, 35)
    elif "high" in proven_sev:
        score = min(score, 59)
    if not proven:
        score = max(score, 60 if exposures else 100 - HARDENING_CAP)
    score_int = int(max(0, min(100, round(score))))
    grade = grade_for(score_int)

    by_severity = {s: sum(1 for c in exposures if c.get("severity") == s) for s in SEVERITY_ORDER[:4]}
    family_list = sorted(families.values(), key=lambda f: -f["weight"])
    # Unproven low-severity items are things to review, not exposures worth a headline.
    notable = [c for c in exposures if c.get("status") in PROVEN or c.get("severity") in ("critical", "high", "medium")]
    to_review = len(exposures) - len(notable)
    if not notable:
        parts = []
        if family_list:
            parts.append(f"{len(family_list)} hardening area{'s' if len(family_list) != 1 else ''} to improve")
        if to_review:
            parts.append(f"{to_review} item{'s' if to_review != 1 else ''} to review")
        headline = "No exploitable exposures found" + ("; " + ", ".join(parts) if parts else "")
    else:
        worst = next(s for s in SEVERITY_ORDER if any(c.get("severity") == s for c in notable))
        prefix = "Proven" if any(c.get("status") in PROVEN for c in notable) else "Possible"
        headline = f"{prefix} {worst}-severity exposure{'s' if len(notable) > 1 else ''} found"

    return {
        "method": METHOD,
        "possible_vulns": possible_vulns(checks),
        "complete": not incomplete,
        "incomplete_reason": incomplete,
        "score": None if incomplete else score_int,
        "grade": None if incomplete else grade,
        "label": "Incomplete" if incomplete else GRADE_LABEL[grade],
        "headline": "Assessment incomplete" if incomplete else headline,
        "exposures": {
            "count": len(exposures),
            "proven": len(proven),
            "by_severity": by_severity,
            "checks": [str(c.get("id")) for c in exposures],
        },
        "hardening": {
            "count": sum(len(f["checks"]) for f in family_list),
            "areas": [{"family": f["family"], "label": f["label"], "checks": f["checks"]} for f in family_list],
            "penalty": round(hardening_penalty, 1),
            "cap": HARDENING_CAP,
        },
    }
