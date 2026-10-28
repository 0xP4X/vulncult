from __future__ import annotations

"""Versioned compliance-control mapping for findings.

Framework/control definitions and check->control mappings live in versioned
tables seeded from code, so reports never depend on mutable in-app config.
Mapping is presentation metadata layered on at render/export time; it does not
alter pass/fail results.
"""

from typing import Any

COMPLIANCE_FRAMEWORKS: dict[str, dict[str, Any]] = {
    "pci-dss": {
        "name": "PCI DSS",
        "version": "4.0.1",
        "url": "https://www.pcisecuritystandards.org/",
        "controls": {
            "1.3": "Restrict network access to/from the cardholder data environment",
            "2.2": "Configure system components securely (hardening baselines)",
            "2.2.1": "Change vendor-supplied defaults before deployment",
            "3.4": "Render PAN unreadable wherever stored",
            "4.2": "Strong cryptography for PAN in transit over open networks",
            "4.2.1": "Strong cryptography for PAN in transit over public networks",
            "6.2": "Develop and maintain secure applications and systems",
            "6.3": "Identify and address vulnerabilities in software",
            "6.5": "Address common coding vulnerabilities",
            "8.2": "Strong authentication for all users",
            "8.3": "Multi-factor authentication for all users",
            "8.4": "Authentication policy and procedures",
            "10.2": "Logging of system activity",
            "10.3": "Audit log integrity and retention",
            "11.2": "Run internal vulnerability assessments",
            "11.3": "Remediate vulnerabilities",
        },
    },
    "soc2": {
        "name": "SOC 2",
        "version": "2017 (TSC)",
        "url": "https://www.aicpa.org/soc2",
        "controls": {
            "CC6.1": "Logical access controls restrict access to data",
            "CC6.2": "User access provisioned and deprovisioned appropriately",
            "CC6.6": "Access controls prevent unauthorized data transmission",
            "CC6.7": "Encryption in transit for data transmission",
            "CC7.1": "Detection of security incidents and anomalies",
            "CC7.2": "Monitoring of system components for anomalies",
            "CC7.3": "Evaluation of security events and incidents",
            "CC7.4": "Incident response activities",
            "CC8.1": "Change management controls",
            "A1.2": "Availability monitoring and capacity management",
            "A1.3": "Redundancy and backup for availability",
            "C1.1": "Confidentiality of data throughout processing",
        },
    },
    "iso27001": {
        "name": "ISO/IEC 27001:2022",
        "version": "2022",
        "url": "https://www.iso.org/standard/27001",
        "controls": {
            "8.8": "Management of technical vulnerabilities",
            "8.9": "Configuration management",
            "8.11": "Data masking",
            "8.20": "Network security",
            "8.21": "Security of network services",
            "8.23": "Web filtering",
            "8.24": "Use of cryptography",
            "8.26": "Application security requirements",
            "8.28": "Secure coding",
            "8.29": "Security testing in development and acceptance",
            "5.15": "Access control",
            "5.17": "Authentication information",
            "5.33": "Protection of records",
            "5.36": "Compliance with policies and standards",
            "8.15": "Logging",
            "8.16": "Monitoring activities",
        },
    },
    "hipaa": {
        "name": "HIPAA Security Rule",
        "version": "2013",
        "url": "https://www.hhs.gov/hipaa/for-professionals/security/",
        "controls": {
            "164.308(a)(1)": "Security management process (risk analysis)",
            "164.308(a)(5)": "Security awareness and training",
            "164.308(a)(6)": "Security incident procedures",
            "164.308(a)(7)": "Contingency planning",
            "164.312(a)(1)": "Access control (unique user identification)",
            "164.312(c)(1)": "Integrity (protect ePHI from improper alteration)",
            "164.312(d)": "Person or entity authentication",
            "164.312(e)(1)": "Transmission security (encryption)",
            "164.312(e)(2)(ii)": "Encryption of ePHI in transit",
            "164.502(b)": "Minimum necessary standard",
        },
    },
}

COMPLIANCE_CHECK_MAP: dict[str, list[dict[str, str]]] = {
    "pci-dss": [
        {"control": "4.2", "check_id": "tls_protocols", "strength": "supports"},
        {"control": "4.2.1", "check_id": "tls_certificate", "strength": "supports"},
        {"control": "2.2", "check_id": "security_headers", "strength": "supports"},
        {"control": "2.2.1", "check_id": "server_disclosure", "strength": "supports"},
        {"control": "6.2", "check_id": "http_methods", "strength": "supports"},
        {"control": "6.3", "check_id": "version", "strength": "supports"},
        {"control": "6.5", "check_id": "csp_deep", "strength": "supports"},
        {"control": "8.2", "check_id": "session_exposure", "strength": "supports"},
        {"control": "10.2", "check_id": "security_txt", "strength": "related"},
        {"control": "11.2", "check_id": "directory_listing", "strength": "supports"},
    ],
    "soc2": [
        {"control": "CC6.1", "check_id": "directory_listing", "strength": "supports"},
        {"control": "CC6.6", "check_id": "cors", "strength": "supports"},
        {"control": "CC6.7", "check_id": "tls_protocols", "strength": "supports"},
        {"control": "CC7.1", "check_id": "security_headers", "strength": "supports"},
        {"control": "CC7.2", "check_id": "server_disclosure", "strength": "supports"},
        {"control": "CC7.3", "check_id": "session_exposure", "strength": "supports"},
        {"control": "CC8.1", "check_id": "version", "strength": "supports"},
        {"control": "C1.1", "check_id": "tls_certificate", "strength": "supports"},
    ],
    "iso27001": [
        {"control": "8.8", "check_id": "version", "strength": "supports"},
        {"control": "8.9", "check_id": "server_disclosure", "strength": "supports"},
        {"control": "8.11", "check_id": "directory_listing", "strength": "supports"},
        {"control": "8.24", "check_id": "tls_protocols", "strength": "supports"},
        {"control": "8.28", "check_id": "security_headers", "strength": "supports"},
        {"control": "8.29", "check_id": "csp_deep", "strength": "supports"},
        {"control": "5.15", "check_id": "directory_listing", "strength": "supports"},
        {"control": "5.17", "check_id": "session_exposure", "strength": "supports"},
        {"control": "8.15", "check_id": "security_txt", "strength": "related"},
        {"control": "8.16", "check_id": "email_authentication", "strength": "supports"},
    ],
    "hipaa": [
        {"control": "164.312(e)(1)", "check_id": "tls_protocols", "strength": "supports"},
        {"control": "164.312(e)(2)(ii)", "check_id": "tls_certificate", "strength": "supports"},
        {"control": "164.312(c)(1)", "check_id": "security_headers", "strength": "supports"},
        {"control": "164.312(d)", "check_id": "session_exposure", "strength": "supports"},
        {"control": "164.308(a)(1)", "check_id": "version", "strength": "supports"},
        {"control": "164.308(a)(6)", "check_id": "security_txt", "strength": "related"},
    ],
}


def compliance_for_checks(checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Return per-framework control coverage for a set of report checks."""
    by_id: dict[str, dict[str, Any]] = {}
    for check in checks:
        check_id = str(check.get("id") or "")
        if check_id and check_id not in by_id:
            by_id[check_id] = check

    frameworks_out = []
    for slug, framework in COMPLIANCE_FRAMEWORKS.items():
        mappings = COMPLIANCE_CHECK_MAP.get(slug, [])
        by_control: dict[str, list[dict[str, Any]]] = {}
        for mapping in mappings:
            control = mapping["control"]
            by_control.setdefault(control, []).append(mapping)

        controls_out = []
        passing = failing = partial = not_assessed = 0
        for control_id, control_title in framework["controls"].items():
            mapped = by_control.get(control_id, [])
            entries = []
            statuses = []
            for mapping in mapped:
                check = by_id.get(mapping["check_id"])
                if check is None:
                    continue
                status = str(check.get("status") or "unknown")
                entries.append(
                    {
                        "id": mapping["check_id"],
                        "status": status,
                        "severity": str(check.get("severity") or "info"),
                        "strength": mapping.get("strength", "related"),
                    }
                )
                statuses.append(status)

            if not entries:
                control_status = "not_assessed"
                not_assessed += 1
            elif any(s in {"fail", "confirmed"} for s in statuses):
                control_status = "fail"
                failing += 1
            elif all(s == "pass" for s in statuses):
                control_status = "pass"
                passing += 1
            elif any(s == "warn" for s in statuses):
                control_status = "partial"
                partial += 1
            else:
                control_status = "partial"
                partial += 1

            controls_out.append(
                {
                    "id": control_id,
                    "title": control_title,
                    "status": control_status,
                    "checks": entries,
                }
            )

        frameworks_out.append(
            {
                "slug": slug,
                "name": framework["name"],
                "version": framework["version"],
                "url": framework["url"],
                "controls": controls_out,
                "summary": {
                    "total": len(framework["controls"]),
                    "passing": passing,
                    "failing": failing,
                    "partial": partial,
                    "not_assessed": not_assessed,
                },
            }
        )
    return {
        "disclaimer": (
            "Compliance mapping is indicative only. A passing signal does not "
            "constitute compliance with any framework; validate with a qualified "
            "auditor."
        ),
        "frameworks": frameworks_out,
    }
