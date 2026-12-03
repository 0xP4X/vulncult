"""Bank of Ghana Cyber and Information Security Directive 2026 (March 2026).

Section numbers and titles follow the directive's table of contents. Summaries
paraphrase; they are not the legal text. Frequencies are only those stated in
the directive's body (§116-§121); anything set only in Annexure H is ``None``
with ``pending_annexure_h=True`` until transcribed from the PDF.
"""
from __future__ import annotations

from scanner.regulatory.catalogue import Framework, Requirement

SOURCE_URL = "https://www.bog.gov.gh/wp-content/uploads/2020/06/Cyber-Information-Security-Directive-2026.pdf"

PARTS = [
    ("Part I - Preliminary matters", 1, 4),
    ("Part II - Governance", 5, 9),
    ("Part III - The Chief Information Security Officer", 10, 12),
    ("Part IV - Policy and procedures", 13, 15),
    ("Part V - Risk management", 16, 22),
    ("Part VI - Asset management", 23, 26),
    ("Part VII - Cyber defence", 27, 45),
    ("Part VIII - Cyber response", 46, 51),
    ("Part IX - HR security, access control and competency", 52, 61),
    ("Part X - Channels of communication with external entities", 62, 66),
    ("Part XI - Electronic banking platforms", 67, 75),
    ("Part XII - External connections", 76, 81),
    ("Part XIII - Cloud services", 82, 88),
    ("Part XIV - RFIs with international affiliation", 89, 90),
    ("Part XV - Physical security", 91, 94),
    ("Part XVI - Contractual aspects", 95, 97),
    ("Part XVII - Digital innovations", 98, 100),
    ("Part XVIII - Data centre management", 101, 113),
    ("Part XIX - Requirements for artificial intelligence", 114, 115),
    ("Part XX - Testing and exercise regime", 116, 129),
]

TITLES = {
    1: "Objective", 2: "Applicability", 3: "Proportionality and case-by-case assessment",
    4: "Obligations of regulated entities", 5: "The Board", 6: "The Senior Management",
    7: "Internal audits", 8: "Information security department", 9: "Information security budget management",
    10: "Appointment of the CISO", 11: "Status of the CISO in the hierarchy", 12: "Responsibilities of the CISO",
    13: "Policy", 14: "Procedures", 15: "Cyber and information security risk management committee",
    16: "Risk management", 17: "Risk identification", 18: "Risk analysis", 19: "Risk assessments in cloud environment",
    20: "Risk mitigation", 21: "Risk evaluation", 22: "Risk monitoring and reporting",
    23: "Inventory", 24: "Ownership", 25: "Acceptable use", 26: "Asset mapping and classification",
    27: "Security infrastructure", 28: "Architecture", 29: "Network elements", 30: "Network management",
    31: "Encryption", 32: "Media encryption", 33: "Remote access", 34: "Internet access",
    35: "Websites and web applications protection", 36: "Access control and authentication",
    37: "Biometric authentication", 38: "Compartmentalisation and permissions", 39: "Servers and workstations",
    40: "Databases", 41: "Software information security", 42: "Application programming interface (API)",
    43: "Auditing", 44: "Incident preparedness", 45: "Cyber intelligence and research",
    46: "Structure and hierarchy", 47: "Security information and event management (SIEM)",
    48: "Security operations centre (SOC)", 49: "Incident handling", 50: "Reporting to BoG",
    51: "Managed security service providers (MSSP)", 52: "Access control", 53: "Hiring and onboarding",
    54: "New employee", 55: "Sensitive positions", 56: "Employee lifecycle", 57: "Termination",
    58: "Methodology", 59: "Cyber education", 60: "Cyber exercise",
    61: "AI and ML awareness and education", 62: "Data transfer between sites and organisations",
    63: "Email", 64: "Web access", 65: "Bring your own device (BYOD)", 66: "Institutional mobile device",
    67: "General controls", 68: "Subscribing to electronic banking platforms", 69: "Identification and authentication",
    70: "Website", 71: "Mobile applications", 72: "Email", 73: "Telephony services", 74: "Customer security",
    75: "Passwords and password management", 76: "Direct connectivity", 77: "Other financial and non-RFIs",
    78: "Business partners", 79: "Remote access", 80: "External parties", 81: "Data in motion",
    82: "Corporate governance", 83: "Risk management", 84: "The cloud computing service contract",
    85: "Institutional application development", 86: "Promotional material",
    87: "Cloud operations, monitoring and resilience", 88: "Cloud security controls and assurance",
    89: "Foreign RFIs in Ghana", 90: "Ghanaian RFIs operating abroad", 91: "General", 92: "Secured zones",
    93: "Segmentation", 94: "Physical security of hardware and other equipment", 95: "Cyber security contracts",
    96: "Supply chain cyber and information security contract obligations",
    97: "Contracts involving AI, ML or algorithmic services", 98: "General", 99: "Data privacy and confidentiality requirements",
    100: "AI/ML governance and security", 101: "Governance and operations", 102: "Business continuity and disaster recovery",
    103: "Site and external risk", 104: "Power and energy", 105: "Cooling and environmental control",
    106: "Fire protection", 107: "Cabling and connectivity", 108: "Physical security", 109: "Segregation",
    110: "Monitoring and incident response", 111: "Contracts and SLAs", 112: "Vulnerability and maintenance of facility systems",
    113: "Colocation", 114: "General principles", 115: "Reporting and notification",
    116: "Vulnerability assessment", 117: "Configuration compliance scanning",
    118: "Patch and configuration compliance validation", 119: "Web application and API testing (DAST/SAST)",
    120: "Penetration testing", 121: "Red team exercises and adversarial simulation",
    122: "AI and ML model-specific testing", 123: "Incident response plan testing and drills",
    124: "Business continuity and disaster recovery testing", 125: "Call centre and telephony security testing",
    126: "User access reviews", 127: "Asset inventory review", 128: "Third-party security assessment",
    129: "Physical security control testing",
}


def _freq(t1=None, t2=None, t3=None, t4=None, t5=None) -> dict[int, int | None]:
    return {1: t1, 2: t2, 3: t3, 4: t4, 5: t5}


# Sections where VulnCult gives evidence, frequencies from the body text, and notes.
SPECIAL: dict[int, dict] = {
    35: dict(
        coverage="partial",
        modules=("headers", "tls", "csp_deep", "clickjacking", "cdn_waf"),
        not_covered="WAF configuration and server-side controls.",
        summary="Protect public websites and web applications against common web attacks.",
    ),
    116: dict(
        coverage="partial",
        frequency_days=_freq(30, 30, None, 182, 182),
        pending_annexure_h=True,
        check_ids=("profile:full",),
        not_covered="Internal network devices, servers and workstations.",
        summary="Regular automated vulnerability scanning of all ICT assets; critical and high findings documented, prioritised and remediated within CISO-approved timelines.",
    ),
    117: dict(
        coverage="partial",
        frequency_days=_freq(90, 90, 90, 90, 90),
        modules=("tls", "headers"),
        not_covered="CIS/NIST baseline checks on internal systems.",
        summary="Validate systems against approved hardening baselines at least quarterly.",
    ),
    118: dict(
        frequency_days=_freq(30, 30, 90, 182, 182),
        summary="Formal patch management with periodic validation that patches and configuration changes were applied.",
    ),
    119: dict(
        coverage="partial",
        frequency_days=_freq(90, 90, None, None, None),
        pending_annexure_h=True,
        modules=("web_vulns", "headers", "cors", "cookies", "api_discovery"),
        not_covered="Authenticated testing, mobile apps and SAST.",
        summary="Security testing (DAST and SAST) of web, mobile apps and APIs; at least quarterly for Tier 1-2 and after significant changes.",
    ),
    120: dict(
        coverage="partial",
        frequency_days=_freq(182, 182, 365, 365, 365),
        modules=("web_vulns", "active_exploits"),
        not_covered="Manual penetration testing by a qualified tester and the internal perimeter.",
        summary="Controlled penetration tests of networks, perimeters and critical applications; external-only for Tier 4-5.",
    ),
    121: dict(
        frequency_days=_freq(365, 365, 730, 1095, 1095),
        summary="Red team and adversarial simulation exercises.",
    ),
    122: dict(summary="Independent validation and security testing of AI/ML models before deployment and periodically."),
    128: dict(
        pending_annexure_h=True,
        summary="Assess third-party service providers' security (e.g. review independent audit reports or perform technical tests).",
    ),
}

PROPORTIONALITY = {
    10: {2: "May assign CISO responsibilities to the risk manager or outsource the CISO function.",
         3: "May outsource the CISO function or apply for exemption.", 4: "May outsource the CISO function or apply for exemption.",
         5: "May outsource the CISO function or apply for exemption."},
    7: {2: "May outsource security internal audit case by case.", 3: "May outsource security internal audit case by case."},
}


def _part_for(n: int) -> str:
    for name, start, end in PARTS:
        if start <= n <= end:
            return name
    raise ValueError(n)


def _requirement(n: int) -> Requirement:
    extra = SPECIAL.get(n, {})
    return Requirement(
        ref=str(n),
        title=TITLES[n],
        part=_part_for(n),
        kind="testing" if 116 <= n <= 129 else "programme",
        summary=extra.get("summary", ""),
        coverage=extra.get("coverage", "none"),
        frequency_days=extra.get("frequency_days", _freq()),
        pending_annexure_h=extra.get("pending_annexure_h", False),
        check_ids=extra.get("check_ids", ()),
        modules=extra.get("modules", ()),
        not_covered=extra.get("not_covered", ""),
        proportionality=PROPORTIONALITY.get(n, {}),
    )


FRAMEWORK = Framework(
    id="bog-cisd-2026",
    name="Bank of Ghana Cyber and Information Security Directive",
    version="2026.03",
    source_url=SOURCE_URL,
    tier_institutions={
        1: "Banks, ARB Apex Bank, DEMIs, PSP Scheme and development finance institutions",
        2: "Microfinance banks, leasing companies, PSP Enhanced, virtual asset service providers",
        3: "Community banks and digital credit service providers",
        4: "Last-mile providers, forex bureaus and PSP Medium",
        5: "PSP Standard and PFTSP",
    },
    requirements=tuple(_requirement(n) for n in range(1, 130)),
)
