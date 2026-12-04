"""The grade must reflect proven exposure, not a count of unticked best practices."""
from __future__ import annotations

from django.test import SimpleTestCase

from scanner.posture import HARDENING_CAP, METHOD, assess, exposure_risk


def c(check_id, status="pass", severity="info", **extra):
    return {"id": check_id, "status": status, "severity": severity, **extra}


PASSING = [c(f"ok_{i}") for i in range(40)]

# A large, well-run site that skips several best practices (the "google.com" case).
HARDENED_BUT_IMPERFECT = PASSING + [
    c("security_headers", "fail", "medium"),
    c("csp_deep", "warn", "medium"),
    c("clickjacking", "fail", "medium"),
    c("hsts_preload", "warn", "low"),
    c("server_disclosure", "warn", "low"),
    c("tech_fingerprint", "warn", "low"),
    c("tls_protocols", "fail", "high"),
    c("cookies", "warn", "medium"),
    c("email_authentication", "warn", "medium"),
    c("subresource_integrity", "warn", "low"),
    c("cache_control", "warn", "low"),
    c("security_txt", "warn", "low"),
]


class PostureTests(SimpleTestCase):
    def test_hardening_gaps_alone_never_make_a_site_weak(self):
        p = assess(HARDENED_BUT_IMPERFECT)
        self.assertIn(p["grade"], {"A", "B"})
        self.assertGreaterEqual(p["score"], 100 - HARDENING_CAP)
        self.assertEqual(p["exposures"]["count"], 0)
        self.assertTrue(p["headline"].startswith("No exploitable exposures found"))

    def test_same_root_cause_counts_once(self):
        one = assess(PASSING + [c("security_headers", "fail", "medium")])
        three = assess(PASSING + [c("security_headers", "fail", "medium"), c("csp_deep", "warn", "medium"), c("clickjacking", "fail", "medium")])
        self.assertEqual(one["score"], three["score"])

    def test_proven_critical_exposure_is_an_f(self):
        p = assess(HARDENED_BUT_IMPERFECT + [c("secrets_exposure", "fail", "critical")])
        self.assertEqual(p["grade"], "F")
        self.assertEqual(p["exposures"]["proven"], 1)

    def test_proven_high_exposure_is_at_most_d(self):
        p = assess(PASSING + [c("port_scan_tcp", "fail", "high")])
        self.assertLessEqual(p["score"], 59)
        self.assertIn(p["grade"], {"D", "F"})

    def test_unconfirmed_exposures_alone_cannot_go_below_c(self):
        p = assess(PASSING + [c("ai_feature_risks", "warn", "high"), c("cors", "warn", "high"), c("jwt_issues", "warn", "high")])
        self.assertGreaterEqual(p["score"], 60)
        self.assertTrue(p["headline"].startswith("Possible"))

    def test_unproven_low_item_is_to_review_not_an_exposure_headline(self):
        p = assess(PASSING + [c("port_scan_tcp", "warn", "low")])
        self.assertTrue(p["headline"].startswith("No exploitable exposures found"))
        self.assertIn("1 item to review", p["headline"])

    def test_clean_site_is_an_a(self):
        self.assertEqual(assess(PASSING)["grade"], "A")

    def test_blocked_or_forwarding_scan_has_no_grade(self):
        for marker in ("access_control", "redirect_elsewhere"):
            p = assess(PASSING + [c(marker, "unknown")])
            self.assertFalse(p["complete"])
            self.assertIsNone(p["grade"])
            self.assertIsNone(p["score"])

    def test_mostly_unassessable_scan_has_no_grade(self):
        p = assess([c(f"u{i}", "unknown") for i in range(30)] + [c(f"p{i}") for i in range(10)])
        self.assertFalse(p["complete"])

    def test_accepted_exceptions_do_not_count(self):
        p = assess(PASSING + [c("secrets_exposure", "fail", "critical", _exception={"reason": "test key"})])
        self.assertEqual(p["grade"], "A")

    def test_more_exposures_weigh_less_each(self):
        one = 100 - assess(PASSING + [c("exposed_files", "fail", "medium")])["score"]
        two = 100 - assess(PASSING + [c("exposed_files", "fail", "medium"), c("directory_listing", "fail", "medium")])["score"]
        self.assertLess(two, one * 2)

    def test_stored_risk_ignores_hardening(self):
        self.assertEqual(exposure_risk(HARDENED_BUT_IMPERFECT), "info")
        self.assertEqual(exposure_risk(PASSING + [c("tls", "fail", "high")]), "high")


def vuln(key, severity="critical", cves=1, kev=0, more=0):
    listed = [{"cve_id": f"CVE-2026-{key}-{i}", "title": "t", "cvss": 9.8, "severity": severity,
               "kev": i < kev, "epss": 0.5, "fixed_version": "2.0"} for i in range(cves)]
    return c(f"vuln_{key}", "warn", severity, evidence={"product": key, "version": "1.0", "cves": listed, "more": more})


class PostureV3Tests(SimpleTestCase):
    def test_method_is_v3(self):
        self.assertEqual(METHOD, "vulncult-posture/v3")
        self.assertEqual(assess(PASSING)["method"], "vulncult-posture/v3")

    def test_vuln_checks_do_not_change_grade(self):
        base = HARDENED_BUT_IMPERFECT + [c("cors", "warn", "high")]
        without = assess(base)
        with_vuln = assess(base + [vuln("apache_httpd", "critical", cves=3, kev=1)])
        for key in ("score", "grade", "headline", "label"):
            self.assertEqual(without[key], with_vuln[key], key)
        self.assertNotIn("vuln_apache_httpd", with_vuln["exposures"]["checks"])

    def test_vuln_checks_do_not_raise_stored_risk(self):
        self.assertEqual(exposure_risk(PASSING + [c("vuln_x", "fail", "critical")]), "info")

    def test_possible_vulns_counted(self):
        p = assess(PASSING + [vuln("apache_httpd", cves=2, kev=1), vuln("php", "high", cves=1)])
        self.assertEqual(p["possible_vulns"], {"products": 2, "cves": 3, "kev": 1})

    def test_possible_vulns_include_unlisted_cves(self):
        p = assess(PASSING + [vuln("nginx", cves=20, kev=2, more=5)])
        self.assertEqual(p["possible_vulns"], {"products": 1, "cves": 25, "kev": 2})

    def test_no_vulns_counts_zero(self):
        self.assertEqual(assess(PASSING)["possible_vulns"], {"products": 0, "cves": 0, "kev": 0})

    def test_vuln_and_failed_inventory_do_not_make_scan_ungradable(self):
        checks = [c(f"p{i}") for i in range(6)] + [c(f"u{i}", "unknown") for i in range(4)]
        self.assertTrue(assess(checks)["complete"])
        extra = checks + [c("software_inventory", "unknown")] + [c(f"vuln_{i}", "unknown") for i in range(3)]
        self.assertTrue(assess(extra)["complete"])
