"""The grade must reflect proven exposure, not a count of unticked best practices."""
from __future__ import annotations

from django.test import SimpleTestCase

from scanner.posture import HARDENING_CAP, assess, exposure_risk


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
