"""Plan rules for version-matched CVEs: free viewers see counts and the single top item."""
from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from scanner.posture import assess
from scanner.report_access import posture_for_report, report_for_viewer
from scanner.services import save_run
from scanner.tests import subscribe


def _cve(cve_id, *, kev=False, epss=0.1, severity="high"):
    return {"cve_id": cve_id, "title": cve_id, "cvss": 8.0, "severity": severity, "kev": kev,
            "epss": epss, "fixed_version": "9.9"}


def _vuln(key, severity, cves, more=0):
    return {
        "id": f"vuln_{key}", "title": f"{key}: possible known vulnerabilities", "status": "warn",
        "severity": severity, "summary": "version match", "recommendation": "Upgrade.",
        "evidence": {"product": key, "version": "1.0", "confidence": "high", "source": "header:server",
                     "cves": cves, "more": more, "catalogue": {"synced_at": None, "stale": False},
                     "recommended_version": "9.9"},
    }


def _report():
    checks = [
        {"id": "security_headers", "title": "Headers", "status": "fail", "severity": "medium",
         "summary": "missing", "evidence": {"x": 1}},
        _vuln("php", "high", [_cve("CVE-2026-0001", epss=0.9), _cve("CVE-2026-0002")]),
        _vuln("apache_httpd", "critical",
              [_cve("CVE-2026-1001", kev=True, epss=0.2, severity="critical"), _cve("CVE-2026-1002"),
               _cve("CVE-2026-1003")], more=4),
        _vuln("nginx", "critical", [_cve("CVE-2026-2001", epss=0.95, severity="critical")]),
        {"id": "software_inventory", "title": "Software inventory", "status": "info", "severity": "info",
         "summary": "Identified 3 product(s)."},
    ]
    by_id = {c["id"]: c for c in checks}
    # verifier.summarize order: severity first, so a critical version match other than the top one leads.
    findings = [by_id[i] for i in ("vuln_nginx", "vuln_apache_httpd", "vuln_php", "security_headers")]
    return {
        "id": "run-vuln-redaction", "created_at": "2026-12-03T10:00:00+00:00",
        "target": "https://example.test", "checks": checks,
        "summary": {"counts": {"total": len(checks), "findings": len(findings)}, "findings": findings,
                    "posture": assess(checks)},
    }


class VulnRedactionTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("v@example.test", "v@example.test", "pw-unused-123")

    def test_free_viewer_sees_top_vuln_only(self):
        view = report_for_viewer(_report(), self.user)
        vulns = [c for c in view["checks"] if c["id"].startswith("vuln_")]
        self.assertEqual(len(vulns), 1)
        top = vulns[0]
        self.assertEqual(top["id"], "vuln_apache_httpd")  # critical and KEV beats critical with higher EPSS
        self.assertEqual([c["cve_id"] for c in top["evidence"]["cves"]], ["CVE-2026-1001"])
        self.assertEqual(top["evidence"]["more"], 6)
        self.assertNotIn("recommendation", top)
        self.assertNotIn("recommended_version", top["evidence"])
        self.assertTrue(top["locked"])
        self.assertEqual(view["summary"]["posture"]["possible_vulns"], {"products": 3, "cves": 10, "kev": 1})
        self.assertEqual(view["access"]["locked_checks"], len(_report()["checks"]) - len(view["checks"]))
        self.assertEqual(view["summary"]["possible_vulns"], {"products": 3, "cves": 10, "kev": 1})
        # The preview finding may only name the previewed top product, never a second one.
        finding_vulns = {f["id"] for f in view["summary"]["findings"] if f["id"].startswith("vuln_")}
        self.assertLessEqual(finding_vulns, {"vuln_apache_httpd"})
        self.assertEqual([f["id"] for f in view["summary"]["findings"]], ["vuln_apache_httpd"])

    def test_non_numeric_epss_does_not_break_free_view(self):
        report = _report()
        report["checks"][1]["evidence"]["cves"][0]["epss"] = "n/a"
        report["checks"][2]["evidence"]["more"] = "lots"
        view = report_for_viewer(report, self.user)
        self.assertEqual(len([c for c in view["checks"] if c["id"].startswith("vuln_")]), 1)

    def test_anonymous_stored_preview_keeps_full_counts(self):
        stored = report_for_viewer(_report(), None)  # what the anonymous free scan saves
        self.assertEqual(posture_for_report(stored)["possible_vulns"], {"products": 3, "cves": 10, "kev": 1})
        again = report_for_viewer(stored, None)
        self.assertEqual(again["summary"]["possible_vulns"], {"products": 3, "cves": 10, "kev": 1})

    def test_anonymous_scan_round_trip_through_run_detail(self):
        run = save_run(report_for_viewer(_report(), None))
        response = self.client.get(reverse("run-detail", args=[run.id]))
        self.assertEqual(response.status_code, 200, response.content[:300])
        body = response.json()
        self.assertEqual(body["summary"]["posture"]["possible_vulns"], {"products": 3, "cves": 10, "kev": 1})
        self.assertEqual([c["id"] for c in body["checks"] if c["id"].startswith("vuln_")], ["vuln_apache_httpd"])

    def test_free_viewer_preview_follows_existing_rules_for_other_checks(self):
        view = report_for_viewer(_report(), self.user)
        others = [c for c in view["checks"] if not c["id"].startswith("vuln_")]
        self.assertEqual([c["id"] for c in others], ["security_headers", "software_inventory"])
        self.assertNotIn("evidence", others[0])

    def test_anonymous_viewer_gets_same_preview(self):
        view = report_for_viewer(_report(), None)
        self.assertEqual([c["id"] for c in view["checks"] if c["id"].startswith("vuln_")], ["vuln_apache_httpd"])

    def test_paid_viewer_sees_all(self):
        subscribe(self.user)
        view = report_for_viewer(_report(), self.user)
        vulns = [c for c in view["checks"] if c["id"].startswith("vuln_")]
        self.assertEqual(len(vulns), 3)
        apache = next(c for c in vulns if c["id"] == "vuln_apache_httpd")
        self.assertEqual(len(apache["evidence"]["cves"]), 3)
        self.assertEqual(apache["evidence"]["more"], 4)
        self.assertEqual(apache["recommendation"], "Upgrade.")
