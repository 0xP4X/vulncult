"""PDF report: possible known vulnerabilities table."""
import io

from django.test import SimpleTestCase
from pypdf import PdfReader

from scanner.report_pdf import build_report_html, render_report_pdf


def _vuln_check():
    return {
        "id": "vuln_apache_httpd",
        "title": "Apache HTTP Server 2.4.49: possible known vulnerabilities",
        "status": "warn",
        "severity": "critical",
        "summary": "Apache HTTP Server 2.4.49 matches 2 known CVE(s).",
        "module": "known_vulns",
        "module_name": "Known vulnerabilities",
        "confidence": "high",
        "evidence": {
            "product": "apache_httpd",
            "product_name": "Apache HTTP Server",
            "version": "2.4.49",
            "source": "header:Server",
            "confidence": "high",
            "catalogue": {"synced_at": "2026-12-03T00:00:00+00:00", "stale": False},
            "cves": [
                {"cve_id": "CVE-2021-41773", "title": "Path traversal", "cvss": 7.5, "severity": "high",
                 "kev": True, "epss": 0.94, "fixed_version": "2.4.50"},
                {"cve_id": "CVE-2021-42013", "title": "Path traversal fix bypass", "cvss": 9.8,
                 "severity": "critical", "kev": True, "epss": 0.97, "fixed_version": "2.4.51"},
            ],
            "more": 0,
            "kev_count": 2,
            "recommended_version": "2.4.51",
        },
    }


def _report():
    return {
        "id": "run-1",
        "target": "https://example.test/",
        "profile": "standard",
        "created_at": "2026-12-03T10:00:00+00:00",
        "modules": ["known_vulns"],
        "checks": [_vuln_check()],
        "summary": {},
    }


class ReportPdfVulnTests(SimpleTestCase):
    def test_pdf_lists_possible_vulnerabilities(self):
        reader = PdfReader(io.BytesIO(render_report_pdf(_report())))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        for needle in ("Possible known vulnerabilities", "CVE-2021-41773", "KEV"):
            self.assertIn(needle, text)

    def test_section_says_version_based_and_absent_without_matches(self):
        html_text = build_report_html(_report())
        self.assertIn("version-based, not proven", html_text)
        empty = _report()
        empty["checks"] = []
        self.assertNotIn("Possible known vulnerabilities", build_report_html(empty))

    def test_unscored_cve_reads_not_scored_yet(self):
        report = _report()
        cves = report["checks"][0]["evidence"]["cves"]
        cves.append({"cve_id": "CVE-2099-0001", "title": "Unscored", "cvss": None, "severity": "unknown",
                     "kev": False, "epss": None, "fixed_version": ""})
        cves.append({"cve_id": "CVE-2099-0002", "title": "Blank", "cvss": None, "severity": "",
                     "kev": False, "epss": None, "fixed_version": ""})
        html_text = build_report_html(report)
        self.assertEqual(html_text.count("Not scored yet"), 2)
        self.assertNotIn(">Unknown<", html_text)
        self.assertNotIn("Unscored<", html_text.replace("<td>Unscored</td>", ""))
