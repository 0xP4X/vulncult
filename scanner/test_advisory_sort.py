"""Advisory list sorting: newest, CVSS, EPSS, severity, known-exploited."""
from __future__ import annotations

from datetime import datetime, timezone as dt_timezone

from django.test import TestCase

from scanner.models import Advisory


def adv(cve_id, *, severity="unknown", cvss="", epss="", kev=False, published=1):
    return Advisory.objects.create(
        cve_id=cve_id,
        title=cve_id,
        severity=severity,
        cvss_score=cvss,
        epss_score=epss,
        known_exploited=kev,
        published=datetime(2026, 1, published, tzinfo=dt_timezone.utc),
    )


class AdvisorySortTests(TestCase):
    def setUp(self):
        adv("CVE-A", severity="unknown", kev=True, published=9)          # newest, unscored, exploited
        adv("CVE-B", severity="critical", cvss="9.8", epss="0.20", published=2)
        adv("CVE-C", severity="high", cvss="7.5", epss="0.97", kev=True, published=3)
        adv("CVE-D", severity="medium", cvss="10.0", epss="", published=4)  # odd: medium with 10.0
        adv("CVE-E", severity="low", cvss="3.1", epss="0.01", published=5)
        adv("CVE-F", severity="unknown", cvss="N/A", epss="n/a", published=1)  # junk text never breaks sorting

    def ids(self, sort=None):
        url = "/api/advisories" + (f"?sort={sort}" if sort else "")
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, response.content)
        return [r["cve_id"] for r in response.json()["results"]]

    def test_default_is_newest_first(self):
        self.assertEqual(self.ids(), ["CVE-A", "CVE-E", "CVE-D", "CVE-C", "CVE-B", "CVE-F"])

    def test_cvss_highest_first_unscored_last(self):
        self.assertEqual(self.ids("cvss")[:4], ["CVE-D", "CVE-B", "CVE-C", "CVE-E"])

    def test_epss_highest_first_empty_last(self):
        self.assertEqual(self.ids("epss")[:3], ["CVE-C", "CVE-B", "CVE-E"])
        self.assertEqual(set(self.ids("epss")[3:]), {"CVE-A", "CVE-D", "CVE-F"})

    def test_severity_critical_first_unknown_last(self):
        self.assertEqual(self.ids("severity")[:4], ["CVE-B", "CVE-C", "CVE-D", "CVE-E"])

    def test_exploited_first_then_by_score(self):
        self.assertEqual(self.ids("exploited")[:2], ["CVE-C", "CVE-A"])

    def test_oldest(self):
        self.assertEqual(self.ids("oldest")[0], "CVE-F")

    def test_unknown_sort_rejected(self):
        self.assertEqual(self.client.get("/api/advisories?sort=bogus").status_code, 400)

    def test_sort_combines_with_filters(self):
        response = self.client.get("/api/advisories?sort=cvss&known_exploited=true")
        self.assertEqual([r["cve_id"] for r in response.json()["results"]], ["CVE-C", "CVE-A"])
