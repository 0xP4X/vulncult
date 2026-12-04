"""Advisory coverage stats are computed from the data, not from sync-time labels."""
from __future__ import annotations

from django.test import TestCase

from scanner.models import AffectedRange, Advisory


def adv(cve_id, *, kev=False, status="imported"):
    return Advisory.objects.create(cve_id=cve_id, title=cve_id, known_exploited=kev, status=status)


def with_range(advisory, product="apache_httpd"):
    AffectedRange.objects.create(advisory=advisory, product_key=product, version_end="2.4.51", source="nvd")


class AdvisoryCoverageStatsTests(TestCase):
    def stats(self):
        return self.client.get("/api/advisories?limit=1").json()["stats"]

    def test_version_detectable_counts_advisories_with_ranges_once(self):
        a = adv("CVE-2021-41773", kev=True)
        with_range(a)
        with_range(a, "openresty")
        with_range(adv("CVE-2021-40438"))
        adv("CVE-2099-0001")  # no ranges, no check
        s = self.stats()
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["version_detectable"], 2)
        self.assertEqual(s["kev_detectable"], 1)

    def test_proof_checks_come_from_the_exploit_templates(self):
        adv("CVE-2021-44228", kev=True)  # Log4Shell has a shipped template
        adv("CVE-2099-0002")
        s = self.stats()
        self.assertEqual(s["proof_checks"], 1)
        self.assertEqual(s["kev_detectable"], 1)  # provable counts as detectable

    def test_lab_verified_and_compat_keys(self):
        adv("CVE-2021-44228", status="lab_verified")
        s = self.stats()
        self.assertEqual(s["lab_verified"], 1)
        for key in ("known_exploited", "with_checks", "check_ready", "severity_counts"):
            self.assertIn(key, s)
        self.assertEqual(s["with_checks"], 1)  # detectable by version or by proof
