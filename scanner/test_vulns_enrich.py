"""NVD enrichment: CVSS and metadata for advisories other sources left unscored (no network)."""
import json
import shutil
from datetime import datetime, timedelta, timezone as dt_timezone
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import requests
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from scanner.models import Advisory, AffectedRange, CatalogueSync
from scanner.vulns.store import BREAKER_MESSAGE
from scanner.vulns.sync import NVD_URL, SOURCES, sync_catalogue

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "vulns"


def nvd_item(cve_id, *, score=8.8, severity="HIGH", cpe="cpe:2.3:a:examplecorp:gateway:*:*:*:*:*:*:*:*", **cpe_bounds):
    match = {"vulnerable": True, "criteria": cpe, **cpe_bounds}
    metrics = (
        {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
                        "baseScore": score,
                        "baseSeverity": severity,
                    },
                }
            ]
        }
        if score is not None
        else {}
    )
    return {
        "cve": {
            "id": cve_id,
            "published": "2024-03-01T10:00:00.000",
            "lastModified": "2024-06-01T10:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "A command injection flaw lets a remote attacker run commands."}],
            "metrics": metrics,
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
            "configurations": [{"nodes": [{"cpeMatch": [match]}]}],
            "references": [{"url": f"https://vendor.example/advisories/{cve_id}", "source": "vendor"}],
        }
    }


class FakeNvd:
    """Answers NVD ``cveId`` queries from a dict; records each asked id."""

    def __init__(self, records=None, *, missing=(), not_found=(), failing=()):
        self.records = dict(records or {})
        self.missing = set(missing)
        self.not_found = set(not_found)
        self.failing = set(failing)
        self.asked: list[str] = []
        self.headers: list[dict] = []

    def __call__(self, url, options):
        if url != NVD_URL:
            raise AssertionError(f"unexpected fetch {url}")
        cve_id = (options.get("params") or {})["cveId"]
        self.asked.append(cve_id)
        self.headers.append(dict(options.get("headers") or {}))
        if cve_id in self.failing:
            raise requests.ConnectionError("connection reset")
        if cve_id in self.not_found:
            response = requests.Response()
            response.status_code = 404
            raise requests.HTTPError("404 Client Error: Not Found", response=response)
        if cve_id in self.missing or cve_id not in self.records:
            return {"totalResults": 0, "vulnerabilities": []}
        return {"totalResults": 1, "vulnerabilities": [self.records[cve_id]]}


def kev_advisory(cve_id, *, published=None, kev=True, **extra):
    return Advisory.objects.create(
        cve_id=cve_id,
        title=extra.pop("title", "Example Corp Gateway command injection"),
        description=extra.pop("description", ""),
        known_exploited=kev,
        severity=extra.pop("severity", "unknown"),
        source="cisa-kev",
        published=published or timezone.now() - timedelta(days=30),
        references=[{"url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "source": "cisa-kev"}],
        **extra,
    )


def enrich(fetch, **kwargs):
    return sync_catalogue(fetch=fetch, sources=["nvd_enrich"], **kwargs)


class NvdEnrichTests(TestCase):
    def test_runs_after_kev_and_before_epss(self):
        self.assertLess(SOURCES.index("kev"), SOURCES.index("nvd_enrich"))
        self.assertLess(SOURCES.index("nvd_enrich"), SOURCES.index("epss"))

    def test_unknown_kev_advisory_is_scored_from_nvd(self):
        kev_advisory("CVE-2099-1111")
        fetch = FakeNvd({"CVE-2099-1111": nvd_item("CVE-2099-1111")})
        sync = enrich(fetch)
        self.assertEqual(sync.status, "ok", sync.errors)
        self.assertEqual(sync.counts["nvd_enrich"], 1)
        self.assertEqual(fetch.asked, ["CVE-2099-1111"])
        a = Advisory.objects.get(cve_id="CVE-2099-1111")
        self.assertEqual((a.severity, a.cvss_score), ("high", "8.8"))
        self.assertTrue(a.cvss_vector.startswith("CVSS:3.1/"))
        self.assertEqual(a.cwe_ids, ["CWE-78"])
        self.assertEqual(a.title, "Example Corp Gateway command injection")  # KEV title kept
        self.assertIn("command injection flaw", a.description)  # was empty: filled
        self.assertEqual(a.published, datetime(2024, 3, 1, 10, tzinfo=dt_timezone.utc))
        urls = [r["url"] for r in a.references]
        self.assertIn("https://vendor.example/advisories/CVE-2099-1111", urls)
        self.assertIn("https://www.cisa.gov/known-exploited-vulnerabilities-catalog", urls)
        self.assertTrue(a.known_exploited)
        self.assertEqual(a.source, "cisa-kev")
        # Not a registry product: metadata only, no version ranges.
        self.assertFalse(AffectedRange.objects.exists())

    def test_existing_description_and_title_are_kept(self):
        kev_advisory("CVE-2099-1112", description="CISA's short description.")
        enrich(FakeNvd({"CVE-2099-1112": nvd_item("CVE-2099-1112")}))
        self.assertEqual(Advisory.objects.get(cve_id="CVE-2099-1112").description, "CISA's short description.")

    def test_registry_cpe_gets_version_ranges(self):
        kev_advisory("CVE-2099-1113")
        item = nvd_item(
            "CVE-2099-1113",
            cpe="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
            versionStartIncluding="2.4.0",
            versionEndExcluding="2.4.60",
        )
        enrich(FakeNvd({"CVE-2099-1113": item}))
        r = AffectedRange.objects.get(advisory__cve_id="CVE-2099-1113")
        self.assertEqual((r.product_key, r.version_start, r.fixed_version, r.source), ("apache_httpd", "2.4.0", "2.4.60", "nvd"))

    def test_scored_advisories_are_not_fetched(self):
        kev_advisory("CVE-2099-1114", severity="critical", cvss_score="9.8")
        fetch = FakeNvd()
        sync = enrich(fetch)
        self.assertEqual(fetch.asked, [])
        self.assertEqual(sync.counts["nvd_enrich"], 0)

    def test_cve_nvd_does_not_know_is_skipped_and_not_refetched(self):
        kev_advisory("CVE-2099-2001")  # empty answer
        kev_advisory("CVE-2099-2002")  # HTTP 404
        fetch = FakeNvd(missing={"CVE-2099-2001"}, not_found={"CVE-2099-2002"})
        first = enrich(fetch)
        self.assertEqual(first.status, "ok", first.errors)  # unknown to NVD is not an error
        self.assertEqual(first.counts["nvd_enrich"], 0)
        self.assertEqual(sorted(fetch.asked), ["CVE-2099-2001", "CVE-2099-2002"])
        self.assertEqual(Advisory.objects.get(cve_id="CVE-2099-2001").severity, "unknown")
        self.assertTrue(Advisory.objects.get(cve_id="CVE-2099-2001").raw["nvd_enrich"]["missing"])

        fetch.asked.clear()
        enrich(fetch)
        self.assertEqual(fetch.asked, [])  # not asked again the next day

        later = timezone.now() + timedelta(days=8)
        with patch("scanner.vulns.nvd_enrich.timezone.now", return_value=later):
            enrich(fetch)
        self.assertEqual(sorted(fetch.asked), ["CVE-2099-2001", "CVE-2099-2002"])  # weekly retry

    def test_found_but_unscored_is_not_refetched_the_same_day(self):
        kev_advisory("CVE-2099-2003")
        fetch = FakeNvd({"CVE-2099-2003": nvd_item("CVE-2099-2003", score=None)})
        enrich(fetch)
        a = Advisory.objects.get(cve_id="CVE-2099-2003")
        self.assertEqual(a.severity, "unknown")
        self.assertEqual(a.cwe_ids, ["CWE-78"])  # metadata still applied
        fetch.asked.clear()
        enrich(fetch)
        self.assertEqual(fetch.asked, [])

    def test_cap_is_respected_kev_first_then_newest(self):
        now = timezone.now()
        kev_advisory("CVE-2099-3001", kev=False, published=now - timedelta(days=1))
        kev_advisory("CVE-2099-3002", kev=False, published=now - timedelta(days=2))
        kev_advisory("CVE-2099-3003", kev=True, published=now - timedelta(days=300))
        kev_advisory("CVE-2099-3004", kev=True, published=now - timedelta(days=100))
        fetch = FakeNvd()
        with patch("scanner.vulns.nvd_enrich.NVD_ENRICH_LIMIT", 3):
            enrich(fetch)
        self.assertEqual(fetch.asked, ["CVE-2099-3004", "CVE-2099-3003", "CVE-2099-3001"])
        fetch.asked.clear()
        with patch("scanner.vulns.nvd_enrich.NVD_ENRICH_LIMIT", 3):
            enrich(fetch)
        self.assertEqual(fetch.asked, ["CVE-2099-3002"])  # converges over runs

    def test_default_caps_and_api_key_header(self):
        from scanner.vulns import nvd_enrich

        self.assertEqual(nvd_enrich.NVD_ENRICH_LIMIT, 200)
        with patch.dict("os.environ", {"VV_NVD_API_KEY": ""}):
            self.assertEqual(nvd_enrich.enrich_limit(), 200)
        with patch.dict("os.environ", {"VV_NVD_API_KEY": "test-key"}):
            self.assertEqual(nvd_enrich.enrich_limit(), 2000)
            kev_advisory("CVE-2099-3005")
            fetch = FakeNvd()
            enrich(fetch)
        self.assertEqual(fetch.headers, [{"apiKey": "test-key"}])

    def test_waits_between_requests_without_key(self):
        kev_advisory("CVE-2099-3006")
        kev_advisory("CVE-2099-3007")
        with patch("scanner.vulns.nvd_enrich.time.sleep") as sleep, patch.dict("os.environ", {"VV_NVD_API_KEY": ""}):
            enrich(FakeNvd(), request_delay=6.0)
        sleep.assert_called_once_with(6.0)

    def test_one_failing_cve_is_counted_not_fatal(self):
        kev_advisory("CVE-2099-4001", published=timezone.now() - timedelta(days=1))
        kev_advisory("CVE-2099-4002", published=timezone.now() - timedelta(days=2))
        fetch = FakeNvd({"CVE-2099-4002": nvd_item("CVE-2099-4002")}, failing={"CVE-2099-4001"})
        sync = enrich(fetch)
        self.assertEqual(sync.counts["nvd_enrich"], 1)
        self.assertIn("CVE-2099-4001", sync.errors["nvd_enrich"])
        self.assertEqual(Advisory.objects.get(cve_id="CVE-2099-4002").severity, "high")
        # A transient failure is retried on the next run.
        fetch.failing.clear()
        fetch.asked.clear()
        enrich(fetch)
        self.assertEqual(fetch.asked, ["CVE-2099-4001"])

    def test_enrich_failure_does_not_stop_other_sources(self):
        kev_advisory("CVE-2099-4003")

        def fetch(url, options):
            if url == NVD_URL:
                raise requests.ConnectionError("down")
            from scanner.vulns.sync import directory_fetch

            return directory_fetch(FIXTURES)(url, options)

        sync = sync_catalogue(fetch=fetch, sources=["kev", "nvd_enrich", "epss"])
        self.assertEqual(sync.status, "partial")
        self.assertIn("nvd_enrich", sync.errors)
        self.assertEqual(sync.counts["kev"], 2)
        self.assertGreater(sync.counts["epss"], 0)

    def test_breaker_stops_after_ten_consecutive_failures(self):
        ids = [f"CVE-2099-5{i:03d}" for i in range(15)]
        for cve_id in ids:
            kev_advisory(cve_id)
        fetch = FakeNvd(failing=set(ids))
        sync = enrich(fetch)
        self.assertEqual(len(fetch.asked), 10)
        self.assertTrue(sync.errors["nvd_enrich"].startswith(BREAKER_MESSAGE))
        self.assertEqual(sync.status, "failed")


class NvdEnrichCommandTests(TestCase):
    def test_command_source_nvd_enrich_reads_saved_nvd_records(self):
        Advisory.objects.create(cve_id="CVE-2021-41773", title="Apache HTTP Server path traversal", known_exploited=True)
        with TemporaryDirectory() as tmp:
            shutil.copy(FIXTURES / "nvd_apache.json", Path(tmp) / "nvd_apache.json")
            out = StringIO()
            call_command("sync_vulnerability_catalogue", "--input-dir", tmp, "--source", "nvd_enrich", stdout=out)
        sync = CatalogueSync.objects.get()
        self.assertEqual(sync.status, "ok", sync.errors)
        self.assertEqual(sync.counts, {"nvd_enrich": 1})
        a = Advisory.objects.get(cve_id="CVE-2021-41773")
        self.assertEqual((a.severity, a.cvss_score), ("high", "7.5"))
        self.assertIn("nvd_enrich 1", out.getvalue())
