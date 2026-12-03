"""Catalogue sync: NVD, OSV, KEV and EPSS into Advisory and AffectedRange (no network)."""
import json
import shutil
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase

from scanner.models import Advisory, AffectedRange, CatalogueSync
from scanner.vulns.sync import (
    KEV_URL,
    NVD_URL,
    changed_cves,
    directory_fetch,
    sync_catalogue,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "vulns"

fixture_fetch = directory_fetch(FIXTURES)


class RateLimited(Exception):
    pass


def fixture_fetch_with_nvd_429(url, options):
    if url.startswith(NVD_URL):
        raise RateLimited("429 Client Error: Too Many Requests")
    return fixture_fetch(url, options)


def fixture_fetch_without_kev(url, options):
    if url == KEV_URL:
        return {"vulnerabilities": []}
    return fixture_fetch(url, options)


def failing_fetch(url, options):
    raise RateLimited("offline")


class CatalogueSyncTests(TestCase):
    def test_sync_builds_ranges_and_scores(self):
        sync = sync_catalogue(fetch=fixture_fetch)
        self.assertEqual(sync.status, "ok")
        a = Advisory.objects.get(cve_id="CVE-2021-41773")
        self.assertTrue(a.ranges.filter(product_key="apache_httpd", version_end="2.4.50").exists())
        self.assertTrue(a.known_exploited)
        self.assertNotEqual(a.severity, "unknown")
        self.assertTrue(
            Advisory.objects.get(cve_id="CVE-2020-11022")
            .ranges.filter(product_key="jquery", fixed_version="3.5.0")
            .exists()
        )

    def test_one_source_failing_does_not_stop_the_others(self):
        sync = sync_catalogue(fetch=fixture_fetch_with_nvd_429)
        self.assertEqual(sync.status, "partial")
        self.assertIn("nvd", sync.errors)
        self.assertGreater(sync.counts["kev"], 0)

    def test_rerun_is_idempotent(self):
        sync_catalogue(fetch=fixture_fetch)
        n = AffectedRange.objects.count()
        sync_catalogue(fetch=fixture_fetch)
        self.assertEqual(AffectedRange.objects.count(), n)

    def test_covered_advisories_become_check_ready(self):
        sync_catalogue(fetch=fixture_fetch)
        a = Advisory.objects.get(cve_id="CVE-2021-41773")
        self.assertEqual((a.status, a.check_id), ("check_ready", "known_vulns"))

    def test_changed_cves_reports_new_kev(self):
        sync_catalogue(fetch=fixture_fetch_without_kev)
        second = sync_catalogue(fetch=fixture_fetch)
        self.assertIn("CVE-2021-41773", changed_cves(second))

    # Beyond the brief's five: the mapping details and failure modes.

    def test_sync_row_is_saved_with_counts_and_finish_time(self):
        sync = sync_catalogue(fetch=fixture_fetch)
        row = CatalogueSync.objects.get(pk=sync.pk)
        self.assertEqual(row.status, "ok")
        self.assertIsNotNone(row.finished_at)
        self.assertEqual(row.errors, {})
        self.assertEqual(row.counts, {"nvd": 2, "osv": 2, "kev": 2, "epss": 4})

    def test_all_sources_failing_is_failed(self):
        sync = sync_catalogue(fetch=failing_fetch)
        self.assertEqual(sync.status, "failed")
        self.assertEqual(set(sync.errors), {"nvd", "osv", "kev", "epss"})
        self.assertIn("offline", sync.errors["kev"])

    def test_nvd_exact_versions_become_single_version_ranges(self):
        sync_catalogue(fetch=fixture_fetch, sources=["nvd"])
        ranges = AffectedRange.objects.filter(advisory__cve_id="CVE-2021-42013").order_by("version_start")
        self.assertEqual(
            [(r.version_start, r.start_inclusive, r.version_end, r.end_inclusive) for r in ranges],
            [("2.4.49", True, "2.4.49", True), ("2.4.50", True, "2.4.50", True)],
        )
        # Fedora is not a registry product: no range for it.
        self.assertEqual(
            set(AffectedRange.objects.values_list("product_key", flat=True)), {"apache_httpd"}
        )
        r = AffectedRange.objects.get(advisory__cve_id="CVE-2021-41773")
        self.assertEqual(
            (r.version_start, r.start_inclusive, r.version_end, r.end_inclusive, r.fixed_version, r.source),
            ("2.4.49", True, "2.4.50", False, "2.4.50", "nvd"),
        )

    def test_nvd_leaves_known_exploited_to_kev(self):
        sync_catalogue(fetch=fixture_fetch, sources=["nvd"])
        a = Advisory.objects.get(cve_id="CVE-2021-41773")
        self.assertFalse(a.known_exploited)
        self.assertEqual((a.severity, a.cvss_score), ("high", "7.5"))
        self.assertEqual(a.cwe_ids, ["CWE-22"])

    def test_osv_events_map_to_ranges(self):
        sync_catalogue(fetch=fixture_fetch, sources=["osv"])
        a = Advisory.objects.get(cve_id="CVE-2015-9251")
        self.assertEqual(a.severity, "medium")
        self.assertEqual(
            sorted((r.version_start, r.version_end, r.end_inclusive, r.fixed_version) for r in a.ranges.all()),
            [("", "1.12.3", False, "1.12.3"), ("1.12.3", "2.2.4", True, "")],
        )
        r = AffectedRange.objects.get(advisory__cve_id="CVE-2020-11022")
        self.assertEqual((r.version_start, r.version_end, r.source), ("1.2.0", "3.5.0", "osv"))

    def test_over_long_versions_are_skipped_not_fatal(self):
        long_version = "1." + "9" * 80
        page = {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2099-7777",
                        "descriptions": [{"lang": "en", "value": "Example."}],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                                "versionEndExcluding": long_version,
                                            },
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                                "versionEndExcluding": "1.25.4",
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                }
            ],
        }

        def fetch(url, options):
            if url == NVD_URL and options["params"]["virtualMatchString"] == "cpe:2.3:*:nginx:nginx":
                return page
            return fixture_fetch(url, options)

        sync = sync_catalogue(fetch=fetch, sources=["nvd"])
        self.assertEqual(sync.status, "ok")
        self.assertEqual(
            list(AffectedRange.objects.filter(advisory__cve_id="CVE-2099-7777").values_list("version_end", flat=True)),
            ["1.25.4"],
        )

    def test_nvd_pages_by_start_index_and_passes_since(self):
        calls = []

        def fetch(url, options):
            calls.append((url, dict(options.get("params") or {})))
            if url == NVD_URL and options["params"]["virtualMatchString"] == "cpe:2.3:*:apache:http_server":
                data = json.loads((FIXTURES / "nvd_apache.json").read_text())
                start = options["params"]["startIndex"]
                return {"totalResults": 2, "startIndex": start, "vulnerabilities": data["vulnerabilities"][start : start + 1]}
            return {"totalResults": 0, "vulnerabilities": []}

        from django.utils import timezone

        since = timezone.now() - timezone.timedelta(days=2)
        sync = sync_catalogue(fetch=fetch, sources=["nvd"], since=since)
        self.assertEqual(sync.counts["nvd"], 2)
        apache = [p for u, p in calls if p.get("virtualMatchString") == "cpe:2.3:*:apache:http_server"]
        self.assertEqual([p["startIndex"] for p in apache], [0, 1])
        self.assertIn("lastModStartDate", apache[0])
        self.assertIn("lastModEndDate", apache[0])

    def test_changed_cves_reports_epss_crossing_half(self):
        Advisory.objects.create(cve_id="CVE-2021-41773", title="x", epss_score="0.1")
        Advisory.objects.create(cve_id="CVE-2021-42013", title="y", epss_score="0.9")
        sync = sync_catalogue(fetch=fixture_fetch, sources=["epss"])
        self.assertEqual(changed_cves(sync), {"CVE-2021-41773"})

    def test_reviewed_advisories_keep_their_status(self):
        Advisory.objects.create(cve_id="CVE-2021-41773", title="x", status="reviewed")
        sync_catalogue(fetch=fixture_fetch)
        self.assertEqual(Advisory.objects.get(cve_id="CVE-2021-41773").status, "reviewed")

    def test_live_fetch_waits_between_nvd_requests_without_key(self):
        with patch("scanner.vulns.nvd_source.time.sleep") as sleep:
            sync_catalogue(fetch=fixture_fetch, sources=["nvd"])
        sleep.assert_not_called()  # injected fetch: no rate-limit delay
        with patch("scanner.vulns.nvd_source.time.sleep") as sleep, patch.dict("os.environ", {"VV_NVD_API_KEY": ""}):
            sync_catalogue(fetch=fixture_fetch, sources=["nvd"], request_delay=6.0)
        sleep.assert_called_with(6.0)


class SyncCommandTests(TestCase):
    def test_command_reads_input_dir_and_limits_sources(self):
        with TemporaryDirectory() as tmp:
            for name in ("kev.json", "epss.csv"):
                shutil.copy(FIXTURES / name, Path(tmp) / name)
            out = StringIO()
            call_command("sync_vulnerability_catalogue", "--input-dir", tmp, "--source", "kev", "--source", "epss", stdout=out)
        sync = CatalogueSync.objects.get()
        self.assertEqual(sync.status, "ok")
        self.assertEqual(sync.counts, {"kev": 2, "epss": 2})
        self.assertTrue(Advisory.objects.get(cve_id="CVE-2021-42013").known_exploited)
        self.assertIn("ok", out.getvalue())

    def test_command_is_incremental_unless_full(self):
        from django.utils import timezone

        with patch("scanner.management.commands.sync_vulnerability_catalogue.sync_catalogue") as run:
            run.return_value = CatalogueSync(status="ok", counts={}, errors={})
            call_command("sync_vulnerability_catalogue", stdout=StringIO())
            self.assertIsNone(run.call_args.kwargs["since"])  # nothing synced yet

            nvd_failed = CatalogueSync.objects.create(
                status="partial", finished_at=timezone.now(), errors={"nvd": "429"}
            )
            call_command("sync_vulnerability_catalogue", stdout=StringIO())
            self.assertIsNone(run.call_args.kwargs["since"])  # NVD never succeeded

            good = CatalogueSync.objects.create(
                status="ok", started_at=nvd_failed.started_at - timezone.timedelta(hours=1),
                finished_at=timezone.now(), errors={}, counts={"nvd": 3},
            )
            call_command("sync_vulnerability_catalogue", stdout=StringIO())
            self.assertEqual(run.call_args.kwargs["since"], good.started_at)

            call_command("sync_vulnerability_catalogue", "--full", stdout=StringIO())
            self.assertIsNone(run.call_args.kwargs["since"])
