"""Catalogue sync: NVD, OSV, KEV and EPSS into Advisory and AffectedRange (no network)."""
import json
import shutil
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import requests

from django.core.management import call_command
from django.test import TestCase

from scanner.models import Advisory, AffectedRange, CatalogueSync
from scanner.vulns.sync import (
    KEV_URL,
    NVD_URL,
    OSV_URL,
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
        self.assertEqual(row.counts, {"nvd": 2, "nvd_unbounded_skipped": 0, "osv": 2, "kev": 2, "nvd_enrich": 0, "epss": 4})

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


def without(fetch, *, drop_cves=(), replace=None):
    """Wrap a fetch: drop these CVEs from NVD/OSV answers, or replace NVD records by id."""
    replace = replace or {}

    def wrapped(url, options):
        data = fetch(url, options)
        if url == NVD_URL:
            items = [replace.get(i["cve"]["id"], i) for i in data["vulnerabilities"] if i["cve"]["id"] not in drop_cves]
            return {**data, "totalResults": len(items), "vulnerabilities": items}
        if url == OSV_URL:
            return {"vulns": [v for v in data["vulns"] if not set(v.get("aliases") or []) & set(drop_cves)]}
        return data

    return wrapped


def nvd_record(cve_id):
    data = json.loads((FIXTURES / "nvd_apache.json").read_text())
    return next(item for item in data["vulnerabilities"] if item["cve"]["id"] == cve_id)


class StaleRangeTests(TestCase):
    """Ranges no longer published upstream are removed (fix round 1)."""

    def test_full_nvd_sync_drops_ranges_of_cves_no_longer_returned(self):
        sync_catalogue(fetch=fixture_fetch)
        narrowed = nvd_record("CVE-2021-42013")
        narrowed["cve"]["configurations"][0]["nodes"][0]["cpeMatch"].pop()  # 2.4.50 no longer listed
        sync_catalogue(fetch=without(fixture_fetch, drop_cves={"CVE-2021-41773"}, replace={"CVE-2021-42013": narrowed}))
        dropped = Advisory.objects.get(cve_id="CVE-2021-41773")
        self.assertFalse(dropped.ranges.exists())
        self.assertEqual((dropped.status, dropped.check_id), ("imported", ""))
        self.assertTrue(dropped.known_exploited)  # KEV data is untouched
        self.assertEqual(
            list(AffectedRange.objects.filter(advisory__cve_id="CVE-2021-42013").values_list("version_end", flat=True)),
            ["2.4.49"],
        )

    def test_incremental_sync_keeps_unreturned_cves_but_drops_rejected(self):
        from django.utils import timezone

        sync_catalogue(fetch=fixture_fetch)
        rejected = nvd_record("CVE-2021-41773")
        rejected["cve"]["vulnStatus"] = "Rejected"
        since = timezone.now() - timezone.timedelta(days=1)
        fetch = without(fixture_fetch, drop_cves={"CVE-2021-42013"}, replace={"CVE-2021-41773": rejected})
        sync_catalogue(fetch=fetch, since=since, sources=["nvd"])
        self.assertFalse(AffectedRange.objects.filter(advisory__cve_id="CVE-2021-41773").exists())
        self.assertEqual(Advisory.objects.get(cve_id="CVE-2021-41773").status, "imported")
        # Not returned by an incremental query only means "not modified": keep it.
        self.assertEqual(AffectedRange.objects.filter(advisory__cve_id="CVE-2021-42013").count(), 2)

    def test_osv_advisory_that_disappears_loses_its_osv_ranges(self):
        sync_catalogue(fetch=fixture_fetch, sources=["osv"])
        sync_catalogue(fetch=without(fixture_fetch, drop_cves={"CVE-2020-11022"}), sources=["osv"])
        a = Advisory.objects.get(cve_id="CVE-2020-11022")
        self.assertFalse(a.ranges.exists())
        self.assertEqual(a.status, "imported")
        self.assertTrue(AffectedRange.objects.filter(advisory__cve_id="CVE-2015-9251").exists())

    def test_withdrawn_osv_records_are_skipped_and_their_ranges_removed(self):
        sync_catalogue(fetch=fixture_fetch, sources=["osv"])

        def withdrawn(url, options):
            data = fixture_fetch(url, options)
            if url == OSV_URL:
                data = {"vulns": [
                    {**v, "withdrawn": "2025-06-01T00:00:00Z"} if v["id"] == "GHSA-gxr4-xjj5-5px2" else v
                    for v in data["vulns"]
                ]}
            return data

        sync = sync_catalogue(fetch=withdrawn, sources=["osv"])
        self.assertEqual(sync.counts["osv"], 1)
        self.assertFalse(AffectedRange.objects.filter(advisory__cve_id="CVE-2020-11022").exists())

    def test_cpes_without_version_information_are_skipped_and_counted(self):
        sync = sync_catalogue(fetch=directory_fetch(FIXTURES / "unbounded"), sources=["nvd"])
        self.assertEqual(sync.status, "ok")
        self.assertEqual(sync.counts["nvd_unbounded_skipped"], 2)
        self.assertEqual(
            [(r.version_start, r.version_end) for r in AffectedRange.objects.filter(advisory__cve_id="CVE-2099-0101")],
            [("", "1.25.4")],
        )
        a = Advisory.objects.get(cve_id="CVE-2099-0102")
        self.assertFalse(a.ranges.exists())
        self.assertEqual(a.status, "imported")
        self.assertFalse(AffectedRange.objects.filter(version_start="", version_end="").exists())

    def test_one_bad_nvd_record_is_counted_not_fatal(self):
        from scanner.vulns import nvd_source

        real = nvd_source._store_nvd

        def flaky(item, result):
            if item["cve"]["id"] == "CVE-2021-41773":
                raise ValueError("bad record")
            return real(item, result)

        with patch("scanner.vulns.nvd_source._store_nvd", side_effect=flaky):
            sync = sync_catalogue(fetch=fixture_fetch, sources=["nvd", "kev"])
        self.assertEqual(sync.status, "partial")
        self.assertIn("1 CVE(s) failed", sync.errors["nvd"])
        self.assertIn("CVE-2021-41773: ValueError: bad record", sync.errors["nvd"])
        self.assertEqual(sync.counts["nvd"], 1)
        self.assertEqual(AffectedRange.objects.filter(advisory__cve_id="CVE-2021-42013").count(), 2)


class TruncatedFeedTests(TestCase):
    """An incomplete or empty feed never prunes real coverage (fix round 2)."""

    def test_truncated_nvd_pagination_prunes_nothing(self):
        sync_catalogue(fetch=fixture_fetch)
        before = AffectedRange.objects.filter(source="nvd").count()
        first = nvd_record("CVE-2021-41773")

        def truncated(url, options):
            if url == NVD_URL and options["params"]["virtualMatchString"] == "cpe:2.3:*:apache:http_server":
                start = options["params"]["startIndex"]
                return {"totalResults": 3, "startIndex": start, "vulnerabilities": [first] if start == 0 else []}
            return fixture_fetch(url, options)

        sync = sync_catalogue(fetch=truncated)
        self.assertEqual(sync.status, "partial")
        self.assertIn("TruncatedFeed", sync.errors["nvd"])
        self.assertIn("empty page at 1 of 3", sync.errors["nvd"])
        self.assertEqual(AffectedRange.objects.filter(source="nvd").count(), before)
        self.assertEqual(Advisory.objects.get(cve_id="CVE-2021-42013").status, "check_ready")

    def _hold_osv_jquery_ranges(self, n):
        for i in range(n):
            a = Advisory.objects.create(cve_id=f"CVE-2099-10{i:02d}", title="held")
            AffectedRange.objects.create(advisory=a, product_key="jquery", version_end=f"1.{i}", source="osv")

    @staticmethod
    def _empty_jquery(url, options):
        if url == OSV_URL and options["json"]["package"]["name"] == "jquery":
            return {"vulns": []}
        return fixture_fetch(url, options)

    def test_empty_osv_answer_for_a_product_with_many_ranges_prunes_nothing(self):
        self._hold_osv_jquery_ranges(6)
        sync = sync_catalogue(fetch=self._empty_jquery, sources=["osv", "kev"])
        self.assertEqual(sync.status, "partial")
        self.assertIn("refusing to prune jquery: feed returned nothing", sync.errors["osv"])
        self.assertEqual(AffectedRange.objects.filter(product_key="jquery").count(), 6)

    def test_empty_nvd_answer_for_a_product_with_many_ranges_prunes_nothing(self):
        for i in range(6):
            a = Advisory.objects.create(cve_id=f"CVE-2099-20{i:02d}", title="held")
            AffectedRange.objects.create(advisory=a, product_key="nginx", version_end=f"1.{i}", source="nvd")
        sync = sync_catalogue(fetch=fixture_fetch, sources=["nvd", "kev"])
        self.assertEqual(sync.status, "partial")
        self.assertIn("refusing to prune nginx: feed returned nothing", sync.errors["nvd"])
        self.assertEqual(AffectedRange.objects.filter(product_key="nginx").count(), 6)

    def test_legitimately_empty_answer_with_few_ranges_still_prunes(self):
        self._hold_osv_jquery_ranges(5)
        sync = sync_catalogue(fetch=self._empty_jquery, sources=["osv"])
        self.assertEqual(sync.status, "ok")
        self.assertFalse(AffectedRange.objects.filter(product_key="jquery").exists())

    def test_missing_input_files_raise_and_are_recorded(self):
        with TemporaryDirectory() as tmp:
            fetch = directory_fetch(tmp)
            with self.assertRaises(FileNotFoundError):
                fetch(KEV_URL, {})
            sync = sync_catalogue(fetch=fetch)
        self.assertEqual(sync.status, "failed")
        self.assertEqual(set(sync.errors), {"nvd", "osv", "kev", "epss"})
        self.assertTrue(all("FileNotFoundError" in message for message in sync.errors.values()))


unbounded_fetch = directory_fetch(FIXTURES / "unbounded")


class ProductIsolationTests(TestCase):
    """A product whose queries fail never blocks the products after it (fix round 3)."""

    def _nvd_with_failing_apache(self, failure):
        def fetch(url, options):
            if url == NVD_URL:
                pair = options["params"]["virtualMatchString"]
                if pair == "cpe:2.3:*:apache:http_server":
                    return failure(options)
                if pair == "cpe:2.3:*:nginx:nginx":
                    return unbounded_fetch(url, options)
            return fixture_fetch(url, options)

        return fetch

    def _assert_later_product_still_synced(self, failure, message):
        sync_catalogue(fetch=fixture_fetch, sources=["nvd"])
        apache = list(AffectedRange.objects.filter(product_key="apache_httpd").values_list("id", flat=True))
        stale = Advisory.objects.create(cve_id="CVE-2099-3000", title="stale")
        AffectedRange.objects.create(advisory=stale, product_key="nginx", version_end="1.0", source="nvd")

        sync = sync_catalogue(fetch=self._nvd_with_failing_apache(failure), sources=["nvd", "kev"])

        self.assertEqual(sync.status, "partial")
        self.assertTrue(sync.errors["nvd"].startswith("apache_httpd: "), sync.errors["nvd"])
        self.assertIn(message, sync.errors["nvd"])
        self.assertGreater(sync.counts["nvd"], 0)
        # The failing product is untouched; the later one is updated and pruned.
        self.assertEqual(
            list(AffectedRange.objects.filter(product_key="apache_httpd").values_list("id", flat=True)), apache
        )
        self.assertFalse(AffectedRange.objects.filter(advisory=stale).exists())
        self.assertTrue(AffectedRange.objects.filter(advisory__cve_id="CVE-2099-0101", product_key="nginx").exists())

    def test_http_error_in_first_nvd_product_does_not_block_later_products(self):
        def bad_request(options):
            raise requests.HTTPError("400 Client Error: Bad Request")

        self._assert_later_product_still_synced(bad_request, "HTTPError: 400 Client Error")

    def test_truncated_first_nvd_product_does_not_block_later_products(self):
        def truncated(options):
            start = options["params"]["startIndex"]
            return {"totalResults": 3, "startIndex": start, "vulnerabilities": []}

        self._assert_later_product_still_synced(truncated, "TruncatedFeed: NVD apache:http_server: empty page at 0 of 3")

    def test_failing_osv_product_does_not_block_later_products(self):
        held = Advisory.objects.create(cve_id="CVE-2099-3001", title="held")
        AffectedRange.objects.create(advisory=held, product_key="caddy", version_end="2.0", source="osv")
        stale = Advisory.objects.create(cve_id="CVE-2099-3002", title="stale")
        AffectedRange.objects.create(advisory=stale, product_key="jquery", version_end="1.0", source="osv")

        def fetch(url, options):
            if url == OSV_URL and options["json"]["package"]["ecosystem"] == "Go":
                raise requests.HTTPError("400 Client Error: Bad Request")
            return fixture_fetch(url, options)

        sync = sync_catalogue(fetch=fetch, sources=["osv", "kev"])
        self.assertEqual(sync.status, "partial")
        self.assertTrue(sync.errors["osv"].startswith("caddy: HTTPError: 400"), sync.errors["osv"])
        self.assertEqual(sync.counts["osv"], 2)
        self.assertTrue(AffectedRange.objects.filter(advisory=held).exists())  # failing product untouched
        self.assertFalse(AffectedRange.objects.filter(advisory=stale).exists())  # later product pruned
        self.assertTrue(AffectedRange.objects.filter(advisory__cve_id="CVE-2020-11022").exists())

    def test_problem_list_is_summarised(self):
        from scanner.vulns.store import summarize_problems

        self.assertEqual(summarize_problems(["a", "b"]), "a; b")
        self.assertEqual(summarize_problems([str(i) for i in range(8)]), "0; 1; 2; 3; 4; (+3 more)")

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
