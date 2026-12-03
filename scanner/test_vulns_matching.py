"""Offline version-to-CVE matching: the known_vulns scan module."""
import asyncio
import socket
from datetime import timedelta
from unittest import mock

from django.test import SimpleTestCase, TestCase, TransactionTestCase
from django.utils.timezone import now

import verifier
from scanner.models import Advisory, AffectedRange, CatalogueSync
from scanner.vulns import matching
from scanner.vulns.fingerprint import Detection
from scanner.vulns.matching import check_known_vulns, match_detections
from verifier import Check, parse_target

_PUBLIC_DNS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


def public_target(raw="https://bank.test"):
    with mock.patch("verifier.socket.getaddrinfo", return_value=_PUBLIC_DNS):
        return parse_target(raw, scope="public")


def by_id(checks, check_id):
    found = [c for c in checks if c.id == check_id]
    assert len(found) == 1, (check_id, [c.id for c in checks])
    return found[0]


def advisory(cve_id, *, severity="high", cvss="7.5", kev=False, epss="", status="check_ready"):
    return Advisory.objects.create(cve_id=cve_id, title=f"{cve_id} title", severity=severity,
                                   cvss_score=cvss, known_exploited=kev, epss_score=epss, status=status)


def affected(adv, product_key, *, start="", end="", end_inclusive=False, fixed="", source="nvd"):
    return AffectedRange.objects.create(advisory=adv, product_key=product_key, version_start=start,
                                        version_end=end, end_inclusive=end_inclusive,
                                        fixed_version=fixed, source=source)


def seed_catalogue():
    a = advisory("CVE-2021-41773", severity="high", cvss="7.5", kev=True, epss="0.97")
    affected(a, "apache_httpd", start="2.4.49", end="2.4.51", fixed="2.4.51")
    b = advisory("CVE-2021-40438", severity="critical", cvss="9.0", epss="0.5")
    affected(b, "apache_httpd", end="2.4.49", end_inclusive=True, fixed="2.4.49")
    # Another product's range must not leak into apache matches.
    c = advisory("CVE-2099-0001", severity="critical", cvss="9.8", kev=True, epss="0.99")
    affected(c, "nginx", end="9.0.0", fixed="9.0.0")


def seed_many_jquery_cves(n):
    for i in range(n):
        a = advisory(f"CVE-2020-{10000 + i}", severity="medium", cvss="6.1", epss=f"0.{i:02d}")
        affected(a, "jquery", end="3.5.0", fixed=f"3.{i % 5}.0", source="osv")


TARGET = None


def target():
    global TARGET
    if TARGET is None:
        TARGET = public_target()
    return TARGET


class KnownVulnsCheckTests(TestCase):
    def test_vulnerable_apache_produces_ranked_warn_check(self):
        seed_catalogue()
        checks = {c.id: c for c in check_known_vulns(target(), {"headers": {"Server": "Apache/2.4.49"}, "body_head": ""})}
        c = checks["vuln_apache_httpd"]
        self.assertEqual(c.status, "warn")
        self.assertEqual(c.severity, "critical")
        self.assertEqual([v["cve_id"] for v in c.evidence["cves"]], ["CVE-2021-41773", "CVE-2021-40438"])
        self.assertIn("2.4.51", c.recommendation)
        self.assertEqual(c.module, "known_vulns")
        self.assertEqual(c.evidence["product"], "apache_httpd")
        self.assertEqual(c.evidence["version"], "2.4.49")
        self.assertEqual(c.evidence["recommended_version"], "2.4.51")
        self.assertEqual(c.evidence["more"], 0)
        top = c.evidence["cves"][0]
        self.assertEqual(top, {"cve_id": "CVE-2021-41773", "title": "CVE-2021-41773 title", "cvss": 7.5,
                               "severity": "high", "kev": True, "epss": 0.97, "fixed_version": "2.4.51"})
        self.assertNotIn("CVE-2099-0001", str(c.evidence))
        self.assertIn("Apache HTTP Server", c.title)

    def test_patched_version_has_no_vuln_check(self):
        seed_catalogue()
        ids = {c.id for c in check_known_vulns(target(), {"headers": {"Server": "Apache/2.4.58"}, "body_head": ""})}
        self.assertEqual(ids, {"software_inventory"})

    def test_versionless_detection_is_inventory_only(self):
        seed_catalogue()
        checks = check_known_vulns(target(), {"headers": {"Server": "nginx"}, "body_head": ""})
        self.assertEqual([c.id for c in checks], ["software_inventory"])
        inv = checks[0]
        self.assertEqual(inv.status, "info")
        self.assertEqual(inv.module, "known_vulns")
        self.assertEqual(inv.evidence["detections"][0]["product_key"], "nginx")
        self.assertIsNone(inv.evidence["detections"][0]["version"])

    def test_low_confidence_recommendation_mentions_backports(self):
        seed_catalogue()
        c = by_id(check_known_vulns(target(), {"headers": {"Server": "Apache/2.4.49 (Ubuntu)"}, "body_head": ""}),
                  "vuln_apache_httpd")
        text = c.recommendation.lower()
        self.assertIn("backport", text)
        self.assertIn("apt changelog", text)
        self.assertIn("uncertain", text)
        self.assertEqual(c.status, "warn")
        self.assertEqual(c.evidence["confidence"], "low")
        self.assertEqual(c.confidence, "low")

    def test_low_confidence_asset_version_says_it_may_not_be_running(self):
        a = advisory("CVE-2020-11022", severity="medium", cvss="6.1")
        affected(a, "jquery", start="1.2", end="3.5.0", fixed="3.5.0", source="osv")
        c = by_id(check_known_vulns(target(), {"headers": {}, "body_head": '<script src="/js/jquery.min.js?ver=1.12.4">'}),
                  "vuln_jquery")
        text = c.recommendation.lower()
        self.assertIn("uncertain", text)
        self.assertIn("asset url", text)
        self.assertNotIn("backport", text)

    def test_list_capped_at_20(self):
        seed_many_jquery_cves(25)
        c = by_id(check_known_vulns(target(), {"headers": {}, "body_head": '<script src="jquery-1.4.2.js">'}), "vuln_jquery")
        self.assertEqual(len(c.evidence["cves"]), 20)
        self.assertEqual(c.evidence["more"], 5)
        epss = [v["epss"] for v in c.evidence["cves"]]
        self.assertEqual(epss, sorted(epss, reverse=True))
        self.assertEqual(c.evidence["recommended_version"], "3.4.0")
        self.assertEqual(c.severity, "medium")

    def test_recommendation_qualifies_target_when_some_cves_lack_a_fix(self):
        seed_catalogue()
        nofix = advisory("CVE-2021-99999", severity="low", cvss="3.1")
        affected(nofix, "apache_httpd", start="2.4.0", end="2.4.49", end_inclusive=True)
        c = by_id(check_known_vulns(target(), {"headers": {"Server": "Apache/2.4.49"}, "body_head": ""}),
                  "vuln_apache_httpd")
        self.assertIn("2.4.51 or later, which fixes every matched CVE with a recorded fix", c.recommendation)
        self.assertIn("1 matched CVE(s) have no recorded fix version", c.recommendation)

    def test_fallback_inventory_carries_catalogue_evidence(self):
        with mock.patch("scanner.vulns.matching.check_known_vulns", side_effect=RuntimeError("db down")):
            checks = verifier._known_vulns_checks(target(), {}, probe_gateways=False)
        self.assertEqual([c.id for c in checks], ["software_inventory"])
        self.assertEqual(checks[0].status, "unknown")
        self.assertEqual(checks[0].evidence, {"detections": [], "catalogue": {"synced_at": None, "stale": True}})

    def test_stale_catalogue_flagged(self):
        CatalogueSync.objects.create(status="ok", started_at=now() - timedelta(days=4), finished_at=now() - timedelta(days=4))
        inv = by_id(check_known_vulns(target(), {"headers": {"Server": "nginx"}, "body_head": ""}), "software_inventory")
        self.assertTrue(inv.evidence["catalogue"]["stale"])
        self.assertIsNotNone(inv.evidence["catalogue"]["synced_at"])

    def test_fresh_catalogue_not_stale(self):
        CatalogueSync.objects.create(status="partial", started_at=now() - timedelta(hours=2), finished_at=now() - timedelta(hours=1))
        inv = by_id(check_known_vulns(target(), {"headers": {}, "body_head": ""}), "software_inventory")
        self.assertFalse(inv.evidence["catalogue"]["stale"])

    def test_never_synced_catalogue_is_stale(self):
        inv = by_id(check_known_vulns(target(), {"headers": {}, "body_head": ""}), "software_inventory")
        self.assertEqual(inv.evidence["catalogue"], {"synced_at": None, "stale": True})
        self.assertEqual(inv.evidence["detections"], [])

    def test_kev_bumps_severity_and_caps_at_critical(self):
        a = advisory("CVE-2023-0001", severity="medium", cvss="5.0", kev=True)
        affected(a, "nginx", end="1.25.0", fixed="1.25.0")
        c = by_id(check_known_vulns(target(), {"headers": {"Server": "nginx/1.20.1"}, "body_head": ""}), "vuln_nginx")
        self.assertEqual(c.severity, "high")
        b = advisory("CVE-2023-0002", severity="critical", cvss="9.8")
        affected(b, "nginx", end="1.25.0", fixed="1.25.0")
        c = by_id(check_known_vulns(target(), {"headers": {"Server": "nginx/1.20.1"}, "body_head": ""}), "vuln_nginx")
        self.assertEqual(c.severity, "critical")

    def test_retired_advisories_and_undecidable_versions_do_not_match(self):
        a = advisory("CVE-2023-0003", status="retired")
        affected(a, "nginx", end="1.25.0", fixed="1.25.0")
        b = advisory("CVE-2023-0004")
        affected(b, "nginx", start="1.20.1 build 7", end="1.25.0", fixed="1.25.0")
        ids = {c.id for c in check_known_vulns(target(), {"headers": {"Server": "nginx/1.20.1"}, "body_head": ""})}
        self.assertEqual(ids, {"software_inventory"})

    def test_one_query_per_product(self):
        seed_catalogue()
        seed_many_jquery_cves(5)
        detections = [Detection("apache_httpd", "2.4.49", "header:Server", "x", "high"),
                      Detection("jquery", "1.4.2", "asset:filename", "x", "medium"),
                      Detection("nginx", None, "header:Server", "x", "high")]
        with self.assertNumQueries(2):
            found = match_detections(detections)
        self.assertEqual([m.product_key for m in found], ["apache_httpd", "jquery"])
        self.assertEqual(len(found[1].cves), 5)

    def test_gateway_probe_only_when_requested(self):
        pages = [{"url": "https://bank.test:10443/remote/login", "headers": {"Server": "nginx/1.20.1"}, "body_head": ""}]
        with mock.patch("scanner.vulns.fingerprint.probe_gateways", return_value=pages) as probe:
            inv = by_id(check_known_vulns(target(), {"headers": {}, "body_head": ""}), "software_inventory")
            probe.assert_not_called()
            self.assertEqual(inv.evidence["detections"], [])
            meta = {"headers": {}, "body_head": ""}
            inv = by_id(check_known_vulns(target(), meta, probe_gateways=True), "software_inventory")
        probe.assert_called_once_with(target(), ports=(443, 4443, 8443, 10443))
        self.assertEqual(inv.evidence["detections"][0]["product_key"], "nginx")
        self.assertNotIn("extra_pages", meta)  # the scan's meta is not mutated


class RegistrationTests(SimpleTestCase):
    def test_module_runs_in_web_and_full_profiles(self):
        for profile in ("web", "full", "infrastructure", "comprehensive"):
            self.assertIn("known_vulns", verifier.PROFILES[profile], profile)

    def test_catalog_entry_and_coverage_ids(self):
        entry = next(m for m in verifier.MODULE_CATALOG if m["id"] == "known_vulns")
        self.assertEqual((entry["name"], entry["category"]), ("Known vulnerabilities", "Vulnerabilities"))
        self.assertEqual(verifier.MODULE_CHECK_IDS["known_vulns"], ["software_inventory"])
        self.assertEqual(verifier.check_module("software_inventory"), "known_vulns")
        self.assertEqual(verifier.check_module("vuln_apache_httpd"), "known_vulns")
        self.assertEqual(verifier.check_module("security_headers"), "headers")
        self.assertEqual(verifier.check_module("mystery", "core"), "core")


def _reachable(target, path):
    return (Check(id="reachability", title="Target reachability", status="pass", severity="info", summary="ok"),
            {"status": 200, "headers": {"Server": "Apache/2.4.49"}, "url": "https://bank.test/",
             "body_head": "<html></html>", "set_cookie": []})


def _fake_known_vulns(target, meta, *, probe_gateways=False):
    return [Check(id="software_inventory", title="Software inventory", status="info", severity="info",
                  summary=f"probe={probe_gateways}"),
            Check(id="vuln_apache_httpd", title="x", status="warn", severity="critical", summary="x")]


class DispatchTests(SimpleTestCase):
    def _sync(self, requested):
        with mock.patch("verifier.check_reachability", side_effect=_reachable), \
                mock.patch("scanner.vulns.matching.check_known_vulns", side_effect=_fake_known_vulns), \
                mock.patch("verifier.check_port_scan",
                           return_value=Check(id="port_scan_tcp", title="p", status="info", severity="info", summary="")):
            return verifier._run_scan(target(), path="/", probe_path="/", profile="web", requested=requested,
                                      enable_lab_proof=False, lab_session_paths=None)

    def test_sync_scan_dispatches_module_and_assigns_vuln_ids(self):
        report = self._sync(["known_vulns"])
        checks = {c["id"]: c for c in report["checks"]}
        self.assertEqual(checks["vuln_apache_httpd"]["module"], "known_vulns")
        self.assertEqual(checks["software_inventory"]["module"], "known_vulns")
        self.assertEqual(checks["software_inventory"]["summary"], "probe=False")

    def test_sync_scan_probes_gateways_only_with_port_scan(self):
        report = self._sync(["known_vulns", "port_scan"])
        checks = {c["id"]: c for c in report["checks"]}
        self.assertEqual(checks["software_inventory"]["summary"], "probe=True")

    def test_sync_scan_skips_module_when_not_requested(self):
        ids = {c["id"] for c in self._sync(["headers"])["checks"]}
        self.assertNotIn("software_inventory", ids)

    def test_async_batch_dispatches_module(self):
        from scanner import orchestrator_optimized as orch

        metrics = mock.Mock(parallel_batches=0, checks_run=0, sequential_checks=0)
        meta = _reachable(None, "/")[1]
        with mock.patch.object(orch, "check_known_vulns", side_effect=_fake_known_vulns):
            checks = asyncio.run(orch._execute_batch_checks_async(
                target=target(), meta=meta, requested=["known_vulns", "port_scan"], path="/",
                restricted=None, metrics=metrics))
        by = {c.id: c for c in checks}
        self.assertEqual(by["software_inventory"].summary, "probe=True")
        self.assertIn("vuln_apache_httpd", by)
        with mock.patch.object(orch, "check_known_vulns", side_effect=_fake_known_vulns):
            checks = asyncio.run(orch._execute_batch_checks_async(
                target=target(), meta=meta, requested=["headers"], path="/", restricted=None, metrics=metrics))
        self.assertNotIn("software_inventory", {c.id for c in checks})


class AsyncWorkerDatabaseTests(TransactionTestCase):
    """The async path runs the real module on a pool thread against the database."""

    def _run(self, requested):
        from scanner import orchestrator_optimized as orch

        metrics = mock.Mock(parallel_batches=0, checks_run=0, sequential_checks=0)
        meta = {"status": 200, "headers": {"Server": "Apache/2.4.49"}, "body_head": "", "set_cookie": []}
        return asyncio.run(orch._execute_batch_checks_async(
            target=target(), meta=meta, requested=requested, path="/", restricted=None, metrics=metrics))

    def test_real_module_matches_through_async_wrapper(self):
        seed_catalogue()
        checks = {c.id: c for c in self._run(["known_vulns"])}
        self.assertEqual(checks["vuln_apache_httpd"].status, "warn")
        self.assertEqual(checks["vuln_apache_httpd"].evidence["cves"][0]["cve_id"], "CVE-2021-41773")

    def test_connections_refreshed_around_the_work(self):
        from scanner import orchestrator_optimized as orch

        calls = []
        with mock.patch.object(orch, "close_old_connections", side_effect=lambda: calls.append("close_old")), \
                mock.patch.object(orch.connections, "close_all", side_effect=lambda: calls.append("close_all")), \
                mock.patch.object(orch, "check_known_vulns",
                                  side_effect=lambda *a, **k: calls.append("work") or _fake_known_vulns(*a, **k)):
            self._run(["known_vulns"])
        self.assertEqual(calls, ["close_old", "work", "close_old", "close_all"])

    def test_async_failure_degrades_to_unknown_inventory(self):
        from scanner import orchestrator_optimized as orch

        with mock.patch.object(orch, "_known_vulns_in_worker", side_effect=RuntimeError("boom")):
            checks = self._run(["known_vulns"])
        inv = by_id(checks, "software_inventory")
        self.assertEqual(inv.status, "unknown")
        self.assertIn("catalogue", inv.evidence)
