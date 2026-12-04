from __future__ import annotations

import asyncio
import hashlib
import os
import hmac
import importlib.util
import json
import socket
import ssl
import time
from datetime import timedelta
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import skipUnless
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, quote, urlsplit

import requests

from django.core.management import call_command
from django.contrib.auth import get_user_model
from django.test import Client, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from scanner.brief import build_assessment_brief
from scanner.compare import build_change_review
from scanner.cveorg import parse_cve_record
from scanner.models import (
    AdminChatMessage,
    Advisory,
    AssessmentJob,
    ApiKey,
    ApiRequest,
    BillingRecord,
    CheckoutIntent,
    CheckResult,
    ConsentRecord,
    Finding,
    CustomerProfile,
    Lead,
    Organization,
    OrganizationMembership,
    PaymentEvent,
    Plan,
    Run,
    Subscription,
    TrafficEvent,
)
from scanner.nvd import parse_cve
from scanner.orchestrator import build_orchestration
from scanner.entitlements import current_subscription, user_entitlements
from scanner.payments import valid_paystack_signature
from scanner.report_access import report_for_viewer
from scanner.services import save_run, search_runs
from server.database import database_config
from scanner.orchestrator_optimized import run_verification_optimized
from scanner.management.commands.import_epss import Command as ImportEpssCommand
from scanner.management.commands.import_nvd_cves import _normalize_entry
from verifier import (
    Check,
    ScopeError,
    Target,
    _run_scan,
    assess_php_version,
    check_cors,
    check_directory_listing,
    check_reachability,
    check_session_exposure,
    check_tls_certificate,
    check_tls_protocols,
    check_version,
    extract_php_version,
    parse_target,
    pinned_dns,
    request_once,
    run_verification,
    sanitize_report,
    scan_budget,
    vulnerability_cve_ids,
    vulnerability_spec,
)


def report(run_id: str, created_at: str = "2026-10-22T12:00:00+00:00") -> dict:
    return {
        "id": run_id,
        "created_at": created_at,
        "finished_at": created_at,
        "target": "https://example.test",
        "path": "/",
        "probe_path": "/",
        "profile": "php",
        "modules": ["php2shell"],
        "authorized": True,
        "checks": [
            {
                "id": "version",
                "title": "Version exposure",
                "status": "fail",
                "severity": "critical",
                "summary": "Affected runtime.",
            }
        ],
        "summary": {
            "risk": "critical",
            "headline": "Critical exposure found",
            "counts": {"total": 1, "findings": 1},
        },
    }


def subscribe(user, plan_slug: str = "business", **overrides) -> Subscription:
    plan = Plan.objects.get(slug=plan_slug)
    # Create or get organization for the user
    org = Organization.objects.filter(owner=user, status=Organization.Status.ACTIVE).first()
    if not org:
        org = Organization.objects.create(
            name="Test Co",
            slug=f"test-co-{user.pk}",
            owner=user,
            status=Organization.Status.ACTIVE,
        )
    # Ensure membership exists
    membership, _ = OrganizationMembership.objects.get_or_create(
        organization=org,
        user=user,
        defaults={
            "role": OrganizationMembership.Role.OWNER,
            "status": OrganizationMembership.Status.ACTIVE,
            "joined_at": timezone.now(),
        }
    )
    values = {
        "organization": org,  # Now a ForeignKey to Organization
        "contact_name": user.first_name,
        "contact_email": user.email,
        "plan": plan,
        "status": Subscription.Status.ACTIVE,
        "monthly_amount": plan.monthly_price,
        "currency": plan.currency,
        "provider": "paystack",
        "current_period_end": timezone.localdate() + timedelta(days=30),
    }
    values.update(overrides)
    return Subscription.objects.create(**values)


class VersionAssessmentTests(SimpleTestCase):
    def test_affected_and_fixed_boundaries(self) -> None:
        cases = {
            "5.4.0": "fail",
            "7.4.33": "fail",
            "8.2.34": "fail",
            "8.2.35": "pass",
            "8.3.35": "fail",
            "8.3.36": "pass",
            "8.4.26": "fail",
            "8.4.27": "pass",
            "8.5.11": "fail",
            "8.5.12": "pass",
            "5.3.29": "pass",
            "8.6.0": "pass",
            None: "unknown",
        }
        for version, expected in cases.items():
            with self.subTest(version=version):
                self.assertEqual(assess_php_version(version)["status"], expected)

    def test_version_sources_and_dynamic_cve_title(self) -> None:
        self.assertEqual(
            extract_php_version("Server: nginx\nX-Powered-By: PHP/8.4.27"), "8.4.27"
        )
        check = check_version(None, {"php_version": "8.4.24", "sapi": "php-fpm"})
        for cve_id in vulnerability_cve_ids("php2shell"):
            self.assertIn(cve_id, check.title)

    def test_fixed_release_keeps_residual_lfi_guidance(self) -> None:
        result = assess_php_version("8.4.27")
        self.assertEqual(result["status"], "pass")
        self.assertIn("LFI", result["recommendation"])

    def test_catalog_supplies_cves_and_fixed_releases(self) -> None:
        spec = vulnerability_spec("php2shell")
        cve_ids = vulnerability_cve_ids("php2shell")
        self.assertTrue(cve_ids)
        self.assertEqual(cve_ids, [entry["id"] for entry in spec["cves"]])
        self.assertIn("8.4.27", spec["affected"]["fixed_releases"])

    def test_session_exposure_escalates_only_for_affected_fpm(self) -> None:
        affected = {
            "php_version": "8.4.24",
            "sapi": "php-fpm (FPM)",
            "set_cookie": ["PHPSESSID=abc; path=/; HttpOnly"],
            "body_head": "",
        }
        self.assertEqual(check_session_exposure(None, affected).status, "warn")
        affected["set_cookie"] = []
        self.assertEqual(check_session_exposure(None, affected).status, "info")
        fixed = dict(affected, php_version="8.4.27", set_cookie=["PHPSESSID=abc"])
        self.assertEqual(check_session_exposure(None, fixed).status, "info")


class VerifierScopeTests(SimpleTestCase):
    def _target(self, **overrides) -> Target:
        values = {
            "original": "https://example.test/",
            "scheme": "https",
            "host": "example.test",
            "port": 443,
            "base_path": "",
            "ips": ["93.184.216.34"],
            "is_loopback": False,
            "base_url": "https://example.test:443",
            "verify_tls": True,
            "scope": "public",
        }
        values.update(overrides)
        return Target(**values)

    @patch("verifier.socket.getaddrinfo")
    def test_public_scope_rejects_private_addresses(self, getaddrinfo) -> None:
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ]
        with self.assertRaises(ScopeError):
            parse_target("https://example.test/", scope="public")

    @patch("verifier.socket.getaddrinfo")
    def test_public_scope_accepts_global_addresses(self, getaddrinfo) -> None:
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]
        target = parse_target("https://example.test/", scope="public")
        self.assertEqual(target.scope, "public")
        self.assertEqual(target.ips, ["93.184.216.34"])
        self.assertFalse(target.is_loopback)

    @patch("verifier.socket.getaddrinfo")
    def test_external_target_ports_are_allowlisted(self, getaddrinfo) -> None:
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 22))
        ]
        with self.assertRaises(ScopeError):
            parse_target("ssh://example.test:22/", scope="public")
        with self.assertRaises(ScopeError):
            parse_target("http://example.test:22/", scope="public")

    @patch("verifier.socket.getaddrinfo")
    def test_loopback_ports_are_not_allowlisted(self, getaddrinfo) -> None:
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 18080))
        ]
        target = parse_target("http://127.0.0.1:18080/", scope="configured")
        self.assertTrue(target.is_loopback)
        self.assertEqual(target.port, 18080)

    @patch("verifier.socket.getaddrinfo")
    @patch.dict(os.environ, {"VV_BLOCKED_TARGETS": "blocked.example,203.0.113.0/24"})
    def test_operator_blocked_targets_are_rejected(self, getaddrinfo) -> None:
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.9", 443))
        ]
        for target in ("https://blocked.example/", "https://sub.blocked.example/"):
            with self.assertRaises(ScopeError):
                parse_target(target, scope="configured")

    @patch("verifier.socket.getaddrinfo")
    @patch.dict(os.environ, {"VV_BLOCKED_TARGETS": "203.0.113.0/24"})
    def test_operator_blocked_cidrs_are_rejected(self, getaddrinfo) -> None:
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.9", 443))
        ]
        with self.assertRaises(ScopeError):
            parse_target("https://allowed.example/", scope="configured")

    def _response(self, **overrides) -> dict:
        values = {
            "ok": True,
            "url": "https://example.test:443/",
            "method": "GET",
            "status": 200,
            "headers": {},
            "body": "",
            "body_truncated": False,
            "set_cookie": [],
            "elapsed_ms": 1,
            "error": None,
        }
        values.update(overrides)
        return values

    @patch("verifier.request_once")
    def test_http_endpoint_upgrades_to_same_host_https(self, request) -> None:
        request.side_effect = [
            self._response(
                url="http://example.test:80/",
                status=301,
                headers={"Location": "https://example.test/"},
            ),
            self._response(status=200)
        ]
        target = self._target(scheme="http", port=80, base_url="http://example.test:80")

        check, meta = check_reachability(target, "/")

        self.assertEqual(check.status, "pass")
        self.assertTrue(meta["upgraded_to_https"])
        self.assertEqual(target.scheme, "https")
        self.assertEqual(target.port, 443)
        self.assertEqual(request.call_count, 2)
        self.assertTrue(request.call_args_list[1].kwargs["verify_tls"])

    @patch("verifier.request_once")
    def test_tls_failure_falls_back_and_reports_certificate(self, request) -> None:
        request.side_effect = [
            self._response(ok=False, error="TLS error: certificate verify failed"),
            self._response(status=200),
        ]
        target = self._target()

        check, meta = check_reachability(target, "/")
        certificate = check_tls_certificate(target)

        self.assertEqual(check.status, "pass")
        self.assertFalse(target.verify_tls)
        self.assertTrue(meta["tls_verification_error"])
        self.assertEqual(request.call_args_list[0].kwargs["verify_tls"], True)
        self.assertEqual(request.call_args_list[1].kwargs["verify_tls"], False)
        self.assertEqual(certificate.status, "fail")
        self.assertEqual(certificate.severity, "high")

    @patch("verifier._run_scan", return_value={})
    @patch("verifier.parse_target")
    def test_external_targets_require_authorization_reference(
        self, parse_target_mock, run_scan
    ) -> None:
        parse_target_mock.return_value = self._target()
        with self.assertRaises(ValueError):
            run_verification("https://example.test/", authorized=True)
        run_scan.assert_not_called()

        run_verification(
            "https://example.test/",
            authorized=True,
            authorization_reference="SOW-42",
        )
        run_scan.assert_called_once()

    @patch("verifier.requests.Session.request")
    def test_request_once_sends_scanner_user_agent(self, request) -> None:
        response = MagicMock()
        response.status_code = 200
        response.headers = {}
        response.raw.read.return_value = b"ok"
        response.raw.headers.getlist.return_value = []
        request.return_value = response

        result = request_once("GET", "http://example.test/")

        self.assertTrue(result["ok"])
        headers = request.call_args.kwargs["headers"]
        self.assertTrue(headers["User-Agent"].startswith("VulnCultScanner/2.0"))

    @patch("verifier.requests.Session.request")
    def test_request_once_stops_at_scan_budget(self, request) -> None:
        request.side_effect = requests.exceptions.ConnectionError("offline")

        with scan_budget(max_requests=1, timeout=30):
            first = request_once("GET", "http://example.test/")
            second = request_once("GET", "http://example.test/")

        self.assertFalse(first["ok"])
        self.assertEqual(second["error"], "scan request budget exhausted")
        self.assertEqual(request.call_count, 1)

    @patch("verifier._REAL_GETADDRINFO")
    def test_pinned_dns_never_re_resolves_the_host(self, real_getaddrinfo) -> None:
        real_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]
        target = self._target()
        with pinned_dns(target):
            infos = socket.getaddrinfo("example.test", 443, type=socket.SOCK_STREAM)
        self.assertEqual([info[4][0] for info in infos], ["93.184.216.34"])
        self.assertEqual(real_getaddrinfo.call_args.args[0], "93.184.216.34")

    def test_tls_certificate_is_not_applicable_to_http(self) -> None:
        target = self._target(scheme="http", port=80, base_url="http://example.test:80")
        check = check_tls_certificate(target)
        self.assertEqual(check.status, "info")
        self.assertEqual(check.id, "tls_certificate")

    def test_tls_certificate_respects_scan_deadline(self) -> None:
        target = self._target()
        with scan_budget(max_requests=1, timeout=0.001):
            time.sleep(0.01)
            check = check_tls_certificate(target)
        self.assertEqual(check.status, "unknown")
        self.assertIn("deadline", check.evidence["error"])

    @patch("verifier._probe_tls_version")
    def test_tls_protocol_matrix_flags_legacy_versions(self, probe) -> None:
        probe.side_effect = lambda ip, port, host, version, timeout: (
            version in {ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1},
            "accepted",
        )
        check = check_tls_protocols(self._target())
        self.assertEqual(check.status, "fail")
        self.assertEqual(check.severity, "high")
        self.assertIn("TLS 1.0", check.summary)

    @patch("verifier._probe_tls_version")
    def test_tls_protocol_matrix_passes_modern_versions(self, probe) -> None:
        probe.side_effect = lambda ip, port, host, version, timeout: (
            version in {ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3},
            "accepted",
        )
        check = check_tls_protocols(self._target())
        self.assertEqual(check.status, "pass")
        self.assertIn("TLS 1.2", check.summary)
        self.assertIn("TLS 1.3", check.summary)

    @patch("verifier.request_once")
    def test_cors_probe_marks_challenge_response_unknown(self, request) -> None:
        request.return_value = self._response(
            status=403,
            headers={"cf-mitigated": "challenge"},
        )
        check = check_cors(self._target(), "/")
        self.assertEqual(check.status, "unknown")
        self.assertIn("challenge", check.summary)

    @patch("verifier.check_reachability")
    def test_waf_response_skips_content_checks(self, reachability) -> None:
        reachability.return_value = (
            Check(
                id="reachability",
                title="Target reachability",
                status="pass",
                severity="info",
                summary="Responded.",
            ),
            {
                "status": 403,
                "headers": {},
                "url": "https://example.test/",
                "body_head": "Access denied",
                "set_cookie": [],
            },
        )
        result = _run_scan(
            self._target(),
            path="/",
            probe_path="/",
            profile="web",
            requested=["headers", "cookies"],
            enable_lab_proof=False,
            lab_session_paths=None,
        )
        check_ids = {check["id"] for check in result["checks"]}
        self.assertIn("access_control", check_ids)
        self.assertNotIn("security_headers", check_ids)
        self.assertNotIn("cookies", check_ids)

    def test_directory_listing_detects_root_index(self) -> None:
        target = self._target()
        check = check_directory_listing(
            target,
            {
                "url": "https://example.test:443/",
                "body_head": "<title>Index of /</title>",
            },
        )
        self.assertEqual(check.status, "warn")
        self.assertEqual(check.id, "directory_listing")

    def test_check_confidence_defaults_from_status(self) -> None:
        check = Check(
            id="example",
            title="Example",
            status="fail",
            severity="high",
            summary="Observed.",
        )
        self.assertEqual(check.as_dict()["confidence"], "high")


class ReportRedactionTests(SimpleTestCase):
    def test_report_redacts_cookies_tokens_and_secrets(self) -> None:
        payload = report("redaction-run")
        payload["meta"] = {
            "url": "https://example.test/",
            "status": 200,
            "headers": {
                "Set-Cookie": "PHPSESSID=abc123; Path=/; HttpOnly",
                "Server": "nginx",
            },
            "set_cookie": ["PHPSESSID=abc123; Path=/; HttpOnly"],
            "body_head": "PHPSESSID=abc123; token=supersecret; password=hunter2",
            "body_snippet": "Authorization: Bearer bearer-token-value",
        }
        payload["checks"][0]["evidence"] = {
            "headers": {
                "Cookie": "PHPSESSID=abc123",
                "Authorization": "Bearer bearer-token-value",
            },
            "body": "api_key=key-secret-value",
            "php_cookies": ["PHPSESSID=abc123"],
        }

        sanitized = sanitize_report(payload)
        serialized = json.dumps(sanitized)

        for secret in (
            "abc123",
            "supersecret",
            "hunter2",
            "bearer-token-value",
            "key-secret-value",
        ):
            self.assertNotIn(secret, serialized)
        self.assertIn("PHPSESSID=[redacted]", serialized)
        self.assertIn("nginx", serialized)
        self.assertIn("abc123", json.dumps(payload))


class ApiTests(TestCase):
    def setUp(self) -> None:
        from scanner.services import rate_limiter

        rate_limiter.reset("127.0.0.1")

    def test_modules_endpoint_uses_catalog_metadata(self) -> None:
        response = self.client.get("/api/modules")
        self.assertEqual(response.status_code, 200)
        module = next(item for item in response.json()["modules"] if item["id"] == "php2shell")
        spec = vulnerability_spec("php2shell")
        self.assertEqual(module["cves"], vulnerability_cve_ids("php2shell"))
        self.assertEqual(module["fixed_versions"], spec["affected"]["fixed_releases"])

    def test_docs_endpoint_lists_only_public_documents(self) -> None:
        listing = self.client.get("/api/docs")
        self.assertEqual(listing.status_code, 200)
        payload = listing.json()
        documents = payload["documents"]
        slugs = {document["slug"] for document in documents}
        self.assertIn("verification-method", slugs)
        self.assertIn("api-access", slugs)
        self.assertIn("design-system", slugs)
        self.assertNotIn("06-PAYMENTS.md", slugs)
        self.assertNotIn("07-COMPETITIVE-INTELLIGENCE.md", slugs)
        categories = payload["categories"]
        self.assertEqual([category["name"] for category in categories][0], "Get started")
        self.assertTrue(all(category["documents"] for category in categories))
        first = documents[0]["slug"]
        detail = self.client.get(f"/api/docs/{first}")
        self.assertEqual(detail.status_code, 200)
        detail_json = detail.json()
        self.assertIn("sections", detail_json)
        self.assertTrue(
            any(
                block.get("html")
                for section in detail_json["sections"]
                for block in section.get("blocks", [])
                if block.get("type") == "paragraph"
            )
        )
        api_access = self.client.get("/api/docs/api-access")
        sections = api_access.json()["sections"]
        self.assertTrue(
            any(
                block.get("type") == "table"
                for section in sections
                for block in section.get("blocks", [])
            )
        )
        # Filename links inside authored Markdown resolve to public slugs.
        overview = self.client.get("/api/docs/platform-overview").json()["sections"]
        overview_html = " ".join(
            block.get("html", "") for section in overview for block in section.get("blocks", [])
        )
        self.assertIn('href="/docs/api-access"', overview_html)
        self.assertNotIn(".md", overview_html)
        for private in ("06-PAYMENTS.md", "07-COMPETITIVE-INTELLIGENCE.md"):
            self.assertEqual(self.client.get(f"/api/docs/{private}").status_code, 404)

    def test_cache_backed_rate_limiter_is_shared_and_resettable(self) -> None:
        from django.core.cache import cache

        from scanner.services import RateLimiter

        cache.clear()
        limiter = RateLimiter(2, 60, use_cache=True, name="cache-test")
        self.assertTrue(limiter.allow("client"))
        self.assertTrue(limiter.allow("client"))
        self.assertFalse(limiter.allow("client"))
        limiter.reset("client")
        self.assertTrue(limiter.allow("client"))

    def test_free_scan_guard_is_atomic(self) -> None:
        from django.core.cache import cache

        from scanner.views import _free_scan_guard_acquire, _free_scan_guard_release

        key = "vv_free_scan_guard:test"
        cache.delete(key)
        self.assertTrue(_free_scan_guard_acquire(key))
        self.assertFalse(_free_scan_guard_acquire(key))
        _free_scan_guard_release(key)
        self.assertTrue(_free_scan_guard_acquire(key))
        _free_scan_guard_release(key)

    @patch("scanner.views.run_verification")
    def test_free_scan_forces_limited_profile(self, run_verification) -> None:
        from django.conf import settings
        from django.core.cache import cache

        cache.clear()
        run_verification.return_value = report("free-profile")
        response = self.client.post(
            "/api/verify",
            data=json.dumps(
                {
                    "target": "https://example.test",
                    "authorized": True,
                    "profile": "full",
                    "authorization_reference": "SEC-2026-104",
                }
            ),
            content_type="application/json",
            REMOTE_ADDR="203.0.113.7",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(run_verification.call_args.kwargs["profile"], "free")
        self.assertEqual(
            run_verification.call_args.kwargs["modules"],
            list(settings.FREE_SCAN_MODULES),
        )

    @patch("scanner.views.run_verification")
    def test_free_scan_guard_released_after_failure(self, run_verification) -> None:
        from django.core.cache import cache

        cache.clear()
        run_verification.side_effect = ValueError("invalid target")
        first = self.client.post(
            "/api/verify",
            data=json.dumps({"target": "https://example.test", "authorized": True}),
            content_type="application/json",
            REMOTE_ADDR="203.0.113.8",
        )
        self.assertEqual(first.status_code, 400)

        run_verification.side_effect = None
        run_verification.return_value = report("free-retry")
        second = self.client.post(
            "/api/verify",
            data=json.dumps({"target": "https://example.test", "authorized": True}),
            content_type="application/json",
            REMOTE_ADDR="203.0.113.8",
        )
        self.assertEqual(second.status_code, 200)

    def test_health_reports_dynamic_module_ids(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["ok"])
        self.assertIn("php2shell", data["modules"])
        self.assertNotIn("allowed_cidrs", data)
        self.assertNotIn("lab", data)

    def test_run_round_trip(self) -> None:
        save_run(report("run-one"))
        denied = self.client.get("/api/runs")
        self.assertEqual(denied.status_code, 403)
        user = get_user_model().objects.create_user(
            username="staff", password="staff-password", is_staff=True
        )
        self.client.force_login(user)
        listing = self.client.get("/api/runs")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()[0]["id"], "run-one")
        self.assertEqual(listing.json()[0]["report_version"], "2026.10")
        self.assertEqual(Run.objects.get(pk="run-one").report_version, "2026.10")
        detail = self.client.get("/api/runs/run-one")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["target"], "https://example.test")
        self.assertEqual(detail["X-Robots-Tag"], "noindex, nofollow")

    def test_unowned_report_is_preview_only_for_subscribers(self) -> None:
        user = get_user_model().objects.create_user(
            username="subscriber", password="subscriber-password"
        )
        subscribe(user)
        save_run(report("anonymous-run"))
        self.client.force_login(user)

        detail = self.client.get("/api/runs/anonymous-run")
        self.assertEqual(detail.status_code, 200)
        payload = detail.json()
        self.assertTrue(payload["access"]["preview"])
        self.assertFalse(payload["access"]["full_report"])
        self.assertFalse(payload["access"]["owned"])
        self.assertTrue(payload["checks"][0]["locked"])
        self.assertEqual(self.client.get("/api/runs/anonymous-run/brief").status_code, 404)
        self.assertEqual(self.client.get("/api/runs/anonymous-run.pdf").status_code, 404)

    def test_owned_full_report_clears_locked_metadata(self) -> None:
        user = get_user_model().objects.create_user(
            username="owner", password="owner-password"
        )
        subscribe(user)
        save_run(report("owned-run"), owner=user)
        self.client.force_login(user)

        payload = self.client.get("/api/runs/owned-run").json()
        self.assertTrue(payload["access"]["full_report"])
        self.assertTrue(payload["access"]["owned"])
        self.assertFalse(payload["access"]["preview"])
        self.assertEqual(payload["access"]["locked_findings"], 0)
        self.assertEqual(payload["access"]["locked_checks"], 0)
        self.assertFalse(payload["access"]["locked_evidence"])
        self.assertFalse(payload["access"]["locked_exports"])

    def test_robots_excludes_admin_api_and_reports(self) -> None:
        response = self.client.get("/robots.txt")
        self.assertEqual(response.status_code, 200)
        body = response.content.decode()
        for path in ("/admin/", "/api/", "/runs/"):
            self.assertIn(f"Disallow: {path}", body)

    def test_lab_endpoints_are_not_public(self) -> None:
        self.assertEqual(self.client.get("/api/lab").status_code, 404)
        self.assertEqual(
            self.client.post("/api/lab/start", data="{}", content_type="application/json").status_code,
            404,
        )
        self.assertEqual(
            self.client.post("/api/lab/stop", data="{}", content_type="application/json").status_code,
            404,
        )

    def test_run_retention_keeps_newest(self) -> None:
        with override_settings(MAX_RUNS=2):
            save_run(report("old", "2026-10-20T12:00:00+00:00"), max_runs=2)
            save_run(report("middle", "2026-10-21T12:00:00+00:00"), max_runs=2)
            save_run(report("new", "2026-10-22T12:00:00+00:00"), max_runs=2)
        self.assertEqual(list(Run.objects.values_list("id", flat=True)), ["new", "middle"])

    def test_run_retention_is_scoped_to_owner(self) -> None:
        alice = get_user_model().objects.create_user(
            username="alice", password="alice-password"
        )
        bob = get_user_model().objects.create_user(username="bob", password="bob-password")
        save_run(report("alice-old", "2026-10-20T12:00:00+00:00"), max_runs=1, owner=alice)
        save_run(report("alice-new", "2026-10-21T12:00:00+00:00"), max_runs=1, owner=alice)
        save_run(report("bob-old", "2026-10-20T12:00:00+00:00"), max_runs=1, owner=bob)
        save_run(report("anon-old", "2026-10-20T12:00:00+00:00"), max_runs=1)
        save_run(report("anon-new", "2026-10-21T12:00:00+00:00"), max_runs=1)
        self.assertEqual(
            list(Run.objects.filter(owner=alice).values_list("id", flat=True)),
            ["alice-new"],
        )
        self.assertEqual(
            list(Run.objects.filter(owner=bob).values_list("id", flat=True)),
            ["bob-old"],
        )
        self.assertEqual(
            list(Run.objects.filter(owner__isnull=True).values_list("id", flat=True)),
            ["anon-new"],
        )

    @patch("scanner.views.run_verification")
    def test_verify_generates_attestation_reference_for_web_ui(self, run_verification) -> None:
        run_verification.return_value = report("mocked-attestation")
        response = self.client.post(
            "/api/verify",
            data=json.dumps({"target": "https://example.test", "authorized": True}),
            content_type="application/json",
            REMOTE_ADDR="203.0.113.21",
        )
        self.assertEqual(response.status_code, 200)
        reference = run_verification.call_args.kwargs["authorization_reference"]
        self.assertTrue(reference.startswith("attestation-guest-"))

    @patch("scanner.views.run_verification")
    def test_verify_persists_mocked_report(self, run_verification) -> None:
        run_verification.return_value = report("mocked-run")
        response = self.client.post(
            "/api/verify",
            data=json.dumps(
                {
                    "target": "https://example.test",
                    "authorized": True,
                    "profile": "php",
                    "authorization_reference": "SEC-2026-104",
                    "authorization_contact": "security@example.test",
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            run_verification.call_args.kwargs["authorization_reference"],
            "SEC-2026-104",
        )
        payload = response.json()
        self.assertEqual(payload["id"], "mocked-run")
        self.assertTrue(payload["authorization"]["attested"])
        self.assertNotIn("reference", payload["authorization"])
        self.assertNotIn("contact", payload["authorization"])
        self.assertNotIn("orchestration", payload)
        self.assertTrue(payload["access"]["preview"])
        self.assertFalse(payload["access"]["full_report"])
        self.assertTrue(payload["checks"][0]["locked"])
        self.assertTrue(Run.objects.filter(id="mocked-run").exists())

    def test_legacy_import_skips_duplicates(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "runs.json"
            path.write_text(json.dumps([report("legacy-one")]), encoding="utf-8")
            call_command("import_legacy_runs", path=str(path), limit=10, stdout=StringIO())
            call_command("import_legacy_runs", path=str(path), limit=10, stdout=StringIO())
        self.assertEqual(Run.objects.filter(id="legacy-one").count(), 1)

    def test_verify_rejects_unknown_module(self) -> None:
        response = self.client.post(
            "/api/verify",
            data=json.dumps(
                {
                    "target": "http://127.0.0.1",
                    "authorized": True,
                    "modules": ["not-a-module"],
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("unknown module", response.json()["error"])
        self.assertEqual(Run.objects.count(), 0)

    def test_verify_rejects_unknown_profile(self) -> None:
        response = self.client.post(
            "/api/verify",
            data=json.dumps(
                {
                    "target": "https://example.test",
                    "authorized": True,
                    "profile": "not-a-profile",
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("invalid profile", response.json()["error"])
        self.assertEqual(Run.objects.count(), 0)

    def test_verify_rejects_empty_modules(self) -> None:
        response = self.client.post(
            "/api/verify",
            data=json.dumps(
                {
                    "target": "https://example.test",
                    "authorized": True,
                    "modules": [],
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("non-empty", response.json()["error"])
        self.assertEqual(Run.objects.count(), 0)

    def test_verify_rejects_non_public_scope(self) -> None:
        for scope in ("anything", "loopback"):
            response = self.client.post(
                "/api/verify",
                data=json.dumps({"target": "https://example.test", "scope": scope}),
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 400)
        self.assertEqual(Run.objects.count(), 0)

    def test_spa_serves_index_assets_and_rejects_traversal(self) -> None:
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "index.html").write_text("<html>app</html>", encoding="utf-8")
            (base / "favicon.svg").write_text("<svg/>", encoding="utf-8")
            (base / "assets").mkdir()
            (base / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
            with override_settings(SPA_DIR=base):
                index = self.client.get("/runs/example")
                self.assertEqual(index.status_code, 200)
                self.assertEqual(index.headers["Cache-Control"], "no-cache")
                asset = self.client.get("/static/spa/assets/app.js")
                self.assertEqual(asset.status_code, 200)
                self.assertIn("immutable", asset.headers["Cache-Control"])
                favicon = self.client.get("/favicon.ico")
                self.assertEqual(favicon.status_code, 200)
                traversal = self.client.get("/static/spa/../manage.py")
                self.assertEqual(traversal.status_code, 404)

    def test_admin_login_is_available(self) -> None:
        response = self.client.get("/admin/login/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "VulnCult Control")
        redirect = self.client.get("/admin")
        self.assertEqual(redirect.status_code, 302)
        self.assertEqual(redirect["Location"], "/admin/")

    @override_settings(SURFACE="site")
    def test_site_surface_hides_control_routes(self) -> None:
        for path in ("/admin", "/admin/", "/admin/login/", "/static/admin/css/base.css"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 404, path)
            self.assertEqual(response.headers["Cache-Control"], "no-store")

    @override_settings(SURFACE="admin")
    def test_admin_surface_serves_only_control(self) -> None:
        root = self.client.get("/")
        self.assertEqual(root.status_code, 302)
        self.assertEqual(root["Location"], "/admin/")
        for path in ("/api/health", "/runs/example", "/static/spa/assets/app.js"):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        self.assertEqual(self.client.get("/admin/login/").status_code, 200)

    def test_customer_session_can_still_open_staff_login(self) -> None:
        customer = get_user_model().objects.create_user(
            username="portal-customer@example.test",
            email="portal-customer@example.test",
            password="Correct-Horse-Battery-9",
        )
        self.client.force_login(customer)
        login = self.client.get("/admin/login/")
        self.assertEqual(login.status_code, 200)
        self.assertContains(login, "VulnCult Control")
        control = self.client.get("/admin/")
        self.assertEqual(control.status_code, 302)
        self.assertEqual(control["Location"], "/account?notice=staff-only")

    def test_plans_endpoint_exposes_seeded_catalog(self) -> None:
        response = self.client.get("/api/plans")
        self.assertEqual(response.status_code, 200)
        plans = response.json()["plans"]
        business = next(item for item in plans if item["slug"] == "business")
        self.assertEqual(business["price"], "$29")
        self.assertTrue(business["featured"])
        self.assertTrue(business["features"])

    def test_legal_documents_are_versioned_and_render(self) -> None:
        listing = self.client.get("/api/legal")
        self.assertEqual(listing.status_code, 200)
        data = listing.json()
        self.assertEqual(data["version"], "2026-10-23")
        slugs = {item["slug"] for item in data["documents"]}
        self.assertIn("terms", slugs)
        self.assertIn("refund", slugs)
        self.assertIn("privacy", slugs)
        self.assertIn("cookies", slugs)
        refund = self.client.get("/api/legal/refund")
        self.assertEqual(refund.status_code, 200)
        self.assertIn("Refund Policy", refund.json()["title"])
        detail = self.client.get("/api/legal/security")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("html", detail.json())
        missing = self.client.get("/api/legal/not-a-document")
        self.assertEqual(missing.status_code, 404)

    def test_security_txt_is_published(self) -> None:
        response = self.client.get("/.well-known/security.txt")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Contact: mailto:security@vulncult.com", response.content.decode())
        self.assertIn("Policy:", response.content.decode())

    def test_consent_controls_analytics(self) -> None:
        before = TrafficEvent.objects.count()
        page = self.client.get("/pricing")
        self.assertEqual(page.status_code, 200)
        self.assertFalse(page.cookies.get("vv_vid"))
        self.assertEqual(TrafficEvent.objects.count(), before)

        granted = self.client.post(
            "/api/consent",
            data=json.dumps({"analytics": True}),
            content_type="application/json",
        )
        self.assertEqual(granted.status_code, 200)
        self.assertEqual(granted.cookies["vv_consent"].value, "analytics")
        page = self.client.get("/pricing")
        self.assertTrue(page.cookies.get("vv_vid"))
        self.assertTrue(TrafficEvent.objects.filter(path="/pricing").exists())

        revoked = self.client.post(
            "/api/consent",
            data=json.dumps({"analytics": False}),
            content_type="application/json",
        )
        self.assertEqual(revoked.status_code, 200)
        self.assertEqual(revoked.cookies["vv_consent"].value, "essential")
        self.assertEqual(revoked.cookies["vv_vid"].value, "")

    def test_same_origin_rejects_cross_site_posts(self) -> None:
        response = self.client.post(
            "/api/consent",
            data=json.dumps({"analytics": True}),
            content_type="application/json",
            HTTP_ORIGIN="https://evil.example",
        )
        self.assertEqual(response.status_code, 403)
        self.assertIn("cross-origin", response.json()["error"])

    def test_oversized_api_body_is_rejected(self) -> None:
        response = self.client.post(
            "/api/consent",
            data="x" * 65537,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 413)

    def test_lead_capture_validates_and_persists(self) -> None:
        response = self.client.post(
            "/api/leads",
            data=json.dumps(
                {
                    "name": "Ada Lovelace",
                    "email": "ada@example.test",
                    "company": "Analytical Engines",
                    "plan": "business",
                    "message": "We need a baseline.",
                    "consent": True,
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201)
        lead = Lead.objects.get(email="ada@example.test")
        self.assertEqual(lead.plan.slug, "business")
        self.assertTrue(lead.consent)
        self.assertEqual(lead.consent_version, "2026-10-23")
        self.assertIsNotNone(lead.consent_at)

        missing_consent = self.client.post(
            "/api/leads",
            data=json.dumps({"name": "No Consent", "email": "no@example.test"}),
            content_type="application/json",
        )
        self.assertEqual(missing_consent.status_code, 400)
        self.assertFalse(Lead.objects.filter(email="no@example.test").exists())

    def test_consent_choices_are_recorded(self) -> None:
        granted = self.client.post(
            "/api/consent",
            data=json.dumps({"analytics": True}),
            content_type="application/json",
        )
        self.assertEqual(granted.status_code, 200)
        denied = self.client.post(
            "/api/consent",
            data=json.dumps({"analytics": False}),
            content_type="application/json",
        )
        self.assertEqual(denied.status_code, 200)
        self.assertEqual(
            list(ConsentRecord.objects.values_list("granted", flat=True)),
            [False, True],
        )

    def test_event_tracking_requires_consent(self) -> None:
        response = self.client.post(
            "/api/events",
            data=json.dumps({"name": "cta_click", "label": "Business", "path": "/pricing"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 202)
        self.assertFalse(response.json()["recorded"])
        self.assertFalse(
            TrafficEvent.objects.filter(kind=TrafficEvent.Kind.EVENT, event_name="cta_click").exists()
        )

    def test_event_tracking_accepts_only_known_events(self) -> None:
        self.client.cookies["vv_consent"] = "analytics"
        accepted = self.client.post(
            "/api/events",
            data=json.dumps({"name": "cta_click", "label": "Business", "path": "/pricing"}),
            content_type="application/json",
        )
        self.assertEqual(accepted.status_code, 202)
        event = TrafficEvent.objects.get(kind=TrafficEvent.Kind.EVENT, event_name="cta_click")
        self.assertEqual(event.label, "Business")

        rejected = self.client.post(
            "/api/events",
            data=json.dumps({"name": "arbitrary_event"}),
            content_type="application/json",
        )
        self.assertEqual(rejected.status_code, 400)

    def test_traffic_middleware_records_pages_and_skips_admin(self) -> None:
        self.client.cookies["vv_consent"] = "analytics"
        before = TrafficEvent.objects.count()
        response = self.client.get("/pricing")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.cookies.get("vv_vid"))
        self.assertGreater(TrafficEvent.objects.count(), before)
        page = TrafficEvent.objects.filter(kind=TrafficEvent.Kind.PAGE, path="/pricing").first()
        self.assertIsNotNone(page)
        self.assertFalse(page.is_bot)

        before_admin = TrafficEvent.objects.count()
        self.client.get("/admin/login/")
        self.assertEqual(TrafficEvent.objects.count(), before_admin)


class EnvironmentFileTests(SimpleTestCase):
    def test_env_file_loading_and_process_precedence(self) -> None:
        from server.env import load_env_file

        names = ["VV_ENV_TEST_NEW", "VV_ENV_TEST_SET", "VV_ENV_TEST_QUOTED"]
        for name in names:
            os.environ.pop(name, None)
        try:
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / ".env"
                path.write_text(
                    "# comment\n"
                    "VV_ENV_TEST_NEW=from-file\n"
                    "VV_ENV_TEST_SET=file-value\n"
                    "export VV_ENV_TEST_QUOTED='quoted value' # trailing\n"
                    "INVALID-KEY=ignored\n"
                )
                with patch.dict(os.environ, {"VV_ENV_TEST_SET": "process-value"}):
                    load_env_file(path)
                    self.assertEqual(os.environ["VV_ENV_TEST_NEW"], "from-file")
                    self.assertEqual(os.environ["VV_ENV_TEST_SET"], "process-value")
                    self.assertEqual(os.environ["VV_ENV_TEST_QUOTED"], "quoted value")
                    self.assertNotIn("INVALID-KEY", os.environ)
        finally:
            for name in names:
                os.environ.pop(name, None)


class DatabaseConfigTests(SimpleTestCase):
    def test_defaults_to_sqlite(self) -> None:
        config = database_config("", "/tmp/vulncult.sqlite3")
        self.assertEqual(config["ENGINE"], "django.db.backends.sqlite3")
        self.assertEqual(config["NAME"], "/tmp/vulncult.sqlite3")
        self.assertEqual(config["OPTIONS"]["timeout"], 20)

    def test_postgres_url_builds_django_config(self) -> None:
        config = database_config(
            "postgresql://vuln:p%40ss@db.example:5432/vulncult"
            "?sslmode=require&application_name=portal",
            "/tmp/vulncult.sqlite3",
            30,
        )
        self.assertEqual(config["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual(config["NAME"], "vulncult")
        self.assertEqual(config["USER"], "vuln")
        self.assertEqual(config["PASSWORD"], "p@ss")
        self.assertEqual(config["HOST"], "db.example")
        self.assertEqual(config["PORT"], "5432")
        self.assertEqual(config["CONN_MAX_AGE"], 30)
        self.assertTrue(config["CONN_HEALTH_CHECKS"])
        self.assertEqual(
            config["OPTIONS"],
            {"sslmode": "require", "application_name": "portal"},
        )

    def test_invalid_database_url_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            database_config("mysql://localhost/vulncult", "/tmp/vulncult.sqlite3")

    def test_postgres_scheme_alias_builds_django_config(self) -> None:
        config = database_config(
            "postgres://vuln:p%40ss@db.example:5432/vulncult?sslmode=require",
            "/tmp/vulncult.sqlite3",
            30,
        )
        self.assertEqual(config["ENGINE"], "django.db.backends.postgresql")
        self.assertEqual(config["NAME"], "vulncult")
        self.assertEqual(config["CONN_MAX_AGE"], 30)

    def test_sqlite_url_builds_django_config(self) -> None:
        config = database_config(
            "sqlite:////tmp/neon-migration.sqlite3",
            "/tmp/vulncult.sqlite3",
        )
        self.assertEqual(config["ENGINE"], "django.db.backends.sqlite3")
        self.assertEqual(config["NAME"], "/tmp/neon-migration.sqlite3")

    def test_libsql_url_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            database_config(
                "libsql://db.example.turso.io?authToken=secret",
                "/tmp/vulncult.sqlite3",
            )


class NormalizedRunDetailTests(TestCase):
    def test_save_run_persists_and_refreshes_checks_and_findings(self) -> None:
        run = save_run(report("normalized-one"))
        check = CheckResult.objects.get(run=run, check_id="version")
        self.assertEqual(check.status, "fail")
        self.assertEqual(check.severity, "critical")
        self.assertTrue(check.is_finding)
        finding = Finding.objects.get(run=run, check_id="version")
        self.assertEqual(finding.severity, "critical")

        updated = report("normalized-one")
        updated["checks"].append(
            {
                "id": "tls",
                "title": "TLS configuration",
                "status": "pass",
                "severity": "info",
                "summary": "TLS is healthy.",
            }
        )
        save_run(updated)
        self.assertEqual(CheckResult.objects.filter(run=run).count(), 2)
        self.assertEqual(Finding.objects.filter(run=run).count(), 1)
        self.assertTrue(CheckResult.objects.filter(run=run, check_id="tls", is_finding=False).exists())

    def test_backfill_command_rebuilds_rows(self) -> None:
        run = save_run(report("normalized-backfill"))
        CheckResult.objects.filter(run=run).delete()
        self.assertEqual(CheckResult.objects.filter(run=run).count(), 0)
        call_command("backfill_run_details", "--run", run.id)
        self.assertEqual(CheckResult.objects.filter(run=run).count(), 1)
        self.assertEqual(Finding.objects.filter(run=run).count(), 1)

    def test_sanitize_runs_command_redacts_existing_rows(self) -> None:
        run = Run.objects.create(
            id="raw-secret-run",
            target="https://example.test",
            created_at=timezone.now(),
            report={
                "id": "raw-secret-run",
                "meta": {"set_cookie": ["PHPSESSID=live-secret"]},
            },
        )
        call_command("sanitize_runs", stdout=StringIO())
        run.refresh_from_db()
        self.assertNotIn("live-secret", json.dumps(run.report))
        self.assertIn("PHPSESSID=[redacted]", json.dumps(run.report))


class AccountApiTests(TestCase):
    password = "Correct-Horse-Battery-9"

    def setUp(self) -> None:
        from scanner.services import auth_limiter, key_limiter, login_limiter

        auth_limiter.reset("127.0.0.1")
        key_limiter.reset("127.0.0.1")
        login_limiter.reset("login:grace@example.test")
    registration = {
        "name": "Grace Hopper",
        "email": "grace@example.test",
        "company": "Compilers Inc",
        "password": password,
        "consent": True,
    }

    def register(self, **overrides):
        payload = {**self.registration, **overrides}
        return self.client.post(
            "/api/auth/register",
            data=json.dumps(payload),
            content_type="application/json",
        )

    def test_registration_uses_background_verification_email(self) -> None:
        with patch("scanner.accounts.transaction.on_commit") as on_commit:
            response = self.register(email="async-email@example.test")
        self.assertEqual(response.status_code, 201)
        callback = on_commit.call_args.args[0]
        with patch("scanner.accounts.send_verification_email") as send_verification:
            with patch("scanner.accounts.threading.Thread") as thread:
                callback()
        thread.assert_called_once()
        send_verification.assert_not_called()

    def test_registration_creates_account_and_profile(self) -> None:
        response = self.register()
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.json()["authenticated"])
        user = get_user_model().objects.get(email="grace@example.test")
        self.assertEqual(user.first_name, "Grace Hopper")
        self.assertTrue(CustomerProfile.objects.filter(user=user).exists())
        self.assertEqual(CustomerProfile.objects.get(user=user).terms_version, "2026-10-23")
        session = self.client.get("/api/auth/session")
        self.assertTrue(session.json()["authenticated"])
        self.assertFalse(session.json()["entitlements"]["full_report"])
        self.assertEqual(session.json()["entitlements"]["plan_name"], "Free")
        self.assertIn("csrftoken", session.cookies)

    def test_registration_validates_consent_and_duplicate_email(self) -> None:
        missing = self.register(consent=False)
        self.assertEqual(missing.status_code, 400)
        self.assertFalse(get_user_model().objects.filter(email="grace@example.test").exists())
        self.assertEqual(self.register().status_code, 201)
        duplicate = self.register()
        self.assertEqual(duplicate.status_code, 409)

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_email_verification_flow(self) -> None:
        from django.core import mail

        with patch("scanner.accounts.threading.Thread") as thread_cls:
            def run_inline(target, args, daemon):
                mock = MagicMock()
                mock.start.side_effect = lambda: target(*args)
                return mock

            thread_cls.side_effect = run_inline
            with self.captureOnCommitCallbacks(execute=True):
                response = self.register()
        self.assertEqual(response.status_code, 201)
        self.assertFalse(response.json()["user"]["email_verified"])
        self.assertEqual(len(mail.outbox), 1)
        link = next(
            line
            for line in mail.outbox[0].body.splitlines()
            if line.startswith("http://") and "/verify-email?" in line
        )
        token = parse_qs(urlsplit(link).query)["token"][0]
        verified = self.client.post(
            "/api/auth/email-verification/confirm",
            data=json.dumps({"token": token}),
            content_type="application/json",
        )
        self.assertEqual(verified.status_code, 200)
        self.assertTrue(verified.json()["email_verified"])
        user = get_user_model().objects.get(email="grace@example.test")
        self.assertIsNotNone(CustomerProfile.objects.get(user=user).email_verified_at)
        account = self.client.get("/api/account")
        self.assertTrue(account.json()["user"]["email_verified"])
        self.assertTrue(account.json()["profile"]["email_verified"])
        resent = self.client.post(
            "/api/auth/email-verification",
            data="{}",
            content_type="application/json",
        )
        self.assertEqual(resent.status_code, 200)
        self.assertTrue(resent.json()["email_verified"])
        self.assertEqual(len(mail.outbox), 1)
        invalid = self.client.post(
            "/api/auth/email-verification/confirm",
            data=json.dumps({"token": "not-a-real-token"}),
            content_type="application/json",
        )
        self.assertEqual(invalid.status_code, 400)

    def test_login_and_logout(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        self.assertEqual(self.client.post("/api/auth/logout", data="{}", content_type="application/json").status_code, 200)
        self.assertFalse(self.client.get("/api/auth/session").json()["authenticated"])
        bad = self.client.post(
            "/api/auth/login",
            data=json.dumps({"email": "grace@example.test", "password": "wrong-password"}),
            content_type="application/json",
        )
        self.assertEqual(bad.status_code, 401)
        good = self.client.post(
            "/api/auth/login",
            data=json.dumps({"email": "grace@example.test", "password": self.password}),
            content_type="application/json",
        )
        self.assertEqual(good.status_code, 200)
        self.assertTrue(good.json()["authenticated"])

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_password_reset_flow(self) -> None:
        from django.core import mail

        self.assertEqual(self.register().status_code, 201)
        self.client.logout()
        unknown = self.client.post(
            "/api/auth/password-reset",
            data=json.dumps({"email": "nobody@example.test"}),
            content_type="application/json",
        )
        self.assertEqual(unknown.status_code, 202)
        self.assertEqual(len(mail.outbox), 0)
        requested = self.client.post(
            "/api/auth/password-reset",
            data=json.dumps({"email": "grace@example.test"}),
            content_type="application/json",
        )
        self.assertEqual(requested.status_code, 202)
        self.assertEqual(len(mail.outbox), 1)
        link = next(
            line
            for line in mail.outbox[0].body.splitlines()
            if line.startswith("http://") and "/reset-password?" in line
        )
        query = parse_qs(urlsplit(link).query)
        uid = query["uid"][0]
        token = query["token"][0]
        weak = self.client.post(
            "/api/auth/password-reset/confirm",
            data=json.dumps({"uid": uid, "token": token, "password": "short"}),
            content_type="application/json",
        )
        self.assertEqual(weak.status_code, 400)
        new_password = "New-Password-123!"
        confirmed = self.client.post(
            "/api/auth/password-reset/confirm",
            data=json.dumps({"uid": uid, "token": token, "password": new_password}),
            content_type="application/json",
        )
        self.assertEqual(confirmed.status_code, 200)
        reused = self.client.post(
            "/api/auth/password-reset/confirm",
            data=json.dumps({"uid": uid, "token": token, "password": new_password}),
            content_type="application/json",
        )
        self.assertEqual(reused.status_code, 400)
        old_login = self.client.post(
            "/api/auth/login",
            data=json.dumps({"email": "grace@example.test", "password": self.password}),
            content_type="application/json",
        )
        self.assertEqual(old_login.status_code, 401)
        new_login = self.client.post(
            "/api/auth/login",
            data=json.dumps({"email": "grace@example.test", "password": new_password}),
            content_type="application/json",
        )
        self.assertEqual(new_login.status_code, 200)

    def test_registration_records_consent(self) -> None:
        self.assertEqual(self.register(marketing_opt_in=True).status_code, 201)
        records = list(
            ConsentRecord.objects.order_by("kind").values_list("kind", "granted")
        )
        self.assertEqual(
            records,
            [("marketing", True), ("terms", True)],
        )

    def test_account_deletion_removes_reports_and_account(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        user = get_user_model().objects.get(email="grace@example.test")
        subscribe(user)
        save_run(report("delete-me"), owner=user)
        wrong = self.client.post(
            "/api/account/delete",
            data=json.dumps({"password": "wrong-password", "confirm": user.email}),
            content_type="application/json",
        )
        self.assertEqual(wrong.status_code, 400)
        deleted = self.client.post(
            "/api/account/delete",
            data=json.dumps({"password": self.password, "confirm": user.email}),
            content_type="application/json",
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse(get_user_model().objects.filter(email="grace@example.test").exists())
        self.assertFalse(Run.objects.filter(id="delete-me").exists())
        self.assertFalse(Subscription.objects.filter(contact_email="grace@example.test").exists())

    def test_account_deletion_blocks_when_paystack_cannot_cancel(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        user = get_user_model().objects.get(email="grace@example.test")
        subscribe(
            user,
            provider_subscription_id="SUB_example",
            provider_email_token="token",
        )
        with patch("scanner.accounts.cancel_paystack_subscription", return_value=False):
            blocked = self.client.post(
                "/api/account/delete",
                data=json.dumps({"password": self.password, "confirm": user.email}),
                content_type="application/json",
            )
        self.assertEqual(blocked.status_code, 409)
        self.assertEqual(blocked.json()["code"], "cancellation_unavailable")
        self.assertTrue(get_user_model().objects.filter(pk=user.pk).exists())

    def test_login_accepts_email_when_username_differs(self) -> None:
        user = get_user_model().objects.create_user(
            username="operator",
            email="operator@example.test",
            password=self.password,
        )
        response = self.client.post(
            "/api/auth/login",
            data=json.dumps({"email": "operator@example.test", "password": self.password}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["user"]["email"], user.email)

    def test_key_is_returned_once_and_stored_hashed(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        subscribe(get_user_model().objects.get(email="grace@example.test"))
        created = self.client.post(
            "/api/account/keys",
            data=json.dumps({"name": "CI"}),
            content_type="application/json",
        )
        self.assertEqual(created.status_code, 201)
        payload = created.json()
        self.assertTrue(payload["secret"].startswith("vc_live_"))
        self.assertNotIn(payload["secret"], json.dumps(payload["key"]))
        key = ApiKey.objects.get(id=payload["key"]["id"])
        self.assertNotEqual(key.key_hash, payload["secret"])
        self.assertEqual(key.key_hash, ApiKey.hash_key(payload["secret"]))
        self.assertEqual(key.name, "CI")
        account = self.client.get("/api/account")
        self.assertEqual(account.status_code, 200)
        self.assertEqual(account.json()["keys"][0]["prefix"], key.prefix)
        self.assertNotIn("secret", account.json()["keys"][0])

    def test_api_key_expiry_and_capacity(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        subscribe(get_user_model().objects.get(email="grace@example.test"))
        invalid = self.client.post(
            "/api/account/keys",
            data=json.dumps({"name": "Too long", "expires_in_days": 366}),
            content_type="application/json",
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertIn("between 1 and 365", invalid.json()["error"])
        for index in range(5):
            created = self.client.post(
                "/api/account/keys",
                data=json.dumps({"name": f"Key {index}", "expires_in_days": 30}),
                content_type="application/json",
            )
            self.assertEqual(created.status_code, 201)
            self.assertIsNotNone(created.json()["key"]["expires_at"])
        full = self.client.post(
            "/api/account/keys",
            data=json.dumps({"name": "Overflow"}),
            content_type="application/json",
        )
        self.assertEqual(full.status_code, 409)
        expired = ApiKey.objects.filter(user__email="grace@example.test").first()
        expired.expires_at = timezone.now() - timedelta(minutes=1)
        expired.save(update_fields=["expires_at"])
        allowed = self.client.post(
            "/api/account/keys",
            data=json.dumps({"name": "Replacement", "expires_in_days": 1}),
            content_type="application/json",
        )
        self.assertEqual(allowed.status_code, 201)
        self.assertEqual(allowed.json()["key"]["name"], "Replacement")

    def test_api_keys_require_an_active_subscription(self) -> None:
        self.assertEqual(self.register().status_code, 201)
        denied = self.client.post(
            "/api/account/keys",
            data=json.dumps({"name": "CI"}),
            content_type="application/json",
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json()["code"], "subscription_required")
        user = get_user_model().objects.get(email="grace@example.test")
        subscribe(user)
        allowed = self.client.post(
            "/api/account/keys",
            data=json.dumps({"name": "CI"}),
            content_type="application/json",
        )
        self.assertEqual(allowed.status_code, 201)

    @patch("scanner.views.run_verification")
    def test_api_key_runs_assessment_and_records_usage(self, run_verification) -> None:
        user = get_user_model().objects.create_user(
            username="dev@example.test", email="dev@example.test", password=self.password
        )
        subscribe(user)
        key, secret = ApiKey.issue(user, monthly_limit=10)
        run_verification.return_value = report("api-run")
        response = self.client.post(
            "/api/v1/verify",
            data=json.dumps({"target": "https://example.test", "authorized": True}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {secret}",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["X-RateLimit-Limit"], "10")
        self.assertTrue(ApiRequest.objects.filter(key=key, status_code=200).exists())
        run = Run.objects.get(id="api-run")
        self.assertEqual(run.owner, user)

    def test_report_api_is_scoped_to_key_owner(self) -> None:
        owner = get_user_model().objects.create_user(username="owner@example.test", password=self.password)
        other = get_user_model().objects.create_user(username="other@example.test", password=self.password)
        subscribe(owner)
        subscribe(other)
        _, owner_secret = ApiKey.issue(owner)
        _, other_secret = ApiKey.issue(other)
        save_run(report("owned-run"), owner=owner)
        allowed = self.client.get(
            "/api/v1/runs/owned-run",
            HTTP_AUTHORIZATION=f"Bearer {owner_secret}",
        )
        self.assertEqual(allowed.status_code, 200)
        self.assertTrue(allowed.json()["access"]["full_report"])
        self.assertEqual(allowed["Cache-Control"], "no-store")
        self.assertIn("X-RateLimit-Limit", allowed)
        denied = self.client.get(
            "/api/v1/runs/owned-run",
            HTTP_AUTHORIZATION=f"Bearer {other_secret}",
        )
        self.assertEqual(denied.status_code, 404)
        self.assertEqual(self.client.get("/api/v1/runs/owned-run").status_code, 401)

    def test_key_quota_and_revocation(self) -> None:
        user = get_user_model().objects.create_user(username="quota@example.test", password=self.password)
        subscribe(user)
        key, secret = ApiKey.issue(user, monthly_limit=1)
        with patch("scanner.views.run_verification", return_value=report("quota-run")):
            first = self.client.post(
                "/api/v1/verify",
                data=json.dumps({"target": "https://example.test", "authorized": True}),
                content_type="application/json",
                HTTP_AUTHORIZATION=f"Bearer {secret}",
            )
        self.assertEqual(first.status_code, 200)
        second = self.client.post(
            "/api/v1/verify",
            data=json.dumps({"target": "https://example.test", "authorized": True}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {secret}",
        )
        self.assertEqual(second.status_code, 429)
        self.assertEqual(second.json()["code"], "quota_exceeded")

        self.client.force_login(user)
        revoked = self.client.post(
            f"/api/account/keys/{key.id}/revoke",
            data="{}",
            content_type="application/json",
        )
        self.assertEqual(revoked.status_code, 200)
        denied = self.client.get("/api/v1/usage", HTTP_AUTHORIZATION=f"Bearer {secret}")
        self.assertEqual(denied.status_code, 401)

    def test_invalid_and_missing_keys_are_rejected(self) -> None:
        self.assertEqual(self.client.get("/api/v1/usage").status_code, 401)
        self.assertEqual(
            self.client.get("/api/v1/usage", HTTP_AUTHORIZATION="Bearer not-a-key").status_code,
            401,
        )
        user = get_user_model().objects.create_user(username="usage@example.test", password=self.password)
        subscribe(user)
        key, secret = ApiKey.issue(user)
        allowed = self.client.get("/api/v1/usage", HTTP_AUTHORIZATION=f"Bearer {secret}")
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(allowed.json()["key"]["prefix"], key.prefix)
        self.assertIn("X-RateLimit-Limit", allowed)
        self.assertIn("X-RateLimit-Remaining", allowed)
        self.assertEqual(allowed["Cache-Control"], "no-store")
        self.assertEqual(ApiRequest.objects.filter(key=key).count(), 1)


@override_settings(ASSESSMENT_AUTOSTART=False)
class AssessmentJobTests(TestCase):
    password = "Correct-Horse-Battery-9"

    def setUp(self) -> None:
        self.user = get_user_model().objects.create_user(
            username="jobs@example.test",
            email="jobs@example.test",
            password=self.password,
            first_name="Job Runner",
        )
        subscribe(self.user)
        self.client.force_login(self.user)

    def _payload(self, **overrides):
        return {
            "target": "https://example.com",
            "profile": "web",
            "authorized": True,
            "authorization_reference": "SOW-42",
            **overrides,
        }

    def _post(self, **overrides):
        return self.client.post(
            "/api/account/assessments",
            data=json.dumps(self._payload(**overrides)),
            content_type="application/json",
        )

    def test_requires_authentication_and_authorization(self) -> None:
        self.client.logout()
        self.assertEqual(self._post().status_code, 401)
        self.client.force_login(self.user)
        self.assertEqual(self._post(authorized=False).status_code, 400)
        self.assertEqual(self._post(profile="missing").status_code, 400)
        self.assertEqual(
            self._post(modules=["headers", "unknown"]).status_code,
            400,
        )

    @patch("scanner.assessments.start_assessment")
    def test_missing_authorization_reference_is_generated(self, start_assessment) -> None:
        response = self._post(authorization_reference="")
        self.assertEqual(response.status_code, 202)
        job = AssessmentJob.objects.get(pk=response.json()["id"])
        self.assertTrue(
            job.payload["authorization_reference"].startswith(
                f"attestation-user-{self.user.pk}-"
            )
        )
        start_assessment.assert_called_once_with(str(job.id))

    def test_job_runs_and_stores_report(self) -> None:
        created = self._post()
        self.assertEqual(created.status_code, 202)
        body = created.json()
        self.assertEqual(body["status"], "queued")
        self.assertEqual(body["progress"], 0)

        run = Run.objects.create(
            id="job-run-one",
            target="https://example.com",
            created_at=timezone.now(),
            report={"id": "job-run-one"},
        )
        with (
            patch(
                "scanner.jobs.run_verification",
                return_value={
                    "id": "job-run-one",
                    "target": "https://example.com",
                    "created_at": timezone.now().isoformat(),
                    "summary": {"risk": "info", "counts": {"findings": 0}},
                },
            ) as verify,
            patch("scanner.jobs.build_orchestration", return_value={}),
            patch("scanner.jobs.save_run", return_value=run) as save,
        ):
            from scanner.jobs import run_assessment_job

            run_assessment_job(body["id"])

        job = AssessmentJob.objects.get(pk=body["id"])
        self.assertEqual(job.status, AssessmentJob.Status.SUCCEEDED)
        self.assertEqual(job.progress, 100)
        self.assertEqual(job.stage, "Complete")
        self.assertEqual(job.run_id, run.id)
        verify.assert_called_once()
        self.assertEqual(verify.call_args.kwargs["profile"], "web")
        self.assertEqual(verify.call_args.kwargs["authorized"], True)
        self.assertEqual(verify.call_args.kwargs["authorization_reference"], "SOW-42")
        report = save.call_args.args[0]
        self.assertTrue(report["authorization"]["attested"])
        self.assertEqual(report["authorization"]["reference"], "SOW-42")

        status = self.client.get(f"/api/account/assessments/{body['id']}")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.json()["run_id"], run.id)

    def test_other_users_cannot_read_jobs(self) -> None:
        created = self._post()
        other = get_user_model().objects.create_user(
            username="other-jobs@example.test",
            email="other-jobs@example.test",
            password=self.password,
        )
        self.client.force_login(other)
        response = self.client.get(f"/api/account/assessments/{created.json()['id']}")
        self.assertEqual(response.status_code, 404)

    def test_free_accounts_cannot_queue_jobs(self) -> None:
        free = get_user_model().objects.create_user(
            username="free-jobs@example.test",
            email="free-jobs@example.test",
            password=self.password,
        )
        self.client.force_login(free)
        response = self._post()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "subscription_required")

    def test_stale_running_jobs_are_requeued_for_workers(self) -> None:
        from scanner.jobs import process_queued_jobs

        job = AssessmentJob.objects.create(
            owner=self.user,
            target="https://example.com",
            profile="web",
            status=AssessmentJob.Status.RUNNING,
            stage="Running checks",
            started_at=timezone.now() - timedelta(seconds=901),
        )
        with patch("scanner.jobs.run_assessment_job") as run:
            processed = process_queued_jobs()
        self.assertEqual(processed, 1)
        job.refresh_from_db()
        self.assertEqual(job.status, AssessmentJob.Status.QUEUED)
        self.assertEqual(job.stage, "Requeued after interruption")
        run.assert_called_once_with(str(job.id))


class AdminExperienceTests(TestCase):
    def setUp(self) -> None:
        self.user = get_user_model().objects.create_superuser(
            username="operator",
            email="operator@example.test",
            password="test-password",
        )
        self.client.force_login(self.user)

    def test_dashboard_renders_live_metrics(self) -> None:
        Advisory.objects.create(
            cve_id="CVE-2099-7001",
            title="Critical dashboard issue",
            severity="critical",
            known_exploited=True,
            status=Advisory.Status.IMPORTED,
        )
        response = self.client.get("/admin/", HTTP_HOST="localhost")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "<h1>Operations</h1>", html=True)
        self.assertContains(response, "Intelligence coverage")
        # The unchecked known-exploited CVE is surfaced as work to do.
        self.assertContains(response, "Known-exploited CVEs without a detection check")
        self.assertContains(response, "vulncult-admin.css")
        self.assertContains(response, "Monthly recurring revenue")
        self.assertContains(response, "Recent activity")

    def test_business_control_renders_revenue_and_pipeline(self) -> None:
        plan = Plan.objects.get(slug="business")
        Lead.objects.create(
            name="Grace Hopper",
            email="grace@example.test",
            company="Compilers Inc",
            plan=plan,
            estimated_value="790.00",
            status=Lead.Status.QUALIFIED,
        )
        org = Organization.objects.create(
            name="Compilers Inc",
            slug="compilers-inc",
            owner=self.user,
            status=Organization.Status.ACTIVE,
        )
        Subscription.objects.create(
            organization=org,
            contact_email="grace@example.test",
            plan=plan,
            monthly_amount="79.00",
            currency="USD",
            status=Subscription.Status.ACTIVE,
            provider="paystack",
        )
        BillingRecord.objects.create(amount="79.00", description="Business monthly", paid_on="2026-10-01")
        response = self.client.get("/admin/business/", HTTP_HOST="localhost")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "<h1>Business</h1>", html=True)
        self.assertContains(response, "Sales pipeline")
        self.assertContains(response, "Compilers Inc")
        self.assertContains(response, "Grace Hopper")
        self.assertContains(response, "$79")

    def test_traffic_control_renders_usage_and_events(self) -> None:
        TrafficEvent.objects.create(
            kind=TrafficEvent.Kind.PAGE,
            path="/pricing",
            status_code=200,
            visitor_hash="visitor-one",
        )
        TrafficEvent.objects.create(
            kind=TrafficEvent.Kind.API,
            path="/api/advisories",
            status_code=200,
            duration_ms=12,
            visitor_hash="visitor-one",
        )
        response = self.client.get("/admin/traffic/", HTTP_HOST="localhost")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "<h1>Traffic</h1>", html=True)
        self.assertContains(response, "/pricing")
        self.assertContains(response, "API responses")
        self.assertContains(response, "vcd-heat-cell")

    def test_dashboard_time_frame_is_selectable_and_remembered(self) -> None:
        response = self.client.get("/admin/traffic/?period=90", HTTP_HOST="localhost")
        self.assertContains(response, "Page views, last 90 days")
        self.assertEqual(response.context["traffic"]["range_days"], 90)
        # Switching dashboards keeps the chosen time frame for the session.
        overview = self.client.get("/admin/", HTTP_HOST="localhost")
        self.assertEqual(overview.context["dashboard"]["period_days"], 90)
        self.assertContains(overview, "Assessments, last 90 days")
        business = self.client.get("/admin/business/?period=7", HTTP_HOST="localhost")
        self.assertEqual(business.context["business"]["period_days"], 7)
        self.assertContains(business, "Collected, 7 days")
        # Unknown values fall back to the remembered choice.
        bad = self.client.get("/admin/traffic/?period=5000", HTTP_HOST="localhost")
        self.assertEqual(bad.context["traffic"]["range_days"], 7)

    def test_chat_persists_messages_and_serializes_api(self) -> None:
        page = self.client.get("/admin/ops-chat/", HTTP_HOST="localhost")
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, "Operator chat")

        created = self.client.post(
            "/admin/ops-chat/messages/",
            data=json.dumps({"body": "Review the advisory queue."}),
            content_type="application/json",
            HTTP_HOST="localhost",
        )
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.json()["message"]["author"], "operator")
        self.assertEqual(AdminChatMessage.objects.count(), 1)

        listing = self.client.get("/admin/ops-chat/messages/", HTTP_HOST="localhost")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()["messages"][0]["body"], "Review the advisory queue.")

    def test_custom_admin_assets_are_served(self) -> None:
        css = self.client.get("/static/admin/vulncult-admin.css", HTTP_HOST="localhost")
        self.assertEqual(css.status_code, 200)
        self.assertIn("text/css", css["Content-Type"])
        js = self.client.get("/static/admin/vulncult-chat.js", HTTP_HOST="localhost")
        self.assertEqual(js.status_code, 200)
        self.assertIn("javascript", js["Content-Type"])
        phosphor = self.client.get(
            "/static/admin/phosphor/style.css", HTTP_HOST="localhost"
        )
        self.assertEqual(phosphor.status_code, 200)
        self.assertIn("Phosphor", b"".join(phosphor.streaming_content).decode())


class AdminModelAdminTests(TestCase):
    def setUp(self) -> None:
        self.user = get_user_model().objects.create_superuser(
            username="admin-model-operator",
            email="admin-model-operator@example.test",
            password="test-password",
        )
        self.client.force_login(self.user)

    def _business_plan(self):
        plan = Plan.objects.filter(slug="business").first()
        if plan is None:
            plan = Plan.objects.create(
                name="Business",
                slug="business",
                monthly_price="79.00",
            )
        return plan

    def _post_bulk_subscription_action(self, user, follow=False):
        return self.client.post(
            "/admin/auth/user/",
            {
                "action": "create_subscription_for_user",
                "_selected_action": [str(user.pk)],
            },
            HTTP_HOST="localhost",
            follow=follow,
        )

    def test_bulk_subscription_action_provisions_organization_and_subscription(self) -> None:
        plan = self._business_plan()
        target = get_user_model().objects.create_user(
            username="bulk-subscriber",
            email="bulk-subscriber@example.test",
            password="test-password",
        )

        response = self._post_bulk_subscription_action(target)

        self.assertEqual(response.status_code, 302)
        organization = Organization.objects.get(owner=target)
        self.assertTrue(
            OrganizationMembership.objects.filter(
                organization=organization,
                user=target,
                role=OrganizationMembership.Role.OWNER,
                status=OrganizationMembership.Status.ACTIVE,
            ).exists()
        )
        self.assertTrue(
            Subscription.objects.filter(
                organization=organization,
                plan=plan,
                status=Subscription.Status.ACTIVE,
            ).exists()
        )

    def test_bulk_subscription_action_reuses_an_existing_organization(self) -> None:
        plan = self._business_plan()
        target = get_user_model().objects.create_user(
            username="existing-org-subscriber",
            email="existing-org-subscriber@example.test",
            password="test-password",
        )
        Organization.objects.create(
            name="Existing Org",
            slug="existing-org",
            owner=target,
            status=Organization.Status.ACTIVE,
        )
        Organization.objects.create(
            name="Second Org",
            slug="second-org",
            owner=target,
            status=Organization.Status.ACTIVE,
        )

        response = self._post_bulk_subscription_action(target)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(Organization.objects.filter(owner=target).count(), 2)
        self.assertEqual(
            Subscription.objects.filter(
                organization__owner=target,
                plan=plan,
            ).count(),
            1,
        )

    def test_bulk_subscription_action_reports_missing_plan(self) -> None:
        Plan.objects.filter(slug="business").delete()
        target = get_user_model().objects.create_user(
            username="missing-plan-subscriber",
            email="missing-plan-subscriber@example.test",
            password="test-password",
        )

        response = self._post_bulk_subscription_action(target, follow=True)

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Business plan not found")
        self.assertFalse(Organization.objects.filter(owner=target).exists())

    def test_operational_models_are_registered_read_only(self) -> None:
        from scanner.admin_site import admin_site
        from scanner.models import (
            Asset,
            AuditLog,
            FindingException,
            ScanSchedule,
            SsoConnection,
            WebhookDelivery,
            WebhookSubscription,
        )

        for model in (
            Asset,
            AuditLog,
            FindingException,
            ScanSchedule,
            SsoConnection,
            WebhookDelivery,
            WebhookSubscription,
        ):
            with self.subTest(model=model.__name__):
                self.assertIn(model, admin_site._registry)
                model_admin = admin_site._registry[model]
                self.assertFalse(model_admin.has_add_permission(None))
                self.assertFalse(model_admin.has_change_permission(None))
                self.assertFalse(model_admin.has_delete_permission(None))

    def test_audit_admins_disallow_delete(self) -> None:
        from scanner.admin_site import admin_site
        from scanner.models import (
            AdminChatMessage,
            ApiKey,
            ApiRequest,
            CheckoutIntent,
            ConsentRecord,
            PaymentEvent,
            TrafficEvent,
        )

        for model in (
            AdminChatMessage,
            ApiKey,
            ApiRequest,
            CheckoutIntent,
            ConsentRecord,
            PaymentEvent,
            TrafficEvent,
        ):
            with self.subTest(model=model.__name__):
                self.assertFalse(
                    admin_site._registry[model].has_delete_permission(None)
                )


class NvdParserTests(SimpleTestCase):
    def test_parses_cross_product_metadata_and_ranges(self) -> None:
        item = {
            "cve": {
                "id": "CVE-2099-12345",
                "published": "2099-01-02T03:04:05.000",
                "lastModified": "2099-01-03T03:04:05.000",
                "descriptions": [{"lang": "en", "value": "Example remote code execution issue."}],
                "affected": [
                    {
                        "affectedData": [
                            {
                                "vendor": "Example Vendor",
                                "product": "Example Gateway",
                                "versions": [
                                    {"version": "2.0", "lessThan": "2.4.1", "status": "affected"}
                                ],
                            }
                        ]
                    }
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            },
                        }
                    ]
                },
                "weaknesses": [{"description": [{"value": "CWE-78"}]}],
                "references": [{"url": "https://example.test/advisory"}],
                "cisaExploitAdd": "2099-01-04",
            }
        }
        parsed = parse_cve(item)
        assert parsed is not None
        self.assertEqual(parsed["cve_id"], "CVE-2099-12345")
        self.assertEqual(parsed["severity"], "critical")
        self.assertEqual(parsed["products"], ["Example Vendor: Example Gateway"])
        self.assertEqual(parsed["fixed_versions"], ["2.4.1"])
        self.assertTrue(parsed["known_exploited"])
        self.assertEqual(parsed["cwe_ids"], ["CWE-78"])


class AdvisoryApiTests(TestCase):
    def setUp(self) -> None:
        Advisory.objects.create(
            cve_id="CVE-2099-0001",
            title="Critical edge issue",
            description="A critical vulnerability.",
            severity="critical",
            known_exploited=True,
            status=Advisory.Status.REVIEWED,
            products=["Example:Edge"],
        )
        Advisory.objects.create(
            cve_id="CVE-2099-0002",
            title="Medium application issue",
            description="A medium vulnerability.",
            severity="medium",
            status=Advisory.Status.IMPORTED,
            products=["Example:App"],
        )

    def test_list_uses_bounded_query_count(self) -> None:
        with self.assertNumQueries(4):
            response = self.client.get("/api/advisories", {"limit": 3})
        self.assertEqual(response.status_code, 200)

    def test_list_filters_and_detail(self) -> None:
        listing = self.client.get("/api/advisories")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()["count"], 2)
        self.assertEqual(listing.json()["stats"]["total"], 2)
        self.assertEqual(listing.json()["stats"]["known_exploited"], 1)
        self.assertEqual(listing.json()["stats"]["severity_counts"]["critical"], 1)
        self.assertEqual(listing.json()["stats"]["severity_counts"]["medium"], 1)

        filtered = self.client.get("/api/advisories", {"severity": "critical", "known_exploited": "true"})
        self.assertEqual(filtered.json()["count"], 1)
        self.assertEqual(filtered.json()["results"][0]["cve_id"], "CVE-2099-0001")

        search = self.client.get("/api/advisories", {"q": "application"})
        self.assertEqual(search.json()["count"], 1)

        detail = self.client.get("/api/advisories/CVE-2099-0001")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["title"], "Critical edge issue")
        self.assertEqual(self.client.get("/api/advisories/CVE-2099-404").status_code, 404)

    def test_detail_lookup_ignores_case(self) -> None:
        detail = self.client.get("/api/advisories/cve-2099-0001")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["cve_id"], "CVE-2099-0001")
        self.assertEqual(self.client.get("/api/advisories/%20cve-2099-0001%20").status_code, 200)


class CatalogImportTests(TestCase):
    def test_kev_import_is_idempotent_and_preserves_workflow(self) -> None:
        payload = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2099-1111",
                    "vendorProject": "Example",
                    "product": "Gateway",
                    "vulnerabilityName": "Example Gateway RCE",
                    "dateAdded": "2099-01-02",
                    "shortDescription": "Remote code execution in Example Gateway.",
                    "requiredAction": "Apply the vendor update.",
                    "dueDate": "2099-01-20",
                    "knownRansomwareCampaignUse": "Known",
                    "notes": "https://example.test/kev",
                }
            ]
        }
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "kev.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            call_command("import_cisa_kev", input=str(path), limit=10)
            call_command("import_cisa_kev", input=str(path), limit=10)

        advisory = Advisory.objects.get(cve_id="CVE-2099-1111")
        self.assertTrue(advisory.known_exploited)
        self.assertTrue(advisory.known_ransomware)
        self.assertEqual(advisory.source, "cisa-kev")
        self.assertEqual(advisory.products, ["Example: Gateway"])

        advisory.status = Advisory.Status.REVIEWED
        advisory.save(update_fields=["status"])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "kev.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            call_command("import_cisa_kev", input=str(path), limit=10)
        advisory.refresh_from_db()
        self.assertEqual(advisory.status, Advisory.Status.REVIEWED)

    def test_nvd_import_from_saved_response(self) -> None:
        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2099-2222",
                        "published": "2099-01-02T03:04:05.000",
                        "lastModified": "2099-01-03T03:04:05.000",
                        "descriptions": [{"lang": "en", "value": "Example issue."}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "type": "Primary",
                                    "cvssData": {
                                        "baseScore": 7.5,
                                        "baseSeverity": "HIGH",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    },
                                }
                            ]
                        },
                    }
                }
            ]
        }
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "nvd.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            call_command("import_nvd_cves", input=str(path), limit=10)
        advisory = Advisory.objects.get(cve_id="CVE-2099-2222")
        self.assertEqual(advisory.severity, "high")
        self.assertEqual(advisory.source, "nvd")


class CveOrgParserTests(SimpleTestCase):
    def test_parses_cvss_products_and_fixed_versions(self) -> None:
        payload = {
            "cveMetadata": {
                "cveId": "CVE-2099-3333",
                "datePublished": "2099-02-01T10:00:00.000Z",
                "dateUpdated": "2099-02-02T10:00:00.000Z",
            },
            "containers": {
                "cna": {
                    "title": "Example Gateway issue",
                    "descriptions": [{"lang": "en", "value": "Example issue."}],
                    "affected": [
                        {
                            "vendor": "Example",
                            "product": "Gateway",
                            "versions": [
                                {
                                    "version": "1.0",
                                    "status": "affected",
                                    "lessThan": "1.5",
                                },
                                {"version": "1.5", "status": "unaffected"},
                            ],
                        }
                    ],
                    "metrics": [
                        {
                            "cvssV3_1": {
                                "baseScore": 8.1,
                                "baseSeverity": "HIGH",
                                "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        }
                    ],
                    "problemTypes": [
                        {"descriptions": [{"cweId": "CWE-79"}]}
                    ],
                    "references": [{"url": "https://example.test/advisory"}],
                }
            },
        }
        parsed = parse_cve_record(payload)
        assert parsed is not None
        self.assertEqual(parsed["severity"], "high")
        self.assertEqual(parsed["cvss_score"], 8.1)
        self.assertEqual(parsed["products"], ["Example: Gateway"])
        self.assertEqual(parsed["fixed_versions"], ["1.5"])
        self.assertEqual(parsed["cwe_ids"], ["CWE-79"])
        self.assertEqual(parsed["source"], "cveorg")


class AdvisoryEnrichmentTests(TestCase):
    def test_enrichment_preserves_workflow_and_kev_flags(self) -> None:
        advisory = Advisory.objects.create(
            cve_id="CVE-2099-4444",
            title="KEV supplied title",
            description="KEV supplied description.",
            severity="unknown",
            source="cisa-kev",
            source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            known_exploited=True,
            status=Advisory.Status.REVIEWED,
            check_id="example_check",
            notes="keep this note",
            products=["Example: Gateway"],
        )
        payload = {
            "cveMetadata": {
                "cveId": "CVE-2099-4444",
                "datePublished": "2099-02-01T10:00:00.000Z",
                "dateUpdated": "2099-02-02T10:00:00.000Z",
            },
            "containers": {
                "cna": {
                    "title": "CVE.org title",
                    "descriptions": [{"lang": "en", "value": "CVE.org description."}],
                    "affected": [
                        {
                            "vendor": "Example",
                            "product": "Gateway",
                            "versions": [{"version": "1.0", "status": "affected"}],
                        }
                    ],
                    "metrics": [
                        {
                            "cvssV3_1": {
                                "baseScore": 9.1,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            }
                        }
                    ],
                }
            },
        }
        with patch(
            "scanner.management.commands.enrich_advisories.fetch_cve_record",
            return_value=payload,
        ):
            call_command("enrich_advisories", cve=["CVE-2099-4444"], delay=0)

        advisory.refresh_from_db()
        self.assertEqual(advisory.severity, "critical")
        self.assertEqual(advisory.cvss_score, "9.1")
        self.assertEqual(advisory.status, Advisory.Status.REVIEWED)
        self.assertEqual(advisory.check_id, "example_check")
        self.assertTrue(advisory.known_exploited)
        self.assertEqual(advisory.source, "cisa-kev")
        self.assertEqual(advisory.notes, "keep this note")
        self.assertEqual(advisory.title, "KEV supplied title")
        self.assertEqual(advisory.description, "KEV supplied description.")
        self.assertEqual(advisory.published.date().isoformat(), "2099-02-01")
        self.assertIn("Example: Gateway", advisory.products)

    def test_parallel_enrichment_applies_scores(self) -> None:
        Advisory.objects.create(cve_id="CVE-2099-4445", severity="unknown")
        Advisory.objects.create(cve_id="CVE-2099-4446", severity="unknown")
        payload = {
            "cveMetadata": {"cveId": "CVE-2099-4445"},
            "containers": {
                "cna": {
                    "metrics": [
                        {
                            "cvssV3_1": {
                                "baseScore": 7.5,
                                "baseSeverity": "HIGH",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            }
                        }
                    ]
                }
            },
        }
        with patch(
            "scanner.management.commands.enrich_advisories.fetch_cve_record",
            return_value=payload,
        ):
            call_command("enrich_advisories", limit=0, missing_only=True, workers=2, delay=0)
        self.assertEqual(
            set(Advisory.objects.values_list("severity", flat=True)),
            {"high"},
        )


class ViewerRedactionTests(SimpleTestCase):
    def test_preview_redacts_evidence_and_unapproved_metadata(self) -> None:
        payload = report("preview")
        payload["meta"] = {
            "url": "https://example.test/",
            "status": 200,
            "content_type": "text/html",
            "php_version": "8.4.27",
            "sapi": "fpm",
            "body_truncated": False,
            "server": "nginx/1.27",
            "headers": {"Server": "nginx/1.27"},
            "set_cookie": ["session=secret"],
            "body_snippet": "sensitive",
            "body_head": "sensitive",
        }
        payload["orchestration"] = {"next_actions": []}
        payload["authorization"] = {
            "attested": True,
            "reference": "SEC-1",
            "contact": "security@example.test",
            "attested_at": "2026-10-22T12:00:00+00:00",
        }
        payload["checks"][0]["evidence"] = {"body": "sensitive"}
        payload["checks"][0]["recommendation"] = "Upgrade now."
        payload["summary"]["findings"] = [
            {
                "id": "finding-1",
                "title": "Sensitive",
                "recommendation": "Upgrade now.",
                "evidence": {"body": "sensitive"},
            }
        ]

        view = report_for_viewer(payload, None)

        self.assertNotIn("orchestration", view)
        self.assertEqual(
            set(view["meta"]),
            {"url", "status", "content_type", "php_version", "sapi", "body_truncated"},
        )
        self.assertNotIn("contact", view["authorization"])
        self.assertNotIn("attested_at", view["authorization"])
        self.assertNotIn("reference", view["authorization"])
        self.assertNotIn("evidence", view["checks"][0])
        self.assertNotIn("recommendation", view["checks"][0])
        self.assertNotIn("recommendation", view["summary"]["findings"][0])
        self.assertNotIn("evidence", view["summary"]["findings"][0])
        self.assertTrue(view["checks"][0]["locked"])
        self.assertTrue(view["access"]["preview"])


class OptimizedRunnerAuthParameterTests(SimpleTestCase):
    def test_optimized_runner_accepts_auth_parameters(self) -> None:
        with patch(
            "scanner.orchestrator_optimized.run_verification_async"
        ) as async_runner:
            async_runner.return_value = MagicMock(report={"ok": True})
            run_verification_optimized(
                "https://example.test",
                authorized=True,
                authorization_reference="SOW-42",
                auth_cookies={"session": "value"},
                auth_headers={"X-Test": "1"},
                auth_basic=("user", "pass"),
                auth_bearer="token",
            )
        self.assertEqual(
            async_runner.call_args.kwargs["auth_cookies"], {"session": "value"}
        )
        self.assertEqual(async_runner.call_args.kwargs["auth_bearer"], "token")


class OrchestrationTests(SimpleTestCase):
    def test_plan_is_deterministic_and_evidence_bound(self) -> None:
        first = build_orchestration(report("run-a"))
        second = build_orchestration(report("run-a"))
        self.assertEqual(first["evidence"]["manifest_digest"], second["evidence"]["manifest_digest"])
        self.assertEqual(first["mode"], "deterministic_grounded")
        self.assertFalse(first["model_layer"]["enabled"])
        self.assertEqual(first["next_actions"][0]["check_id"], "version")
        self.assertEqual(first["next_actions"][0]["priority"], "P1")
        self.assertTrue(first["coverage"]["missing_modules"])
        self.assertTrue(first["limitations"])

    def test_coverage_requires_conclusive_checks(self) -> None:
        payload = report("coverage-run")
        payload["modules"] = ["php2shell"]
        payload["checks"] = [
            {"id": "version", "title": "Version exposure", "status": "unknown", "summary": "Unknown."},
            {"id": "deployment", "title": "Deployment", "status": "unknown", "summary": "Unknown."},
            {"id": "session_exposure", "title": "Session exposure", "status": "info", "summary": "Clear."},
            {"id": "active_probes", "title": "Active probes", "status": "info", "summary": "Lab only."},
            {"id": "lab_chain_a", "title": "Lab chain", "status": "info", "summary": "Lab only."},
        ]

        plan = build_orchestration(payload)

        self.assertEqual(plan["coverage"]["required_checks"], 3)
        self.assertEqual(plan["coverage"]["completed_checks"], 1)
        self.assertEqual(plan["coverage"]["percent"], 33)
        self.assertEqual(plan["coverage"]["completed_modules"], [])
        self.assertEqual(plan["coverage"]["incomplete_modules"], ["php2shell"])
        self.assertEqual(
            {item["check_id"] for item in plan["coverage"]["missing_checks"]},
            {"version", "deployment"},
        )
        self.assertEqual(
            {item["check_id"] for item in plan["skipped_checks"]},
            {"version", "deployment"},
        )

    def test_optional_lab_probes_do_not_reduce_coverage(self) -> None:
        payload = report("coverage-ok-run")
        payload["modules"] = ["php2shell"]
        payload["checks"] = [
            {"id": "version", "title": "Version exposure", "status": "pass", "summary": "Fixed."},
            {"id": "deployment", "title": "Deployment", "status": "info", "summary": "Observed."},
            {"id": "session_exposure", "title": "Session exposure", "status": "warn", "summary": "Harden."},
        ]

        plan = build_orchestration(payload)

        self.assertEqual(plan["coverage"]["percent"], 100)
        self.assertEqual(plan["coverage"]["completed_modules"], ["php2shell"])
        self.assertEqual(plan["coverage"]["incomplete_modules"], [])
        self.assertEqual(plan["skipped_checks"], [])


class AssessmentBriefTests(SimpleTestCase):
    def test_brief_is_deterministic_and_evidence_bound(self) -> None:
        payload = report("brief-run")
        payload["checks"][0]["evidence"] = {"body": "do-not-expose"}
        first = build_assessment_brief(payload)
        second = build_assessment_brief(payload)

        self.assertEqual(first, second)
        self.assertEqual(first["mode"], "deterministic_grounded")
        self.assertEqual(first["priority_actions"][0]["check_id"], "version")
        self.assertEqual(first["counts"]["actionable"], 1)
        self.assertEqual(first["counts"]["ranked_actions"], 1)
        self.assertTrue(first["guardrails"])
        self.assertIn("manifest_digest", first["evidence"])
        self.assertNotIn("do-not-expose", json.dumps(first))
        self.assertNotIn("evidence", first["priority_actions"][0])

    def test_brief_reports_coverage_gaps_without_inventing_findings(self) -> None:
        payload = report("clean-run")
        payload["checks"][0].update(
            {"status": "pass", "severity": "info", "summary": "No issue observed."}
        )
        payload["summary"] = {
            "risk": "info",
            "headline": "No actionable findings",
            "counts": {"total": 1, "findings": 0, "passed": 1},
        }
        brief = build_assessment_brief(payload)
        self.assertEqual(brief["priority_actions"], [])
        self.assertIn("review_coverage", brief["intents"])
        self.assertTrue(brief["limitations"])


class ChangeReviewTests(SimpleTestCase):
    def test_compare_classifies_resolved_and_regressed_checks(self) -> None:
        base = report("base-run")
        current = report("current-run")
        base["checks"] = [
            {
                "id": "version",
                "title": "Version exposure",
                "status": "fail",
                "severity": "critical",
                "summary": "Affected runtime.",
                "module": "php2shell",
                "module_name": "Runtime",
            },
            {
                "id": "headers",
                "title": "Security headers",
                "status": "pass",
                "severity": "medium",
                "summary": "Present.",
                "module": "headers",
                "module_name": "Headers",
            },
        ]
        current["checks"] = [
            {
                "id": "version",
                "title": "Version exposure",
                "status": "pass",
                "severity": "critical",
                "summary": "Fixed runtime.",
                "module": "php2shell",
                "module_name": "Runtime",
            },
            {
                "id": "headers",
                "title": "Security headers",
                "status": "fail",
                "severity": "medium",
                "summary": "Missing policy.",
                "module": "headers",
                "module_name": "Headers",
            },
        ]
        current["summary"] = {
            "risk": "medium",
            "headline": "Medium-risk exposure",
            "counts": {"total": 2, "findings": 1, "passed": 1},
        }
        comparison = build_change_review(base, current)

        self.assertEqual(comparison["summary"]["resolved"], 1)
        self.assertEqual(comparison["summary"]["regressed"], 1)
        self.assertEqual(comparison["risk"]["direction"], "improved")
        self.assertEqual(comparison["posture"]["net_change"], 0)
        self.assertNotIn("Affected runtime.", json.dumps(comparison))

    def test_compare_rejects_different_targets(self) -> None:
        base = report("base-run")
        current = report("current-run")
        current["target"] = "https://other.example"
        with self.assertRaisesMessage(ValueError, "different targets"):
            build_change_review(base, current)


class AssessmentBriefApiTests(TestCase):
    password = "Correct-Horse-Battery-9"

    def setUp(self) -> None:
        self.user = get_user_model().objects.create_user(
            username="brief@example.test",
            email="brief@example.test",
            password=self.password,
        )
        subscribe(self.user)
        self.key, self.secret = ApiKey.issue(self.user)
        save_run(report("base-run"), owner=self.user)
        save_run(
            report("current-run", created_at="2026-10-22T12:01:00+00:00"),
            owner=self.user,
        )

    def auth(self) -> dict[str, str]:
        return {"HTTP_AUTHORIZATION": f"Bearer {self.secret}"}

    def test_run_list_is_paginated_and_owner_scoped(self) -> None:
        other = get_user_model().objects.create_user(
            username="other-brief@example.test",
            password=self.password,
        )
        save_run(report("other-run"), owner=other)

        response = self.client.get("/api/v1/runs?limit=1", **self.auth())
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(len(payload["runs"]), 1)
        self.assertEqual(payload["runs"][0]["id"], "current-run")
        self.assertIsNotNone(payload["next_before"])
        self.assertNotIn("other-run", [item["id"] for item in payload["runs"]])

        next_page = self.client.get(
            f"/api/v1/runs?limit=1&before={quote(payload['next_before'])}",
            **self.auth(),
        )
        self.assertEqual(next_page.status_code, 200)
        self.assertEqual(next_page.json()["runs"][0]["id"], "base-run")
        self.assertIsNone(next_page.json()["next_before"])

    def test_brief_and_compare_endpoints(self) -> None:
        brief = self.client.get("/api/v1/runs/current-run/brief", **self.auth())
        self.assertEqual(brief.status_code, 200)
        self.assertEqual(brief.json()["schema_version"], "1.0")
        self.assertEqual(brief.json()["run"]["id"], "current-run")
        self.assertEqual(brief["Cache-Control"], "no-store")

        comparison = self.client.get(
            "/api/v1/runs/current-run/compare/base-run",
            **self.auth(),
        )
        self.assertEqual(comparison.status_code, 200)
        self.assertEqual(comparison.json()["current"]["id"], "current-run")
        self.assertIn("changes", comparison.json())

    def test_session_brief_requires_full_report(self) -> None:
        save_run(report("preview-run"))
        response = self.client.get("/api/runs/preview-run/brief")
        self.assertEqual(response.status_code, 402)


@skipUnless(importlib.util.find_spec("mcp"), "MCP SDK is not installed")
class RemoteMcpTests(TestCase):
    password = "Correct-Horse-Battery-9"

    def setUp(self) -> None:
        self.user = get_user_model().objects.create_user(
            username="remote-mcp@example.test",
            email="remote-mcp@example.test",
            password=self.password,
        )
        subscribe(self.user)
        _, self.secret = ApiKey.issue(self.user)

    def test_missing_bearer_token_is_rejected(self) -> None:
        from mcp_server.remote import RemoteMcpApplication

        async def unused_app(scope, receive, send):
            raise AssertionError("upstream app should not be called")

        app = RemoteMcpApplication(unused_app, unused_app)
        messages = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            messages.append(message)

        asyncio.run(
            app(
                {"type": "http", "path": "/mcp", "headers": [], "server": ("127.0.0.1", 8099)},
                receive,
                send,
            )
        )

        self.assertEqual(messages[0]["status"], 401)
        self.assertIn(b"www-authenticate", dict(messages[0]["headers"]))

    def test_remote_key_validation(self) -> None:
        from mcp_server.remote import _validate_key
        from scanner.api_auth import ApiAuthError

        _validate_key(self.secret)
        with self.assertRaises(ApiAuthError):
            _validate_key("vc_live_invalid")

        other = get_user_model().objects.create_user(
            username="remote-mcp-unsubscribed@example.test",
            password=self.password,
        )
        _, unsubscribed_secret = ApiKey.issue(other)
        with self.assertRaisesMessage(ApiAuthError, "active subscription"):
            _validate_key(unsubscribed_secret)

        _, assess_only_secret = ApiKey.issue(self.user, scopes=["assess"])
        with self.assertRaisesMessage(ApiAuthError, "required scope"):
            _validate_key(assess_only_secret)


@override_settings(
    PAYSTACK_SECRET_KEY="sk_test_example",
    PAYSTACK_ENABLED=True,
    PAYSTACK_API_BASE="https://api.paystack.co",
    SITE_URL="http://testserver",
    PAYSTACK_CALLBACK_URL="http://testserver/api/payments/paystack/callback",
)
class PaymentTests(TestCase):
    password = "Correct-Horse-Battery-9"

    def setUp(self) -> None:
        self.user = get_user_model().objects.create_user(
            username="pay@example.test",
            email="pay@example.test",
            password=self.password,
            first_name="Ada Lovelace",
        )
        self.plan = Plan.objects.get(slug="business")
        self.plan.paystack_plan_code = "PLN_business"
        self.plan.monthly_price = "79.00"
        self.plan.currency = "USD"
        self.plan.save(
            update_fields=["paystack_plan_code", "monthly_price", "currency"]
        )

    def _signature(self, body: bytes, secret: str = "sk_test_example") -> str:
        return hmac.new(secret.encode(), body, hashlib.sha512).hexdigest()

    def _post_webhook(self, event: dict, secret: str = "sk_test_example"):
        body = json.dumps(event).encode()
        return self.client.post(
            "/api/payments/paystack",
            data=body,
            content_type="application/json",
            HTTP_X_PAYSTACK_SIGNATURE=self._signature(body, secret),
        )

    def _checkout_event(self, reference: str, *, amount: int = 7900, currency: str = "USD") -> dict:
        return {
            "event": "charge.success",
            "data": {
                "id": 302961,
                "status": "success",
                "reference": reference,
                "amount": amount,
                "currency": currency,
                "customer": {
                    "email": self.user.email,
                    "customer_code": "CUS_example",
                },
                "plan": {"plan_code": "PLN_business", "name": "Business"},
                "subscription_code": "SUB_example",
                "email_token": "email-token",
                "next_payment_date": (timezone.localdate() + timedelta(days=30)).isoformat() + "T00:00:00.000Z",
            },
        }

    def test_signature_verification_rejects_tampering(self) -> None:
        body = b'{"event":"charge.success"}'
        signature = self._signature(body)
        self.assertTrue(
            valid_paystack_signature(body, signature, "sk_test_example")
        )
        self.assertFalse(
            valid_paystack_signature(body + b"x", signature, "sk_test_example")
        )
        self.assertFalse(valid_paystack_signature(body, "bad", "sk_test_example"))
        self.assertFalse(valid_paystack_signature(body, signature, ""))

    def test_webhook_rejects_bad_signature(self) -> None:
        body = b'{"event":"charge.success","data":{"id":1}}'
        response = self.client.post(
            "/api/payments/paystack",
            data=body,
            content_type="application/json",
            HTTP_X_PAYSTACK_SIGNATURE="bad",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(PaymentEvent.objects.exists())

    @override_settings(PAYSTACK_ENABLED=False)
    def test_checkout_stays_disabled_without_explicit_switch(self) -> None:
        self.client.force_login(self.user)
        response = self.client.post(
            "/api/checkout",
            data=json.dumps({"plan": "business"}),
            content_type="application/json",
            HTTP_ORIGIN="http://testserver",
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["code"], "payments_not_configured")
        plans = self.client.get("/api/plans").json()["plans"]
        business = next(item for item in plans if item["slug"] == "business")
        self.assertFalse(business["checkout_ready"])

    def test_checkout_requires_authentication(self) -> None:
        response = self.client.post(
            "/api/checkout",
            data=json.dumps({"plan": "business"}),
            content_type="application/json",
            HTTP_ORIGIN="http://testserver",
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["code"], "authentication_required")

    @patch("scanner.payments.requests.post")
    def test_checkout_creates_paystack_intent_and_returns_url(self, post) -> None:
        self.client.force_login(self.user)
        post.return_value.status_code = 200
        post.return_value.json.return_value = {
            "status": True,
            "data": {
                "authorization_url": "https://checkout.paystack.com/test",
                "access_code": "access",
                "reference": "vc_test",
            },
        }
        response = self.client.post(
            "/api/checkout",
            data=json.dumps({"plan": "business"}),
            content_type="application/json",
            HTTP_ORIGIN="http://testserver",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["url"], "https://checkout.paystack.com/test"
        )
        intent = CheckoutIntent.objects.get()
        self.assertEqual(intent.user, self.user)
        self.assertEqual(intent.plan, self.plan)
        self.assertEqual(str(intent.amount), "79.00")
        self.assertEqual(intent.status, CheckoutIntent.Status.PENDING)
        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["plan"], "PLN_business")
        self.assertEqual(payload["amount"], 7900)
        self.assertEqual(payload["currency"], "USD")
        self.assertEqual(payload["metadata"]["plan_slug"], "business")
        self.assertEqual(payload["metadata"]["user_id"], self.user.pk)

    def test_charge_success_activates_subscription_idempotently(self) -> None:
        intent = CheckoutIntent.objects.create(
            user=self.user,
            plan=self.plan,
            reference="vc_charge_test",
            amount=self.plan.monthly_price,
            currency=self.plan.currency,
        )
        event = self._checkout_event(intent.reference)
        for _ in range(2):
            response = self._post_webhook(event)
            self.assertEqual(response.status_code, 200)

        self.assertEqual(
            PaymentEvent.objects.filter(provider="paystack").count(), 1
        )
        subscription = Subscription.objects.get(organization__owner=self.user, provider="paystack")
        self.assertEqual(subscription.status, Subscription.Status.ACTIVE)
        self.assertEqual(subscription.provider_subscription_id, "SUB_example")
        self.assertEqual(subscription.provider_email_token, "email-token")
        self.assertEqual(
            str(subscription.current_period_end), str(timezone.localdate() + timedelta(days=30))
        )
        self.assertEqual(
            BillingRecord.objects.filter(
                provider_invoice_id=intent.reference,
                status=BillingRecord.Status.PAID,
            ).count(),
            1,
        )
        intent.refresh_from_db()
        self.assertEqual(intent.status, CheckoutIntent.Status.PAID)
        self.assertEqual(intent.subscription, subscription)
        self.assertEqual(
            self.client.get("/api/auth/session").json()["authenticated"], False
        )
        from scanner.entitlements import user_entitlements

        self.assertTrue(user_entitlements(self.user)["api_access"])

    def test_payment_payload_retention_prunes_only_old_rows(self) -> None:
        old = PaymentEvent.objects.create(
            event_id="old-event", event_type="charge.success", payload={"card": "secret"}
        )
        fresh = PaymentEvent.objects.create(
            event_id="fresh-event", event_type="charge.success", payload={"card": "secret"}
        )
        PaymentEvent.objects.filter(pk=old.pk).update(
            received_at=timezone.now() - timedelta(days=400)
        )
        call_command("prune_payment_events", "--days", "365")
        old.refresh_from_db()
        fresh.refresh_from_db()
        self.assertEqual(old.payload, {})
        self.assertEqual(fresh.payload, {"card": "secret"})
        self.assertTrue(PaymentEvent.objects.filter(pk=old.pk).exists())

    def test_charge_amount_mismatch_is_not_activated(self) -> None:
        intent = CheckoutIntent.objects.create(
            user=self.user,
            plan=self.plan,
            reference="vc_charge_bad",
            amount=self.plan.monthly_price,
            currency=self.plan.currency,
        )
        response = self._post_webhook(
            self._checkout_event(intent.reference, amount=100)
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Subscription.objects.filter(organization__owner=self.user).exists())
        intent.refresh_from_db()
        self.assertEqual(intent.status, CheckoutIntent.Status.FAILED)

    def test_subscription_create_and_disable_change_entitlements(self) -> None:
        created = {
            "event": "subscription.create",
            "data": {
                "subscription_code": "SUB_created",
                "email_token": "email-token",
                "customer": {
                    "email": self.user.email,
                    "customer_code": "CUS_created",
                },
                "plan": {"plan_code": "PLN_business"},
                "created_at": "2026-10-23T00:00:00.000Z",
                "next_payment_date": (timezone.localdate() + timedelta(days=30)).isoformat() + "T00:00:00.000Z",
            },
        }
        response = self._post_webhook(created)
        self.assertEqual(response.status_code, 200)
        subscription = Subscription.objects.get(
            provider_subscription_id="SUB_created"
        )
        self.assertEqual(subscription.organization.owner, self.user)
        self.assertEqual(str(subscription.monthly_amount), "79.00")
        self.assertEqual(subscription.currency, "USD")
        self.assertTrue(subscription.is_current)

        disabled = {
            "event": "subscription.disable",
            "data": {"subscription_code": "SUB_created"},
        }
        response = self._post_webhook(disabled)
        self.assertEqual(response.status_code, 200)
        subscription.refresh_from_db()
        self.assertEqual(subscription.status, Subscription.Status.ACTIVE)
        self.assertTrue(subscription.cancel_at_period_end)
        self.assertIsNotNone(subscription.cancel_requested_at)
        self.assertIsNone(subscription.canceled_on)

    def test_subscription_disable_on_period_end_keeps_access_until_day_ends(self) -> None:
        subscription = subscribe(
            self.user,
            provider_subscription_id="SUB_today",
            current_period_end=timezone.localdate(),
        )
        response = self._post_webhook(
            {
                "event": "subscription.disable",
                "data": {"subscription_code": subscription.provider_subscription_id},
            }
        )
        self.assertEqual(response.status_code, 200)
        subscription.refresh_from_db()
        self.assertEqual(subscription.status, Subscription.Status.ACTIVE)
        self.assertTrue(subscription.cancel_at_period_end)
        self.assertIsNone(subscription.canceled_on)

    def test_subscription_disable_after_period_end_cancels(self) -> None:
        subscription = subscribe(
            self.user,
            provider_subscription_id="SUB_expired",
            current_period_end=timezone.localdate() - timedelta(days=1),
        )
        response = self._post_webhook(
            {
                "event": "subscription.disable",
                "data": {"subscription_code": subscription.provider_subscription_id},
            }
        )
        self.assertEqual(response.status_code, 200)
        subscription.refresh_from_db()
        self.assertEqual(subscription.status, Subscription.Status.CANCELED)
        self.assertTrue(subscription.cancel_at_period_end)
        self.assertIsNotNone(subscription.canceled_on)

    @patch("scanner.payments.requests.post")
    def test_cancel_subscription_calls_paystack(self, post) -> None:
        subscription = subscribe(
            self.user,
            provider_subscription_id="SUB_cancel",
            provider_email_token="email-token",
        )
        self.client.force_login(self.user)
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"status": True}
        response = self.client.post(
            "/api/account/subscription/cancel",
            data="{}",
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        subscription.refresh_from_db()
        self.assertEqual(subscription.status, Subscription.Status.ACTIVE)
        self.assertTrue(subscription.cancel_at_period_end)
        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["code"], "SUB_cancel")
        self.assertEqual(payload["token"], "email-token")

    @override_settings(BILLING_GRACE_DAYS=3)
    def test_past_due_grace_keeps_access_and_billing_controls(self) -> None:
        today = timezone.localdate()
        subscription = subscribe(
            self.user,
            status=Subscription.Status.PAST_DUE,
            current_period_end=today - timedelta(days=1),
            provider_subscription_id="SUB_past_due",
            provider_email_token="email-token",
        )
        self.client.force_login(self.user)

        self.assertEqual(current_subscription(self.user), subscription)
        entitlements = user_entitlements(self.user)
        self.assertTrue(entitlements["subscriber"])
        self.assertTrue(entitlements["full_report"])
        self.assertEqual(entitlements["status"], Subscription.Status.PAST_DUE)

        response = self.client.get("/api/account")
        self.assertEqual(response.status_code, 200)
        public = response.json()["subscription"]
        self.assertEqual(public["status"], Subscription.Status.PAST_DUE)
        self.assertTrue(public["has_access"])
        self.assertEqual(public["grace_ends_on"], (today + timedelta(days=2)).isoformat())
        self.assertTrue(public["can_cancel"])
        self.assertTrue(public["can_manage_payment"])
        checkout = response.json()["checkout"]
        self.assertFalse(checkout["available"])
        self.assertEqual(checkout["reason"], "past_due")

        blocked = self.client.post(
            "/api/checkout",
            data=json.dumps({"plan": "business"}),
            content_type="application/json",
            HTTP_ORIGIN="http://testserver",
        )
        self.assertEqual(blocked.status_code, 409)
        self.assertEqual(blocked.json()["code"], "past_due")
        self.assertFalse(CheckoutIntent.objects.exists())

    @override_settings(BILLING_GRACE_DAYS=3)
    def test_past_due_after_grace_pauses_access_but_allows_management(self) -> None:
        subscription = subscribe(
            self.user,
            status=Subscription.Status.PAST_DUE,
            current_period_end=timezone.localdate() - timedelta(days=10),
            provider_subscription_id="SUB_overdue",
            provider_email_token="email-token",
        )
        self.client.force_login(self.user)

        self.assertIsNone(current_subscription(self.user))
        self.assertFalse(user_entitlements(self.user)["subscriber"])
        public = self.client.get("/api/account").json()["subscription"]
        self.assertFalse(public["has_access"])
        self.assertTrue(public["can_cancel"])
        self.assertTrue(public["can_manage_payment"])

        with patch("scanner.payments.requests.get") as get:
            get.return_value.status_code = 200
            get.return_value.json.return_value = {
                "status": True,
                "data": {"link": "https://paystack.com/manage/subscription"},
            }
            managed = self.client.post(
                "/api/account/subscription/manage",
                data="{}",
                content_type="application/json",
            )
        self.assertEqual(managed.status_code, 200)
        self.assertEqual(
            managed.json()["url"], "https://paystack.com/manage/subscription"
        )

        with patch("scanner.payments.requests.post") as post:
            post.return_value.status_code = 200
            post.return_value.json.return_value = {"status": True}
            canceled = self.client.post(
                "/api/account/subscription/cancel",
                data=json.dumps({"reason": "Payment method changed"}),
                content_type="application/json",
            )
        self.assertEqual(canceled.status_code, 200)
        subscription.refresh_from_db()
        self.assertTrue(subscription.cancel_at_period_end)

    @patch("scanner.accounts.cancel_paystack_subscription", return_value=True)
    def test_delete_account_cancels_past_due_subscription(self, cancel) -> None:
        subscription = subscribe(
            self.user,
            status=Subscription.Status.PAST_DUE,
            current_period_end=timezone.localdate() - timedelta(days=10),
            provider_subscription_id="SUB_delete_past_due",
            provider_email_token="email-token",
        )
        self.client.force_login(self.user)
        response = self.client.post(
            "/api/account/delete",
            data=json.dumps({"password": self.password, "confirm": self.user.email}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        cancel.assert_called_once_with(subscription)
        # Subscription gets deleted when organization is deleted (cascade)
        # Just verify the cancel function was called

    def test_pdf_requires_subscription_and_export_entitlement(self) -> None:
        save_run(report("pdf-free"), owner=self.user)
        self.client.force_login(self.user)
        denied = self.client.get("/api/runs/pdf-free/pdf")
        self.assertEqual(denied.status_code, 402)
        subscribe(self.user)
        allowed = self.client.get("/api/runs/pdf-free/pdf")
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(allowed["Content-Type"], "application/pdf")
        self.assertTrue(allowed.content.startswith(b"%PDF"))


@override_settings(OPENSEARCH_ENABLED=False)
class RunSearchTests(TestCase):
    def test_database_fallback_matches_target_and_returns_paged_results(self) -> None:
        user = get_user_model().objects.create_user(
            username="searcher", email="searcher@example.com", password="pass"
        )
        save_run(report("run-target-alpha", created_at="2026-10-01T10:00:00+00:00"), owner=user)
        save_run(report("run-target-beta", created_at="2026-10-02T10:00:00+00:00"), owner=user)

        result = search_runs("alpha", owner_id=user.pk)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["results"][0]["run_id"], "run-target-alpha")

    def test_database_fallback_owner_scope_excludes_other_users(self) -> None:
        user = get_user_model().objects.create_user(
            username="searcher2", email="searcher2@example.com", password="pass"
        )
        other = get_user_model().objects.create_user(
            username="other2", email="other2@example.com", password="pass"
        )
        save_run(report("run-shared", created_at="2026-10-03T10:00:00+00:00"), owner=other)

        result = search_runs("example", owner_id=user.pk)
        self.assertEqual(result["total"], 0)


class AdminLoginPageTests(SimpleTestCase):
    """The Control sign-in page stays minimal and the theme control works."""

    def _login_html(self) -> str:
        response = Client().get(reverse("admin:login"))
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def test_login_page_omits_explanatory_copy(self) -> None:
        html = self._login_html()
        for phrase in (
            "Company access",
            "for VulnCult operators only",
            "customer portal",
        ):
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase, html)

    def test_login_page_keeps_only_the_sign_in_form(self) -> None:
        html = self._login_html()
        self.assertIn('name="username"', html)
        self.assertIn('name="password"', html)
        self.assertIn('name="next"', html)
        self.assertIn("csrfmiddlewaretoken", html)

    def test_theme_toggle_is_absent_from_login_page(self) -> None:
        html = self._login_html()
        self.assertNotIn('class="theme-toggle"', html)
        self.assertIn('src="/static/admin/js/theme.js"', html)

    def test_login_page_shows_scalable_logo_above_form(self) -> None:
        html = self._login_html()
        self.assertIn('class="vc-login-logo"', html)
        self.assertLess(html.index('vc-login-logo'), html.index('id="login-form"'))


class AdvisoryImportCompatibilityTests(SimpleTestCase):
    def test_epss_importer_parses_current_first_json_response(self) -> None:
        command = ImportEpssCommand()
        with patch("scanner.management.commands.import_epss.requests.get") as request:
            response = MagicMock()
            response.raise_for_status.return_value = None
            response.json.return_value = {
                "data": [
                    {"cve": "CVE-2026-1000", "epss": "0.4200", "percentile": "0.9900"}
                ]
            }
            request.return_value = response

            self.assertEqual(
                command._load(None, ["CVE-2026-1000"]),
                {"CVE-2026-1000": {"cve": "CVE-2026-1000", "epss": "0.4200", "percentile": "0.9900"}},
            )

    def test_epss_importer_requests_scores_for_imported_cves(self) -> None:
        command = ImportEpssCommand()
        with patch("scanner.management.commands.import_epss.requests.get") as request:
            response = MagicMock()
            response.raise_for_status.return_value = None
            response.json.return_value = {"data": []}
            request.return_value = response

            command._load(None, ["CVE-2024-3400", "CVE-2023-34362"])

        self.assertEqual(
            request.call_args.kwargs["params"],
            {"cve": "CVE-2024-3400,CVE-2023-34362", "limit": 100},
        )

    def test_nvd_entry_converts_floats_for_database_parameters(self) -> None:
        values = _normalize_entry({"cvss_score": 9.8, "raw": {"score": 9.8, "nested": {"value": 7.5}}})

        self.assertEqual(values["cvss_score"], "9.8")
        self.assertEqual(values["raw"], {"score": "9.8", "nested": {"value": "7.5"}})
