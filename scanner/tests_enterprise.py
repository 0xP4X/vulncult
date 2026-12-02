from __future__ import annotations

"""Tests for the enterprise feature set: exceptions, exports, compliance,
scheduler, webhook SSRF protection, audit log, asset inventory."""

import json
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from scanner.compliance import COMPLIANCE_FRAMEWORKS, compliance_for_checks
from scanner.exception_overlay import apply_exceptions, summarize_effective
from scanner.exporters import to_csv, to_json, to_sarif
from scanner.models import (
    Asset,
    AuditLog,
    FindingException,
    Plan,
    Run,
    ScanSchedule,
    Subscription,
    WebhookDelivery,
    WebhookSubscription,
)
from scanner.scheduler import claim_due_schedule, create_schedule, process_due_schedules
from scanner.webhook_security import UnsafeUrlError, validate_webhook_url

User = get_user_model()


def _check(check_id, *, status="fail", severity="high", **extra):
    data = {
        "id": check_id,
        "title": f"title {check_id}",
        "status": status,
        "severity": severity,
        "summary": f"summary {check_id}",
        "recommendation": f"fix {check_id}",
        "module": "web",
        "module_name": "Web",
        "duration_ms": 10,
        "impact_score": 7.5,
        "confidence": "high",
    }
    data.update(extra)
    return data


def _report(checks, *, target="https://example.com/"):
    return {
        "id": "run123",
        "target": target,
        "report_version": "2026.10",
        "meta": {"url": target},
        "summary": {
            "risk": "high",
            "headline": "test",
            "counts": {"total": len(checks), "findings": 1, "affected": 1, "indicators": 0, "passed": 0, "informational": 0},
            "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
            "findings": checks,
        },
        "checks": checks,
    }


class ComplianceMappingTests(TestCase):
    def test_compliance_for_checks_shape(self):
        checks = [_check("security_headers", status="fail"), _check("tls_protocols", status="pass", severity="info")]
        result = compliance_for_checks(checks)
        self.assertIn("frameworks", result)
        self.assertIn("disclaimer", result)
        slugs = {f["slug"] for f in result["frameworks"]}
        self.assertEqual(slugs, set(COMPLIANCE_FRAMEWORKS))
        for framework in result["frameworks"]:
            summary = framework["summary"]
            self.assertEqual(
                summary["total"],
                summary["passing"] + summary["failing"] + summary["partial"] + summary["not_assessed"],
            )

    def test_failing_control_marked_fail(self):
        result = compliance_for_checks([_check("security_headers", status="fail")])
        pci = next(f for f in result["frameworks"] if f["slug"] == "pci-dss")
        control = next(c for c in pci["controls"] if c["id"] == "2.2")
        self.assertEqual(control["status"], "fail")

    def test_passing_control_marked_pass(self):
        result = compliance_for_checks([_check("security_headers", status="pass", severity="info")])
        pci = next(f for f in result["frameworks"] if f["slug"] == "pci-dss")
        control = next(c for c in pci["controls"] if c["id"] == "2.2")
        self.assertEqual(control["status"], "pass")

    def test_unmapped_control_not_assessed(self):
        result = compliance_for_checks([])
        for framework in result["frameworks"]:
            for control in framework["controls"]:
                self.assertEqual(control["status"], "not_assessed")


class ExportTests(TestCase):
    def test_sarif_shape(self):
        report = _report([_check("security_headers"), _check("tls_protocols", status="warn", severity="medium")])
        sarif = to_sarif(report, run_id="run123")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "VulnCult")
        self.assertEqual(len(run["results"]), 2)
        self.assertEqual(run["results"][0]["level"], "error")
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rule_ids, {"security_headers", "tls_protocols"})

    def test_sarif_skips_passing_checks(self):
        report = _report([_check("security_headers"), _check("tls_protocols", status="pass", severity="info")])
        sarif = to_sarif(report)
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)

    def test_sarif_suppression_for_exception(self):
        check = _check("security_headers")
        check["_exception"] = {"reason": "known false positive", "kind": "false_positive"}
        sarif = to_sarif(_report([check]))
        result = sarif["runs"][0]["results"][0]
        self.assertIn("suppressions", result)
        self.assertEqual(result["suppressions"][0]["justification"], "known false positive")

    def test_csv_columns_stable(self):
        report = _report([_check("security_headers")])
        body = to_csv(report)
        header = body.splitlines()[0]
        self.assertIn("check_id", header)
        self.assertIn("impact_score", header)
        self.assertIn("exception_applied", header)
        self.assertEqual(len(body.splitlines()), 2)

    def test_json_roundtrip(self):
        report = _report([_check("security_headers")])
        body = to_json(report)
        self.assertEqual(json.loads(body)["target"], "https://example.com/")


class ExceptionOverlayTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="u@example.com", email="u@example.com", password="x")

    def test_false_positive_overrides_fail(self):
        exception = FindingException.objects.create(
            owner=self.user,
            check_id="security_headers",
            kind="false_positive",
            reason="accepted",
            target_pattern="example.com",
        )
        checks = [_check("security_headers")]
        result = apply_exceptions(checks, exceptions=[exception], owner=self.user, target="https://example.com/")
        self.assertEqual(result[0]["status"], "pass")
        self.assertEqual(result[0]["severity"], "info")
        self.assertIn("_exception", result[0])
        # Original check dict untouched (immutability)
        self.assertEqual(checks[0]["status"], "fail")

    def test_accepted_risk_downgrades_to_info(self):
        exception = FindingException.objects.create(
            owner=self.user, check_id="security_headers", kind="accepted_risk", reason="internal only"
        )
        result = apply_exceptions(
            [_check("security_headers")], exceptions=[exception], owner=self.user, target="https://example.com/"
        )
        self.assertEqual(result[0]["status"], "info")

    def test_expired_exception_ignored(self):
        exception = FindingException.objects.create(
            owner=self.user,
            check_id="security_headers",
            kind="false_positive",
            reason="expired",
            expires_at=timezone.now() - timedelta(days=1),
        )
        result = apply_exceptions(
            [_check("security_headers")], exceptions=[exception], owner=self.user, target="https://example.com/"
        )
        self.assertEqual(result[0]["status"], "fail")

    def test_target_pattern_scoping(self):
        exception = FindingException.objects.create(
            owner=self.user, check_id="security_headers", kind="false_positive", reason="x", target_pattern="other.com"
        )
        result = apply_exceptions(
            [_check("security_headers")], exceptions=[exception], owner=self.user, target="https://example.com/"
        )
        self.assertEqual(result[0]["status"], "fail")

    def test_summarize_effective_recomputes_risk(self):
        exception = FindingException.objects.create(
            owner=self.user, check_id="security_headers", kind="false_positive", reason="x"
        )
        checks = apply_exceptions([_check("security_headers")], exceptions=[exception], owner=self.user, target="https://example.com/")
        summary = summarize_effective(checks)
        self.assertEqual(summary["risk"], "info")
        self.assertEqual(summary["counts"]["affected"], 0)
        self.assertEqual(summary["exceptions_applied"], 1)


class WebhookSecurityTests(TestCase):
    def test_rejects_http(self):
        with self.assertRaises(UnsafeUrlError):
            validate_webhook_url("http://example.com/hook", resolve=False)

    def test_rejects_localhost(self):
        with self.assertRaises(UnsafeUrlError):
            validate_webhook_url("https://localhost/hook", resolve=False)

    def test_rejects_private_ip_literal(self):
        with self.assertRaises(UnsafeUrlError):
            validate_webhook_url("https://127.0.0.1/hook", resolve=True)

    def test_rejects_blocked_port(self):
        with self.assertRaises(UnsafeUrlError):
            validate_webhook_url("https://example.com:6379/hook", resolve=False)


class AuditLogTests(TestCase):
    def test_log_audit_creates_row(self):
        user = User.objects.create_user(username="a@example.com", email="a@example.com", password="x")
        from scanner.audit import log_audit

        log_audit("report_exported", resource_type="report", resource_id="r1", actor=user, metadata={"format": "csv"})
        row = AuditLog.objects.latest("created_at")
        self.assertEqual(row.action, "report_exported")
        self.assertEqual(row.actor_id, user.pk)
        self.assertEqual(row.metadata["format"], "csv")

    def test_log_audit_never_raises(self):
        from scanner.audit import log_audit

        # Missing actor is fine
        log_audit("setting_changed", resource_type="setting", resource_id="x")


class SchedulerTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="s@example.com", email="s@example.com", password="x")

    def test_create_schedule_next_run_future(self):
        schedule = create_schedule(self.user, "https://example.com/", frequency="daily")
        self.assertGreater(schedule.next_run_at, timezone.now())
        self.assertEqual(schedule.status, ScanSchedule.Status.ACTIVE)

    def test_claim_due_schedule_only_once(self):
        schedule = create_schedule(self.user, "https://example.com/", frequency="daily")
        ScanSchedule.objects.filter(pk=schedule.pk).update(next_run_at=timezone.now() - timedelta(minutes=1))
        first = claim_due_schedule(schedule.pk)
        self.assertIsNotNone(first)
        second = claim_due_schedule(schedule.pk)
        self.assertIsNone(second)

    def test_claim_respects_status(self):
        schedule = create_schedule(self.user, "https://example.com/", frequency="daily")
        ScanSchedule.objects.filter(pk=schedule.pk).update(
            next_run_at=timezone.now() - timedelta(minutes=1), status=ScanSchedule.Status.PAUSED
        )
        self.assertIsNone(claim_due_schedule(schedule.pk))

    def test_not_due_not_claimed(self):
        schedule = create_schedule(self.user, "https://example.com/", frequency="daily")
        self.assertIsNone(claim_due_schedule(schedule.pk))

    @override_settings(ASSESSMENT_AUTOSTART=False)
    def test_process_due_creates_job(self):
        schedule = create_schedule(self.user, "https://example.com/", frequency="daily")
        ScanSchedule.objects.filter(pk=schedule.pk).update(next_run_at=timezone.now() - timedelta(minutes=1))
        executed = process_due_schedules(limit=5)
        self.assertEqual(executed, 1)
        schedule.refresh_from_db()
        self.assertEqual(schedule.run_count, 1)
        self.assertIsNotNone(schedule.last_run_at)
        self.assertIsNone(schedule.claimed_at)


class AssetTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="as@example.com", email="as@example.com", password="x")

    def test_asset_public_shape(self):
        asset = Asset.objects.create(owner=self.user, hostname="example.com", target="https://example.com/")
        data = asset.to_public()
        self.assertEqual(data["hostname"], "example.com")
        self.assertEqual(data["scan_count"], 0)

    def test_seed_asset_from_run(self):
        from scanner.asset_views import seed_asset_from_run

        run = Run.objects.create(
            id="runasset",
            owner=self.user,
            target="https://example.com/",
            created_at=timezone.now(),
            report={"target": "https://example.com/", "checks": []},
            risk="medium",
        )
        seed_asset_from_run(self.user, run)
        asset = Asset.objects.get(owner=self.user, hostname="example.com")
        self.assertEqual(asset.scan_count, 1)
        self.assertEqual(asset.latest_risk, "medium")
        seed_asset_from_run(self.user, run)
        asset.refresh_from_db()
        self.assertEqual(asset.scan_count, 2)


class ExportRedesignTests(TestCase):
    def test_csv_neutralises_formulas_and_keeps_contract(self):
        check = _check("security_headers")
        check["summary"] = '=HYPERLINK("http://evil.test","click")'
        body = to_csv(_report([check]))
        self.assertTrue(body.startswith("﻿run_id,target,check_id,title,module,module_name,severity,status"))
        self.assertIn("'=HYPERLINK", body)

    def test_json_export_block(self):
        body = json.loads(to_json(_report([_check("security_headers")]), exceptions_applied=2))
        self.assertEqual(body["target"], "https://example.com/")
        self.assertEqual(body["_export"]["format"], "vulncult-report/v1")
        self.assertEqual(body["_export"]["exceptions_applied"], 2)
        self.assertIn(body["_export"]["posture"]["grade"], "ABCDF")

    def test_sarif_fingerprints_are_stable_per_host(self):
        a = to_sarif(_report([_check("security_headers")]), run_id="r1")
        b = to_sarif(_report([_check("security_headers")]), run_id="r2")
        fa = a["runs"][0]["results"][0]["partialFingerprints"]
        self.assertEqual(fa, b["runs"][0]["results"][0]["partialFingerprints"])
        self.assertTrue(a["runs"][0]["automationDetails"]["id"].startswith("vulncult/"))

    def test_pdf_builds_with_cover_findings_and_proof(self):
        from scanner.report_pdf import build_report_html

        ledger = {"seq": 4, "entry_hash": "a" * 64, "recorded_at": "2026-12-02T10:00:00+00:00", "key_id": "k", "verify_url": "https://x.test/verify/t"}
        html_text = build_report_html(_report([_check("security_headers")]), ledger=ledger, prepared_for="Acme")
        for text in ("Security assessment report", "Executive summary", "Exposures", "Hardening improvements", "Entry #4", "Acme", "data:image/png;base64"):
            self.assertIn(text, html_text)
