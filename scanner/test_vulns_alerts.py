"""Exposure alerts: newly KEV-listed or high-EPSS CVEs matched against each site's latest scan."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone as dt_timezone
from itertools import count

from django.contrib.auth import get_user_model
from django.core import mail
from unittest import mock

from django.test import TestCase, override_settings

from scanner.models import (
    Advisory,
    AffectedRange,
    Asset,
    ComplianceProgramme,
    ExposureAlert,
    Organization,
    OrganizationMembership,
    ProgrammeAsset,
    Run,
    WebhookDelivery,
    WebhookSubscription,
)
from scanner.vulns.alerts import evaluate_alerts
from scanner.vulns.fingerprint import Detection

User = get_user_model()
NOW = datetime(2026, 12, 3, 9, tzinfo=dt_timezone.utc)
_ids = count(1)


def seed_catalogue():
    a = Advisory.objects.create(cve_id="CVE-2021-41773", title="Apache path traversal", severity="high",
                                cvss_score="7.5", known_exploited=True, epss_score="0.97", status="check_ready")
    AffectedRange.objects.create(advisory=a, product_key="apache_httpd", version_start="2.4.49",
                                 version_end="2.4.51", fixed_version="2.4.51", source="nvd")
    b = Advisory.objects.create(cve_id="CVE-2099-0002", title="nginx bug", severity="high", cvss_score="7.5",
                                known_exploited=False, epss_score="0.62", status="check_ready")
    AffectedRange.objects.create(advisory=b, product_key="nginx", version_end="1.25.0",
                                 fixed_version="1.25.0", source="nvd")
    c = Advisory.objects.create(cve_id="CVE-2099-0003", title="quiet nginx bug", severity="low", cvss_score="3.1",
                                known_exploited=False, epss_score="0.01", status="check_ready")
    AffectedRange.objects.create(advisory=c, product_key="nginx", version_end="1.25.0",
                                 fixed_version="1.25.0", source="nvd")


def _detection(server: str) -> Detection:
    product, _, version = server.partition("/")
    key = {"Apache": "apache_httpd", "nginx": "nginx"}[product]
    return Detection(product_key=key, version=version or None, source="header:server",
                     evidence=server, confidence="high")


def saved_run(*, owner, host, server=None, days_ago=0, inventory=True, target=None):
    run_id = f"run-{next(_ids)}"
    checks = [{"id": "tls", "status": "pass", "severity": "info"}]
    if inventory:
        detections = [_detection(server).to_dict()] if server else []
        checks.append({"id": "software_inventory", "status": "info", "severity": "info",
                       "evidence": {"detections": detections, "catalogue": {"synced_at": None, "stale": True}}})
    return Run.objects.create(
        id=run_id, owner=owner, target=target or f"https://{host}/", created_at=NOW - timedelta(days=days_ago),
        report={"id": run_id, "checks": checks},
    )


@override_settings(SITE_URL="https://vulncult.example", DEFAULT_FROM_EMAIL="alerts@vulncult.example")
class EvaluateAlertsTests(TestCase):
    def setUp(self):
        seed_catalogue()
        self.user = User.objects.create_user("ops@bank.test", "ops@bank.test", "x" * 16)

    def test_alert_for_latest_scan_running_affected_version(self):
        run = saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 1)
        alert = ExposureAlert.objects.get()
        self.assertEqual((alert.hostname, alert.run_id, alert.reason), ("bank.test", run.id, "kev"))
        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(message.subject, "CVE-2021-41773 is being exploited — bank.test may be affected")
        self.assertEqual(message.to, ["ops@bank.test"])
        self.assertIn("2.4.49", message.body)
        self.assertIn("2.4.51", message.body)
        self.assertIn("Apache", message.body)
        self.assertIn(f"https://vulncult.example/runs/{run.id}", message.body)

    def test_only_latest_scan_per_host_counts(self):
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49", days_ago=10)
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.58", days_ago=1)
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 0)

    def test_runs_without_inventory_do_not_replace_latest_scan(self):
        run = saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49", days_ago=10)
        saved_run(owner=self.user, host="bank.test", days_ago=1, inventory=False)
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 1)
        self.assertEqual(ExposureAlert.objects.get().run_id, run.id)

    def test_hostname_is_lower_cased_and_shared_across_targets(self):
        saved_run(owner=self.user, host="Bank.TEST", server="Apache/2.4.49", days_ago=5)
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.58", days_ago=1,
                  target="https://bank.test:8443/login")
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 0)
        ExposureAlert.objects.all().delete()
        Run.objects.all().delete()
        saved_run(owner=self.user, host="Bank.TEST", server="Apache/2.4.49")
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 1)
        self.assertEqual(ExposureAlert.objects.get().hostname, "bank.test")

    def test_no_duplicate_alerts(self):
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        evaluate_alerts({"CVE-2021-41773"})
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 0)
        self.assertEqual(ExposureAlert.objects.count(), 1)
        self.assertEqual(len(mail.outbox), 1)

    def test_only_changed_cves_alert(self):
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        self.assertEqual(evaluate_alerts({"CVE-2099-0002"}), 0)
        self.assertEqual(evaluate_alerts(set()), 0)
        self.assertFalse(ExposureAlert.objects.exists())

    def test_runs_without_changed_products_are_not_rematched(self):
        saved_run(owner=self.user, host="shop.test", server="nginx/1.24.0")
        with mock.patch("scanner.vulns.alerts.match_detections") as match:
            self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 0)
        match.assert_not_called()

    def test_epss_reason_and_low_epss_ignored(self):
        saved_run(owner=self.user, host="shop.test", server="nginx/1.24.0")
        self.assertEqual(evaluate_alerts({"CVE-2099-0002", "CVE-2099-0003"}), 1)
        alert = ExposureAlert.objects.get()
        self.assertEqual((alert.advisory.cve_id, alert.reason), ("CVE-2099-0002", "epss"))

    def _programme_org(self, *, verified=True):
        """Org 'Bank' (admin ciso@, viewer viewer@) with a programme asset bank.test."""
        admin = User.objects.create_user("ciso@bank.test", "ciso@bank.test", "x" * 16)
        viewer = User.objects.create_user("viewer@bank.test", "viewer@bank.test", "x" * 16)
        org = Organization.objects.create(name="Bank", slug="bank", owner=admin)
        OrganizationMembership.objects.create(organization=org, user=admin, role="admin", status="active")
        OrganizationMembership.objects.create(organization=org, user=viewer, role="viewer", status="active")
        programme = ComplianceProgramme.objects.create(organization=org, catalogue_version="1.0", tier=1,
                                                       institution_type="bank")
        asset = Asset.objects.create(owner=admin, hostname="bank.test", target="https://bank.test",
                                     verified_at=NOW - timedelta(days=30) if verified else None)
        ProgrammeAsset.objects.create(programme=programme, asset=asset)
        return org

    def test_programme_admins_also_alerted(self):  # scanner is a member of the org owning verified bank.test
        org = self._programme_org()
        OrganizationMembership.objects.create(organization=org, user=self.user, role="member", status="active")
        run = saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")

        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 2)
        self.assertEqual(sorted(ExposureAlert.objects.values_list("owner__email", flat=True)),
                         ["ciso@bank.test", "ops@bank.test"])
        self.assertEqual(sorted(m.to[0] for m in mail.outbox), ["ciso@bank.test", "ops@bank.test"])
        admin_mail = next(m for m in mail.outbox if m.to == ["ciso@bank.test"])
        self.assertIn("A recent VulnCult scan of bank.test by ops@bank.test in Bank", admin_mail.body)
        self.assertNotIn("Your most recent", admin_mail.body)
        self.assertIn(f"/runs/{run.id}", admin_mail.body)
        own_mail = next(m for m in mail.outbox if m.to == ["ops@bank.test"])
        self.assertIn("Your most recent VulnCult scan of bank.test", own_mail.body)

    def test_non_member_scan_of_programme_host_alerts_nobody_in_org(self):
        self._programme_org()
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")  # self.user is not a member
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 1)
        self.assertEqual(ExposureAlert.objects.get().owner, self.user)
        self.assertEqual([m.to for m in mail.outbox], [["ops@bank.test"]])

    def test_inactive_membership_does_not_share_alerts(self):
        org = self._programme_org()
        OrganizationMembership.objects.create(organization=org, user=self.user, role="member", status="pending")
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 1)
        self.assertEqual(ExposureAlert.objects.get().owner, self.user)

    def test_suspended_organization_admins_get_nothing(self):
        for status in ("suspended", "inactive"):
            with self.subTest(status=status):
                ExposureAlert.objects.all().delete()
                Run.objects.all().delete()
                Organization.objects.all().delete()
                User.objects.exclude(pk=self.user.pk).delete()
                mail.outbox.clear()
                org = self._programme_org()
                org.status = status
                org.save(update_fields=["status"])
                OrganizationMembership.objects.create(organization=org, user=self.user, role="member",
                                                      status="active")
                saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
                self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 1)
                self.assertEqual(ExposureAlert.objects.get().owner, self.user)
                self.assertEqual([m.to for m in mail.outbox], [["ops@bank.test"]])

    def test_email_failure_does_not_stop_other_alerts(self):
        other = User.objects.create_user("x@else.test", "x@else.test", "x" * 16)
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        saved_run(owner=other, host="else.test", server="Apache/2.4.49")
        WebhookSubscription.objects.create(customer=self.user, event_type="vulnerability_alert",
                                           url="https://hooks.bank.test/vc", secret="s" * 32)
        with mock.patch("scanner.vulns.alerts.send_mail", side_effect=ValueError("bad header")) as send:
            with self.assertLogs("scanner.vulns.alerts", level="ERROR"):
                self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 2)
        self.assertEqual(send.call_count, 2)
        self.assertEqual(ExposureAlert.objects.count(), 2)
        self.assertEqual(WebhookDelivery.objects.count(), 1)  # webhook still queued after the email failed

    def test_unverified_programme_asset_does_not_add_recipients(self):
        admin = User.objects.create_user("ciso@bank.test", "ciso@bank.test", "x" * 16)
        org = Organization.objects.create(name="Bank", slug="bank", owner=admin)
        OrganizationMembership.objects.create(organization=org, user=admin, role="owner", status="active")
        programme = ComplianceProgramme.objects.create(organization=org, catalogue_version="1.0", tier=1,
                                                       institution_type="bank")
        asset = Asset.objects.create(owner=admin, hostname="bank.test", target="https://bank.test")
        ProgrammeAsset.objects.create(programme=programme, asset=asset)
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 1)
        self.assertEqual(ExposureAlert.objects.get().owner, self.user)

    def test_ownerless_runs_ignored(self):
        saved_run(owner=None, host="bank.test", server="Apache/2.4.49")
        self.assertEqual(evaluate_alerts({"CVE-2021-41773"}), 0)
        self.assertFalse(ExposureAlert.objects.exists())
        self.assertEqual(len(mail.outbox), 0)

    def test_webhook_emitted(self):
        WebhookSubscription.objects.create(customer=self.user, event_type="vulnerability_alert",
                                           url="https://hooks.bank.test/vc", secret="s" * 32)
        WebhookSubscription.objects.create(customer=self.user, event_type="assessment_completed",
                                           url="https://hooks.bank.test/other", secret="s" * 32)
        run = saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        evaluate_alerts({"CVE-2021-41773"})
        delivery = WebhookDelivery.objects.get()  # queued only; delivery runs elsewhere
        self.assertEqual(delivery.event_type, "vulnerability_alert")
        data = delivery.payload["data"]["alert"]
        self.assertEqual(data["cve_id"], "CVE-2021-41773")
        self.assertEqual(data["hostname"], "bank.test")
        self.assertEqual(data["reason"], "kev")
        self.assertEqual(data["run_id"], run.id)
        self.assertEqual(data["product"], "apache_httpd")
        self.assertEqual(data["detected_version"], "2.4.49")
        self.assertEqual(data["fixed_version"], "2.4.51")


class AlertApiTests(TestCase):
    def setUp(self):
        seed_catalogue()
        self.user = User.objects.create_user("ops@bank.test", "ops@bank.test", "x" * 16)
        self.other = User.objects.create_user("x@else.test", "x@else.test", "x" * 16)
        saved_run(owner=self.user, host="bank.test", server="Apache/2.4.49")
        saved_run(owner=self.other, host="else.test", server="Apache/2.4.49")
        evaluate_alerts({"CVE-2021-41773"})
        self.mine = ExposureAlert.objects.get(owner=self.user)
        self.theirs = ExposureAlert.objects.get(owner=self.other)

    def test_signed_out_gets_401(self):
        self.assertEqual(self.client.get("/api/alerts").status_code, 401)
        self.assertEqual(self.client.post(f"/api/alerts/{self.mine.id}/read", content_type="application/json").status_code, 401)

    def test_alert_api_lists_and_marks_read(self):
        self.client.force_login(self.user)
        body = self.client.get("/api/alerts").json()
        self.assertEqual(body["unread"], 1)
        self.assertEqual([a["id"] for a in body["alerts"]], [self.mine.id])
        row = body["alerts"][0]
        self.assertEqual((row["cve_id"], row["hostname"], row["reason"], row["read"]),
                         ("CVE-2021-41773", "bank.test", "kev", False))
        response = self.client.post(f"/api/alerts/{self.mine.id}/read", content_type="application/json")
        self.assertEqual(response.status_code, 200)
        self.mine.refresh_from_db()
        self.assertIsNotNone(self.mine.read_at)
        body = self.client.get("/api/alerts").json()
        self.assertEqual(body["unread"], 0)
        self.assertTrue(body["alerts"][0]["read"])

    def test_cannot_mark_someone_elses_alert(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.post(f"/api/alerts/{self.theirs.id}/read", content_type="application/json").status_code, 404)
        self.theirs.refresh_from_db()
        self.assertIsNone(self.theirs.read_at)

    def test_cross_origin_post_rejected(self):
        self.client.force_login(self.user)
        response = self.client.post(f"/api/alerts/{self.mine.id}/read", content_type="application/json",
                                    HTTP_ORIGIN="https://evil.example")
        self.assertEqual(response.status_code, 403)
        self.mine.refresh_from_db()
        self.assertIsNone(self.mine.read_at)
