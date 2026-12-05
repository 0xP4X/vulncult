"""Data retention policy: old operational rows go, customer evidence stays."""
from __future__ import annotations

from datetime import timedelta
from io import StringIO

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from scanner.daily import RETENTION_TASK, run_daily_retention
from scanner.models import (
    AuditLog,
    CatalogueSync,
    CheckResult,
    DailyTaskRun,
    LedgerEntry,
    LedgerKey,
    PaymentEvent,
    Run,
    TrafficEvent,
    WebhookDelivery,
    WebhookSubscription,
)
from scanner.retention import apply_retention


def ago(days):
    return timezone.now() - timedelta(days=days)


def backdate(model, pk, field, when):
    model.objects.filter(pk=pk).update(**{field: when})


def make_run(run_id, *, owner=None, days_ago=0):
    return Run.objects.create(id=run_id, owner=owner, target="https://example.test",
                              created_at=ago(days_ago), report={"id": run_id, "checks": []})


class RetentionTests(TestCase):
    def removed(self, name, **kw):
        return {o.name: o for o in apply_retention(**kw)}[name]

    def test_old_traffic_is_deleted_recent_kept(self):
        old = TrafficEvent.objects.create(kind="pageview", path="/old")
        TrafficEvent.objects.create(kind="pageview", path="/new")
        backdate(TrafficEvent, old.pk, "created_at", ago(120))
        self.assertEqual(self.removed("traffic").removed, 1)
        self.assertEqual(list(TrafficEvent.objects.values_list("path", flat=True)), ["/new"])

    def test_dry_run_changes_nothing(self):
        old = TrafficEvent.objects.create(kind="pageview", path="/old")
        backdate(TrafficEvent, old.pk, "created_at", ago(120))
        outcome = self.removed("traffic", dry_run=True)
        self.assertEqual((outcome.matched, outcome.removed), (1, 0))
        self.assertTrue(TrafficEvent.objects.exists())

    def test_anonymous_runs_expire_but_owned_and_ledgered_runs_stay(self):
        user = get_user_model().objects.create_user("owner@example.test", "owner@example.test", "x" * 16)
        gone = make_run("anon-old", days_ago=120)
        CheckResult.objects.create(run=gone, module="headers", check_id="hsts", status="pass", title="t")
        make_run("anon-new", days_ago=5)
        make_run("owned-old", owner=user, days_ago=400)
        make_run("anon-ledgered", days_ago=400)
        key = LedgerKey.objects.create(key_id="k1", public_key="pk")
        LedgerEntry.objects.create(seq=1, entry_hash="h1", prev_hash="0", body="{}", signature="s",
                                   key=key, recorded_at=ago(400), run_id="anon-ledgered", host="example.test")
        self.assertEqual(self.removed("anonymous_runs").removed, 1)
        self.assertEqual(set(Run.objects.values_list("id", flat=True)), {"anon-new", "owned-old", "anon-ledgered"})
        self.assertFalse(CheckResult.objects.filter(run_id="anon-old").exists())

    def test_pending_webhook_deliveries_are_never_removed(self):
        sub = WebhookSubscription.objects.create(
            customer=get_user_model().objects.create_user("w@example.test", "w@example.test", "x" * 16),
            event_type="run_completed", url="https://hooks.example.test/x", secret="s")
        done = WebhookDelivery.objects.create(subscription=sub, event_type="run", url=sub.url, status="delivered")
        pending = WebhookDelivery.objects.create(subscription=sub, event_type="run", url=sub.url)
        for d in (done, pending):
            backdate(WebhookDelivery, d.pk, "scheduled_at", ago(60))
        self.assertEqual(self.removed("webhook_deliveries").removed, 1)
        self.assertEqual(list(WebhookDelivery.objects.values_list("pk", flat=True)), [pending.pk])

    def test_latest_catalogue_sync_is_always_kept(self):
        for days in (200, 100):
            CatalogueSync.objects.create(started_at=ago(days), status="ok")
        self.assertEqual(self.removed("catalogue_syncs").removed, 1)
        self.assertEqual(CatalogueSync.objects.count(), 1)

    def test_audit_log_keeps_thirteen_months(self):
        old = AuditLog.objects.create(action="run_created", resource_type="run", resource_id="a")
        year = AuditLog.objects.create(action="run_created", resource_type="run", resource_id="b")
        backdate(AuditLog, old.pk, "created_at", ago(401))
        backdate(AuditLog, year.pk, "created_at", ago(366))
        self.assertEqual(self.removed("audit_log").removed, 1)
        self.assertEqual(list(AuditLog.objects.values_list("resource_id", flat=True)), ["b"])

    def test_payment_payloads_are_cleared_not_deleted(self):
        event = PaymentEvent.objects.create(provider="paystack", event_id="e1", event_type="charge.success",
                                            payload={"card": "x"})
        backdate(PaymentEvent, event.pk, "received_at", ago(400))
        self.assertEqual(self.removed("payment_payloads").removed, 1)
        event.refresh_from_db()
        self.assertEqual(event.payload, {})

    @override_settings(RETENTION_TRAFFIC_DAYS=0)
    def test_zero_days_turns_a_rule_off(self):
        old = TrafficEvent.objects.create(kind="pageview", path="/old")
        backdate(TrafficEvent, old.pk, "created_at", ago(1000))
        self.assertEqual(self.removed("traffic").removed, 0)
        self.assertTrue(TrafficEvent.objects.exists())

    def test_batches_delete_everything_eligible(self):
        from scanner import retention
        TrafficEvent.objects.bulk_create([TrafficEvent(kind="pageview", path=f"/{i}") for i in range(7)])
        TrafficEvent.objects.update(created_at=ago(120))
        old_batch = retention.BATCH_SIZE
        retention.BATCH_SIZE = 3
        try:
            self.assertEqual(self.removed("traffic").removed, 7)
        finally:
            retention.BATCH_SIZE = old_batch

    def test_daily_retention_runs_once_a_day(self):
        old = TrafficEvent.objects.create(kind="pageview", path="/old")
        backdate(TrafficEvent, old.pk, "created_at", ago(120))
        self.assertTrue(run_daily_retention())
        self.assertFalse(run_daily_retention())
        self.assertFalse(TrafficEvent.objects.exists())
        self.assertEqual(DailyTaskRun.objects.filter(name=RETENTION_TASK).count(), 1)

    def test_command_reports_and_rejects_unknown_rules(self):
        out = StringIO()
        call_command("prune_data", "--dry-run", stdout=out)
        self.assertIn("Audit log", out.getvalue())
        from django.core.management.base import CommandError
        with self.assertRaises(CommandError):
            call_command("prune_data", "--only", "nope", stdout=StringIO())


class LeadRetentionTests(TestCase):
    def test_stale_leads_go_won_leads_stay(self):
        from scanner.models import Lead
        stale = Lead.objects.create(name="A", email="a@example.test")
        won = Lead.objects.create(name="B", email="b@example.test", status=Lead.Status.WON)
        fresh = Lead.objects.create(name="C", email="c@example.test")
        Lead.objects.filter(pk__in=[stale.pk, won.pk]).update(updated_at=ago(800))
        outcome = {o.name: o for o in apply_retention()}["leads"]
        self.assertEqual(outcome.removed, 1)
        self.assertEqual(set(Lead.objects.values_list("pk", flat=True)), {won.pk, fresh.pk})
