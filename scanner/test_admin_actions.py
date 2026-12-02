"""End-to-end checks for the admin tools staff use to fix customer issues.

Each action is driven through the real changelist POST, the way a staff
member triggers it, and the resulting data, confirmation message and audit
trail are asserted.
"""
from __future__ import annotations

from datetime import date, timedelta

from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from scanner.models import (
    Advisory,
    ApiKey,
    AuditLog,
    BillingRecord,
    Lead,
    Organization,
    Plan,
    Subscription,
)
from scanner.tests import subscribe

User = get_user_model()


class AdminActionTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_superuser("ops@vulncult.test", "ops@vulncult.test", "x" * 16)
        self.client.force_login(self.staff)
        self.customer = User.objects.create_user("cust@vulncult.test", "cust@vulncult.test", "y" * 16)

    def run_action(self, model: str, action: str, ids):
        url = reverse(f"admin:scanner_{model}_changelist")
        response = self.client.post(
            url,
            {"action": action, "_selected_action": [str(i) for i in ids], "index": 0},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        return [str(m) for m in get_messages(response.wsgi_request)]

    # Subscriptions -----------------------------------------------------
    def test_subscription_status_actions_confirm_and_audit(self):
        sub = subscribe(self.customer)
        msgs = self.run_action("subscription", "mark_subscriptions_past_due", [sub.pk])
        sub.refresh_from_db()
        self.assertEqual(sub.status, Subscription.Status.PAST_DUE)
        self.assertTrue(any("past due" in m.lower() for m in msgs), msgs)
        self.assertTrue(
            AuditLog.objects.filter(action=AuditLog.Action.SUBSCRIPTION_CHANGED, resource_id=str(sub.pk)).exists()
        )

    def test_cancel_then_reactivate_clears_cancellation(self):
        sub = subscribe(self.customer)
        self.run_action("subscription", "mark_subscriptions_canceled", [sub.pk])
        sub.refresh_from_db()
        self.assertEqual(sub.status, Subscription.Status.CANCELED)
        self.assertEqual(sub.canceled_on, timezone.localdate())
        self.run_action("subscription", "mark_subscriptions_active", [sub.pk])
        sub.refresh_from_db()
        self.assertEqual(sub.status, Subscription.Status.ACTIVE)
        self.assertIsNone(sub.canceled_on)
        self.assertFalse(sub.cancel_at_period_end)

    def test_extend_period_adds_thirty_days_and_confirms(self):
        sub = subscribe(self.customer)
        before = sub.current_period_end
        msgs = self.run_action("subscription", "extend_subscription_period", [sub.pk])
        sub.refresh_from_db()
        self.assertEqual(sub.current_period_end, before + timedelta(days=30))
        self.assertTrue(msgs, "staff should see a confirmation")

    # Billing -----------------------------------------------------------
    def test_mark_paid_keeps_existing_paid_date(self):
        sub = subscribe(self.customer)
        earlier = date(2026, 1, 5)
        paid = BillingRecord.objects.create(
            subscription=sub, description="Jan", amount=29, currency="USD",
            status=BillingRecord.Status.PAID, issued_on=earlier, paid_on=earlier,
        )
        open_ = BillingRecord.objects.create(
            subscription=sub, description="Feb", amount=29, currency="USD",
            status=BillingRecord.Status.SENT, issued_on=date(2026, 2, 5),
        )
        void = BillingRecord.objects.create(
            subscription=sub, description="Mar", amount=29, currency="USD",
            status=BillingRecord.Status.VOID, issued_on=date(2026, 3, 5),
        )
        msgs = self.run_action("billingrecord", "mark_billing_paid", [paid.pk, open_.pk, void.pk])
        paid.refresh_from_db()
        open_.refresh_from_db()
        void.refresh_from_db()
        self.assertEqual(void.status, BillingRecord.Status.VOID)
        self.assertEqual(paid.paid_on, earlier)
        self.assertEqual(open_.status, BillingRecord.Status.PAID)
        self.assertEqual(open_.paid_on, timezone.localdate())
        self.assertTrue(any("1" in m for m in msgs), msgs)

    # API keys ----------------------------------------------------------
    def test_revoke_keys_keeps_original_revocation_time_and_audits(self):
        key, _ = ApiKey.issue(self.customer, name="ci")
        msgs = self.run_action("apikey", "revoke_api_keys", [key.pk])
        key.refresh_from_db()
        self.assertFalse(key.is_active)
        first = key.revoked_at
        self.assertIsNotNone(first)
        self.run_action("apikey", "revoke_api_keys", [key.pk])
        key.refresh_from_db()
        self.assertEqual(key.revoked_at, first)
        self.assertTrue(msgs)
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.Action.API_KEY_REVOKED).exists())

    # Leads and advisories ---------------------------------------------
    def test_lead_actions_confirm(self):
        lead = Lead.objects.create(name="Ada", email="ada@example.com", company="Acme", consent=True)
        msgs = self.run_action("lead", "mark_lead_qualified", [lead.pk])
        lead.refresh_from_db()
        self.assertEqual(lead.status, Lead.Status.QUALIFIED)
        self.assertTrue(msgs)

    def test_advisory_actions_confirm(self):
        adv = Advisory.objects.create(cve_id="CVE-2099-0001", title="Test")
        msgs = self.run_action("advisory", "mark_reviewed", [adv.pk])
        adv.refresh_from_db()
        self.assertEqual(adv.status, Advisory.Status.REVIEWED)
        self.assertTrue(msgs)

    # Provisioning ------------------------------------------------------
    def test_provision_business_for_user(self):
        url = reverse("admin:auth_user_changelist")
        response = self.client.post(
            url,
            {"action": "create_subscription_for_user", "_selected_action": [str(self.customer.pk)], "index": 0},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        org = Organization.objects.get(owner=self.customer)
        self.assertTrue(Subscription.objects.filter(organization=org, plan__slug="business").exists())

    # Every page staff can open renders --------------------------------
    def test_all_changelists_and_add_pages_render(self):
        subscribe(self.customer)
        index = self.client.get(reverse("admin:index"))
        self.assertEqual(index.status_code, 200)
        from scanner.admin_site import admin_site

        for model, model_admin in admin_site._registry.items():
            info = (model._meta.app_label, model._meta.model_name)
            with self.subTest(model=model.__name__):
                response = self.client.get(reverse("admin:%s_%s_changelist" % info))
                self.assertEqual(response.status_code, 200)
                if model_admin.has_add_permission(response.wsgi_request):
                    add = self.client.get(reverse("admin:%s_%s_add" % info))
                    self.assertEqual(add.status_code, 200)
                first = model._default_manager.first()
                if first is not None:
                    change = self.client.get(reverse("admin:%s_%s_change" % info, args=[first.pk]))
                    self.assertEqual(change.status_code, 200)

    def test_account_page_shows_customer_overview(self):
        subscribe(self.customer)
        response = self.client.get(reverse("admin:auth_user_change", args=[self.customer.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "vc-c360")
        self.assertContains(response, "Open findings")


class SubscriptionAddFormTests(TestCase):
    """Staff add a plan by picking a customer and a plan; everything else is filled in."""

    def setUp(self):
        self.staff = User.objects.create_superuser("ops@vulncult.test", "ops@vulncult.test", "x" * 16)
        self.client.force_login(self.staff)
        self.customer = User.objects.create_user("cust@vulncult.test", "cust@vulncult.test", "y" * 16)
        self.customer.first_name = "Cara"
        self.customer.save()
        self.plan = Plan.objects.get(slug="business")
        self.url = reverse("admin:scanner_subscription_add")

    def post(self, **extra):
        data = {
            "customer": self.customer.pk,
            "plan": self.plan.pk,
            "status": "active",
            "started_on": "2026-01-31",
            "billing_period": "1",
            "notes": "",
            **extra,
        }
        return self.client.post(self.url, data, follow=True)

    def test_add_page_is_short(self):
        response = self.client.get(self.url + f"?customer={self.customer.pk}")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Customer account")
        self.assertNotContains(response, "provider_subscription_id")
        self.assertNotContains(response, 'name="monthly_amount"')

    def test_customer_and_plan_is_enough(self):
        response = self.post()
        self.assertEqual(response.status_code, 200)
        sub = Subscription.objects.get()
        self.assertEqual(sub.organization.owner, self.customer)
        self.assertEqual(sub.monthly_amount, self.plan.monthly_price)
        self.assertEqual(sub.currency, self.plan.currency)
        self.assertEqual(sub.contact_email, "cust@vulncult.test")
        self.assertEqual(str(sub.current_period_end), "2026-02-28")
        self.assertEqual(sub.provider, "manual")
        self.assertTrue(AuditLog.objects.filter(action=AuditLog.Action.SUBSCRIPTION_CHANGED, resource_id=str(sub.pk)).exists())
        self.assertContains(response, "now has Business")

    def test_price_override_and_custom_end(self):
        self.post(price_override="0", billing_period="custom", custom_end="2026-12-31")
        sub = Subscription.objects.get()
        self.assertEqual(sub.monthly_amount, 0)
        self.assertEqual(str(sub.current_period_end), "2026-12-31")

    def test_needs_customer_or_organization(self):
        response = self.post(customer="")
        self.assertContains(response, "Choose a customer account or an existing organization.")
        self.assertFalse(Subscription.objects.exists())

    def test_refuses_a_second_open_subscription(self):
        subscribe(self.customer)
        response = self.post()
        self.assertContains(response, "already has a")
        self.assertEqual(Subscription.objects.count(), 1)


class ModuleProgressHookTests(TestCase):
    def test_reporting_list_reports_each_module_once_in_order(self):
        from verifier import _ReportingModules

        seen = []
        mods = _ReportingModules(["tls", "headers"], seen.append)
        self.assertTrue("tls" in mods)
        self.assertTrue("tls" in mods)
        self.assertFalse("cors" in mods)
        self.assertTrue("headers" in mods)
        self.assertEqual(seen, ["tls", "headers"])
        self.assertEqual(list(mods), ["tls", "headers"])

    def test_job_reports_resolved_modules(self):
        from scanner.models import AssessmentJob

        owner = User.objects.create_user("jobs@vulncult.test", "jobs@vulncult.test", "z" * 16)
        job = AssessmentJob.objects.create(owner=owner, target="https://example.test", profile="full", modules=[])
        data = job.to_public()
        self.assertGreater(data["total_modules"], 10)
        self.assertEqual(data["modules_completed"], 0)
        self.assertEqual(data["completed_modules"], [])
