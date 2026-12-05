"""Data retention: what VulnCult keeps, for how long, and the daily clean-up.

Every table that grows without bound has one rule here. The worker runs
``apply_retention()`` once a UTC day (see ``scanner.daily``), and staff can
preview or run it by hand with ``manage.py prune_data [--dry-run]``.

What is never deleted automatically:

* Customer reports (``Run``) that belong to an account, their findings and
  check results. Customers delete those themselves, or by closing the account.
* Any run recorded in the signed evidence ledger: deleting it would break the
  receipt a customer may already have shared.
* Accounts, organizations, subscriptions, invoices, consent records, won
  leads, advisories and the ledger itself.
* Account-owned reports are separately capped at ``VV_MAX_RUNS`` (100) per
  account when a new report is saved (``scanner.services``).

Deletes run in small batches by primary key so a large backlog never holds a
long lock on the production database. Each window can be changed with an
environment variable (``VV_RETENTION_<NAME>_DAYS``); a value of 0 turns that
rule off.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from django.conf import settings
from django.db.models import Q, QuerySet
from django.utils import timezone

logger = logging.getLogger(__name__)

BATCH_SIZE = 2000
MAX_BATCHES_PER_RULE = 250  # at most 500k rows per rule per day; the rest waits for tomorrow


@dataclass(frozen=True)
class Rule:
    name: str
    label: str
    days: int
    action: str  # "delete" or "clear payload"
    why: str
    queryset: Callable[[datetime], QuerySet]
    clear: Callable[[QuerySet], int] | None = None


def _days(name: str, default: int) -> int:
    value = getattr(settings, f"RETENTION_{name.upper()}_DAYS", default)
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def rules() -> list[Rule]:
    from scanner.models import (
        AdminChatMessage,
        ApiRequest,
        AssessmentJob,
        AuditLog,
        CatalogueSync,
        CheckoutIntent,
        DailyTaskRun,
        ExposureAlert,
        Lead,
        LedgerEntry,
        OrganizationInvitation,
        PaymentEvent,
        Run,
        TrafficEvent,
        WebhookDelivery,
    )

    def anonymous_runs(cutoff):
        ledgered = LedgerEntry.objects.values("run_id")
        return Run.objects.filter(owner__isnull=True, created_at__lt=cutoff).exclude(id__in=ledgered)

    return [
        Rule("traffic", "Traffic events", _days("traffic", settings.ANALYTICS_RETENTION_DAYS), "delete",
             "Page-view analytics; the dashboards only chart the last 90 days.",
             lambda c: TrafficEvent.objects.filter(created_at__lt=c)),
        Rule("api_requests", "API request log", _days("api_requests", 90), "delete",
             "Per-call API log used for rate limits, usage charts and support.",
             lambda c: ApiRequest.objects.filter(created_at__lt=c)),
        Rule("webhook_deliveries", "Webhook deliveries", _days("webhook_deliveries", 30), "delete",
             "Finished delivery attempts; pending ones are never removed.",
             lambda c: WebhookDelivery.objects.filter(scheduled_at__lt=c).exclude(status=WebhookDelivery.Status.PENDING)),
        Rule("jobs", "Finished scan jobs", _days("jobs", 30), "delete",
             "Queue bookkeeping; the report itself is kept on the run.",
             lambda c: AssessmentJob.objects.filter(
                 status__in=[AssessmentJob.Status.SUCCEEDED, AssessmentJob.Status.FAILED], created_at__lt=c)),
        Rule("anonymous_runs", "Reports with no account", _days("anonymous_runs", 90), "delete",
             "Free scans run without signing in, and reports left behind by closed accounts. "
             "Runs in the signed evidence ledger are kept.",
             anonymous_runs),
        Rule("catalogue_syncs", "Catalogue sync history", _days("catalogue_syncs", 60), "delete",
             "Daily feed-sync log; the newest finished sync is always kept.",
             lambda c: CatalogueSync.objects.filter(started_at__lt=c).exclude(
                 pk__in=CatalogueSync.objects.order_by("-started_at").values("pk")[:1])),
        Rule("daily_tasks", "Daily task claims", _days("daily_tasks", 90), "delete",
             "One row per day per maintenance task.",
             lambda c: DailyTaskRun.objects.filter(day__lt=c.date())),
        Rule("exposure_alerts", "Exposure alerts", _days("exposure_alerts", 365), "delete",
             "New-CVE alerts sent to customers; a year covers any follow-up.",
             lambda c: ExposureAlert.objects.filter(created_at__lt=c)),
        Rule("invitations", "Closed team invitations", _days("invitations", 30), "delete",
             "Invitations 30 days after they were accepted, declined, revoked or expired.",
             lambda c: OrganizationInvitation.objects.filter(
                 Q(expires_at__lt=c) | Q(accepted_at__lt=c) | Q(declined_at__lt=c) | Q(revoked_at__lt=c))),
        Rule("checkouts", "Abandoned checkouts", _days("checkouts", 180), "delete",
             "Checkout attempts that never completed.",
             lambda c: CheckoutIntent.objects.filter(completed_at__isnull=True, subscription__isnull=True, created_at__lt=c)),
        Rule("leads", "Sales leads", _days("leads", 730), "delete",
             "Leads with no activity for 24 months, as the privacy policy promises. Won leads are kept.",
             lambda c: Lead.objects.filter(updated_at__lt=c).exclude(status=Lead.Status.WON)),
        Rule("ops_chat", "Ops chat history", _days("ops_chat", 180), "delete",
             "Internal staff chat.",
             lambda c: AdminChatMessage.objects.filter(created_at__lt=c)),
        Rule("audit_log", "Audit log", _days("audit_log", 400), "delete",
             "Security audit trail. Kept 13 months so a full year is always available to auditors.",
             lambda c: AuditLog.objects.filter(created_at__lt=c)),
        Rule("payment_payloads", "Payment webhook payloads", _days("payment_payloads", settings.PAYMENT_EVENT_RETENTION_DAYS),
             "clear payload",
             "Raw provider payloads are emptied; the event row stays for reconciliation.",
             lambda c: PaymentEvent.objects.filter(received_at__lt=c).exclude(payload={}),
             clear=lambda qs: qs.update(payload={})),
    ]


@dataclass
class Outcome:
    name: str
    label: str
    days: int
    action: str
    matched: int
    removed: int
    complete: bool  # False when the daily batch cap stopped the rule early


def _delete_in_batches(qs: QuerySet) -> tuple[int, bool]:
    removed = 0
    model = qs.model
    for _ in range(MAX_BATCHES_PER_RULE):
        pks = list(qs.values_list("pk", flat=True)[:BATCH_SIZE])
        if not pks:
            return removed, True
        # Count only the rows of this model, not the cascaded children.
        _, per_model = model.objects.filter(pk__in=pks).delete()
        removed += per_model.get(model._meta.label, 0)
    return removed, not qs.exists()


def apply_retention(*, dry_run: bool = False, now: datetime | None = None, only: set[str] | None = None) -> list[Outcome]:
    """Apply every enabled rule; one failing rule never stops the others."""
    now = now or timezone.now()
    outcomes: list[Outcome] = []
    for rule in rules():
        if only and rule.name not in only:
            continue
        if rule.days <= 0:
            outcomes.append(Outcome(rule.name, rule.label, 0, rule.action, 0, 0, True))
            continue
        cutoff = now - timedelta(days=rule.days)
        try:
            qs = rule.queryset(cutoff)
            matched = qs.count()
            removed, complete = 0, True
            if not dry_run and matched:
                if rule.clear:
                    removed = rule.clear(qs)
                else:
                    removed, complete = _delete_in_batches(qs)
            outcomes.append(Outcome(rule.name, rule.label, rule.days, rule.action, matched, removed, complete))
        except Exception:
            logger.exception("retention: rule %s failed", rule.name)
            outcomes.append(Outcome(rule.name, rule.label, rule.days, "error", 0, 0, False))
    if not dry_run and not only:
        _clear_expired_sessions()
    total = sum(o.removed for o in outcomes)
    if not dry_run:
        logger.info("retention: removed %d rows (%s)", total,
                    ", ".join(f"{o.name}={o.removed}" for o in outcomes if o.removed))
    return outcomes


def _clear_expired_sessions() -> None:
    from importlib import import_module

    try:
        import_module(settings.SESSION_ENGINE).SessionStore.clear_expired()
    except Exception:
        logger.exception("retention: could not clear expired sessions")


def policy_rows() -> list[dict]:
    """The policy as data, for the admin and the docs."""
    return [{"name": r.name, "label": r.label, "days": r.days, "action": r.action, "why": r.why} for r in rules()]
