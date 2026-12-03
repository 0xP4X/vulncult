from __future__ import annotations

from datetime import timedelta

from django.contrib import admin, messages
from django.contrib.auth import get_user_model
from django.contrib.auth.admin import GroupAdmin, UserAdmin as BaseUserAdmin
from django.contrib.auth.models import Group
from django.db.models import Count, Q
from django.utils import timezone
from django.utils.text import slugify

from .admin_site import admin_site
from .audit import log_audit
from .admin_display import (
    host_column,
    progress_column,
    report_link,
    severity_column,
    status_column,
    when_column,
)
from .models import (
    AdminChatMessage,
    Advisory,
    AffectedRange,
    ApiKey,
    AssessmentJob,
    ApiRequest,
    Asset,
    AuditLog,
    BillingRecord,
    CatalogueSync,
    CheckoutIntent,
    CheckResult,
    Finding,
    FindingException,
    ConsentRecord,
    CustomerProfile,
    DailyTaskRun,
    ExposureAlert,
    Lead,
    PaymentEvent,
    Plan,
    Run,
    ScanSchedule,
    SsoConnection,
    Subscription,
    Organization,
    ComplianceProgramme,
    OrganizationInvitation,
    ProgrammeAsset,
    RegisterEntry,
    OrganizationMembership,
    TrafficEvent,
    WebhookDelivery,
    WebhookSubscription,
)

# Use standard UserAdmin (2FA removed for now)
BaseUserAdminWith2FA = BaseUserAdmin
TWO_FACTOR_AVAILABLE = False


User = get_user_model()


class ReadOnlyAdmin(admin.ModelAdmin):
    def get_readonly_fields(self, request, obj=None):
        return tuple(field.name for field in self.model._meta.fields)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


class SubscriptionInline(admin.TabularInline):
    model = Subscription
    fk_name = "organization"
    extra = 0
    readonly_fields = ("provider_email_token", "created_at", "updated_at")
    fields = (
        "plan",
        "status",
        "provider",
        "provider_customer_id",
        "provider_subscription_id",
        "monthly_amount",
        "currency",
        "seats",
        "started_on",
        "current_period_end",
        "cancel_at_period_end",
        "canceled_on",
    )
    verbose_name = "Subscription"
    verbose_name_plural = "Subscriptions"


class CustomUserAdmin(BaseUserAdmin):
    list_display = ("email", "username", "is_staff", "is_active", "date_joined")
    list_filter = ("is_staff", "is_active", "is_superuser")
    search_fields = ("email", "username")
    ordering = ("-date_joined",)

    def get_inline_instances(self, request, obj=None):
        if obj is None:
            return []
        return super().get_inline_instances(request, obj)

    def change_view(self, request, object_id, form_url="", extra_context=None):
        from .admin_customer import customer_summary

        extra_context = dict(extra_context or {})
        user = self.get_object(request, object_id)
        if user is not None:
            extra_context["customer"] = customer_summary(user)
        return super().change_view(request, object_id, form_url, extra_context)

    # Quick actions for common operations
    actions = ("create_subscription_for_user",)

    @admin.action(description="Create Business subscription for selected users")
    def create_subscription_for_user(self, request, queryset):
        plan = Plan.objects.filter(slug="business").first()
        if not plan:
            self.message_user(request, "Business plan not found", level=messages.ERROR)
            return

        provisioned = 0
        created_subscriptions = 0
        for user in queryset:
            from scanner.organizations import ensure_owned_organization

            organization = ensure_owned_organization(user)

            _, subscription_created = Subscription.objects.get_or_create(
                organization=organization,
                plan=plan,
                defaults={
                    "status": Subscription.Status.ACTIVE,
                    "monthly_amount": plan.monthly_price,
                    "currency": plan.currency,
                    "provider": "paystack",
                    "started_on": timezone.localdate(),
                    "current_period_end": timezone.localdate() + timedelta(days=30),
                    "seats": 1,
                },
            )
            provisioned += 1
            if subscription_created:
                created_subscriptions += 1

        self.message_user(
            request,
            f"Provisioned Business subscriptions for {provisioned} user(s) "
            f"({created_subscriptions} new).",
        )


# Replace default User admin with custom one that has subscription inline
# Unregister from both default site and custom site if present
try:
    admin.site.unregister(User)
except admin.sites.NotRegistered:
    pass
try:
    admin_site.unregister(User)
except admin.sites.NotRegistered:
    pass
admin_site.register(User, CustomUserAdmin)
admin_site.register(Group, GroupAdmin)


@admin.register(Run, site=admin_site)
class RunAdmin(admin.ModelAdmin):
    list_display = (host_column("target"), "profile", severity_column("risk", "Risk"), "findings", "owner", when_column("created_at", "Ran"), report_link, "id")
    list_display_links = ("id",)
    list_filter = ("profile", "risk", "authorized")
    search_fields = ("id", "target", "headline", "owner__email")
    readonly_fields = ("id", "created_at", "report", "owner")
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        return False


@admin.register(AssessmentJob, site=admin_site)
class AssessmentJobAdmin(admin.ModelAdmin):
    list_display = (host_column("target"), status_column("status"), progress_column("progress"), "stage", "owner", when_column("created_at", "Queued"), "id")
    list_display_links = ("id",)
    list_filter = ("status", "profile")
    search_fields = ("id", "target", "owner__email", "stage")
    readonly_fields = (
        "id",
        "owner",
        "target",
        "profile",
        "modules",
        "payload",
        "created_at",
        "started_at",
        "finished_at",
    )
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        return False


@admin.register(CheckResult, site=admin_site)
class CheckResultAdmin(admin.ModelAdmin):
    list_display = ("check_id", status_column("status", "Result"), severity_column("severity"), "module", "run", "is_finding")
    list_filter = ("status", "severity", "is_finding", "module")
    search_fields = ("check_id", "title", "run__id", "run__target")
    readonly_fields = tuple(field.name for field in CheckResult._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(Finding, site=admin_site)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("title", severity_column("severity"), status_column("status"), "module", "run", when_column("created_at", "Found"))
    list_filter = ("severity", "status", "module")
    search_fields = ("check_id", "title", "run__id", "run__target", "run__owner__email")
    readonly_fields = tuple(field.name for field in Finding._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(ConsentRecord, site=admin_site)
class ConsentRecordAdmin(ReadOnlyAdmin):
    list_display = ("kind", "granted", "user", "email", "version", "created_at")
    list_filter = ("kind", "granted", "version")
    search_fields = ("email", "user__email", "visitor_hash")
    ordering = ("-created_at",)


@admin.action(description="Mark selected advisories as reviewed")
def mark_reviewed(modeladmin, request, queryset):
    updated = queryset.exclude(status=Advisory.Status.REVIEWED).update(status=Advisory.Status.REVIEWED)
    modeladmin.message_user(request, f"{updated} advisory record(s) marked reviewed.", messages.SUCCESS)


@admin.action(description="Mark selected advisories as retired")
def mark_retired(modeladmin, request, queryset):
    updated = queryset.exclude(status=Advisory.Status.RETIRED).update(status=Advisory.Status.RETIRED)
    modeladmin.message_user(request, f"{updated} advisory record(s) retired; they no longer appear in the catalog.", messages.SUCCESS)


@admin.register(Advisory, site=admin_site)
class AdvisoryAdmin(admin.ModelAdmin):
    list_display = (
        "cve_id",
        "severity",
        "cvss_score",
        "status",
        "safety_class",
        "has_check_display",
        "known_exploited",
        "known_ransomware",
        "published",
    )
    list_filter = (
        "status",
        "safety_class",
        "severity",
        "known_exploited",
        "known_ransomware",
        "source",
    )
    search_fields = ("cve_id", "title", "description", "check_id")
    readonly_fields = ("raw", "created_at", "updated_at")
    date_hierarchy = "published"
    ordering = ("-published", "cve_id")
    actions = (mark_reviewed, mark_retired)
    fieldsets = (
        (
            "Identity",
            {
                "fields": (
                    "cve_id",
                    "title",
                    "description",
                    "published",
                    "modified",
                    "source",
                    "source_url",
                )
            },
        ),
        (
            "Risk",
            {
                "fields": (
                    "severity",
                    "cvss_score",
                    "cvss_vector",
                    "cwe_ids",
                    "known_exploited",
                    "known_ransomware",
                    "exploit_added",
                    "kev_due_date",
                    "required_action",
                )
            },
        ),
        (
            "Affected products",
            {"fields": ("products", "affected", "fixed_versions")},
        ),
        (
            "Verification workflow",
            {
                "fields": (
                    "status",
                    "safety_class",
                    "check_id",
                    "notes",
                )
            },
        ),
        ("References", {"fields": ("references",)}),
        (
            "Raw source",
            {"classes": ("collapse",), "fields": ("raw", "created_at", "updated_at")},
        ),
    )

    @admin.display(boolean=True, description="Check")
    def has_check_display(self, obj: Advisory) -> bool:
        return obj.has_check

    def has_add_permission(self, request):
        return False


@admin.register(AffectedRange, site=admin_site)
class AffectedRangeAdmin(ReadOnlyAdmin):
    list_display = (
        "advisory",
        "product_key",
        "version_start",
        "start_inclusive",
        "version_end",
        "end_inclusive",
        "fixed_version",
        "source",
    )
    list_filter = ("source", "product_key")
    search_fields = ("advisory__cve_id", "product_key")
    list_select_related = ("advisory",)


@admin.register(CatalogueSync, site=admin_site)
class CatalogueSyncAdmin(ReadOnlyAdmin):
    list_display = ("started_at", "finished_at", "status")
    list_filter = ("status",)
    date_hierarchy = "started_at"
    ordering = ("-started_at",)


@admin.register(ExposureAlert, site=admin_site)
class ExposureAlertAdmin(ReadOnlyAdmin):
    list_display = ("created_at", "owner", "hostname", "advisory", "reason", "read_at")
    list_filter = ("reason", "created_at")
    search_fields = ("hostname", "owner__email", "owner__username", "advisory__cve_id")
    list_select_related = ("owner", "advisory")
    date_hierarchy = "created_at"
    ordering = ("-created_at",)


@admin.register(DailyTaskRun, site=admin_site)
class DailyTaskRunAdmin(ReadOnlyAdmin):
    list_display = ("day", "name", "created_at")
    list_filter = ("name",)
    ordering = ("-day", "name")


@admin.register(AdminChatMessage, site=admin_site)
class AdminChatMessageAdmin(ReadOnlyAdmin):
    list_display = ("author_name", "preview", "created_at")
    search_fields = ("author_name", "body")
    ordering = ("-created_at",)

    @admin.display(description="Message")
    def preview(self, obj: AdminChatMessage) -> str:
        return obj.body[:90]


@admin.register(Plan, site=admin_site)
class PlanAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "slug",
        "price_label",
        "monthly_price",
        "includes_full_report",
        "includes_api_access",
        "is_featured",
        "is_active",
        "sort_order",
        "subscription_count",
    )
    list_editable = ("is_featured", "is_active", "sort_order")
    list_filter = ("is_active", "is_featured", "includes_full_report", "includes_api_access")
    search_fields = ("name", "slug", "description", "paystack_plan_code")
    prepopulated_fields = {"slug": ("name",)}
    fieldsets = (
        (
            "Public plan",
            {
                "fields": (
                    "name",
                    "slug",
                    "description",
                    "price_label",
                    "cadence",
                    "monthly_price",
                    "currency",
                )
            },
        ),
        (
            "Conversion",
            {"fields": ("features", "badge", "cta_label")},
        ),
        (
            "Paystack and entitlements",
            {
                "fields": (
                    "paystack_plan_code",
                    "includes_full_report",
                    "includes_report_export",
                    "includes_api_access",
                    "api_monthly_limit",
                )
            },
        ),
        ("Placement", {"fields": ("is_featured", "is_active", "sort_order")}),
    )

    @admin.display(description="Subscriptions")
    def subscription_count(self, obj):
        return obj.subscriptions.count()

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        return qs.prefetch_related("subscriptions")


def _set_lead_status(modeladmin, request, queryset, status, label):
    changed = queryset.exclude(status=status).update(status=status, updated_at=timezone.now())
    unchanged = queryset.count() - changed
    note = f" {unchanged} already {label}." if unchanged else ""
    modeladmin.message_user(request, f"{changed} lead(s) marked {label}.{note}", messages.SUCCESS)


@admin.action(description="Mark selected leads as contacted")
def mark_lead_contacted(modeladmin, request, queryset):
    _set_lead_status(modeladmin, request, queryset, Lead.Status.CONTACTED, "contacted")


@admin.action(description="Mark selected leads as qualified")
def mark_lead_qualified(modeladmin, request, queryset):
    _set_lead_status(modeladmin, request, queryset, Lead.Status.QUALIFIED, "qualified")


@admin.action(description="Mark selected leads as won")
def mark_lead_won(modeladmin, request, queryset):
    _set_lead_status(modeladmin, request, queryset, Lead.Status.WON, "won")


@admin.action(description="Mark selected leads as lost")
def mark_lead_lost(modeladmin, request, queryset):
    _set_lead_status(modeladmin, request, queryset, Lead.Status.LOST, "lost")


@admin.register(Lead, site=admin_site)
class LeadAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "company",
        "plan",
        status_column("status"),
        "estimated_value",
        "source",
        "owner",
        when_column("created_at", "Received"),
    )
    list_filter = ("status", "plan", "source", "owner", "created_at")
    search_fields = ("name", "email", "company", "role", "message")
    readonly_fields = ("created_at", "updated_at", "consent_version", "consent_at")
    ordering = ("-created_at",)
    date_hierarchy = "created_at"
    actions = (mark_lead_contacted, mark_lead_qualified, mark_lead_won, mark_lead_lost)
    fieldsets = (
        ("Contact", {"fields": ("name", "email", "company", "role")}),
        (
            "Interest",
            {"fields": ("plan", "source", "message", "consent", "consent_version", "consent_at")},
        ),
        (
            "Pipeline",
            {
                "fields": (
                    "status",
                    "estimated_value",
                    "owner",
                    "next_action_on",
                    "notes",
                    "created_at",
                    "updated_at",
                )
            },
        ),
    )


def _set_subscription_status(modeladmin, request, queryset, status):
    """Change status one by one so save() hooks run and each change is audited."""
    changed = 0
    for sub in queryset.select_related("organization"):
        if sub.status == status:
            continue
        previous = sub.status
        sub.status = status
        fields = ["status", "updated_at"]
        if status == Subscription.Status.CANCELED:
            sub.canceled_on = sub.canceled_on or timezone.localdate()
            fields.append("canceled_on")
        elif status == Subscription.Status.ACTIVE:
            sub.canceled_on = None
            sub.cancel_at_period_end = False
            fields += ["canceled_on", "cancel_at_period_end"]
        sub.save(update_fields=fields)
        log_audit(
            AuditLog.Action.SUBSCRIPTION_CHANGED,
            resource_type="subscription",
            resource_id=str(sub.pk),
            actor=request.user,
            request=request,
            metadata={"from": previous, "to": status, "via": "admin", "organization": sub.organization_id},
        )
        changed += 1
    skipped = queryset.count() - changed
    label = Subscription.Status(status).label.lower()
    note = f" {skipped} already {label}." if skipped else ""
    modeladmin.message_user(request, f"{changed} subscription(s) marked {label}.{note}", messages.SUCCESS)


@admin.action(description="Mark selected subscriptions active")
def mark_subscriptions_active(modeladmin, request, queryset):
    _set_subscription_status(modeladmin, request, queryset, Subscription.Status.ACTIVE)


@admin.action(description="Mark selected subscriptions paused")
def mark_subscriptions_paused(modeladmin, request, queryset):
    _set_subscription_status(modeladmin, request, queryset, Subscription.Status.PAUSED)


@admin.action(description="Mark selected subscriptions past due")
def mark_subscriptions_past_due(modeladmin, request, queryset):
    _set_subscription_status(modeladmin, request, queryset, Subscription.Status.PAST_DUE)


@admin.action(description="Cancel selected subscriptions")
def mark_subscriptions_canceled(modeladmin, request, queryset):
    _set_subscription_status(modeladmin, request, queryset, Subscription.Status.CANCELED)


@admin.action(description="Extend period by 30 days")
def extend_subscription_period(modeladmin, request, queryset):
    extended = 0
    for sub in queryset:
        previous = sub.current_period_end
        sub.current_period_end = (previous or timezone.localdate()) + timedelta(days=30)
        sub.save(update_fields=["current_period_end", "updated_at"])
        log_audit(
            AuditLog.Action.SUBSCRIPTION_CHANGED,
            resource_type="subscription",
            resource_id=str(sub.pk),
            actor=request.user,
            request=request,
            metadata={
                "period_end_from": previous.isoformat() if previous else None,
                "period_end_to": sub.current_period_end.isoformat(),
                "via": "admin",
            },
        )
        extended += 1
    modeladmin.message_user(request, f"Extended {extended} subscription(s) by 30 days.", messages.SUCCESS)


@admin.register(Subscription, site=admin_site)
class SubscriptionAdmin(admin.ModelAdmin):
    list_display = (
        "organization",
        "plan",
        status_column("status"),
        "monthly_amount",
        when_column("current_period_end", "Period ends"),
        "is_current_display",
        "has_access_display",
        "cancel_at_period_end",
        "provider",
        "started_on",
    )
    list_filter = ("status", "cancel_at_period_end", "plan", "currency", "provider")
    search_fields = ("organization__name", "organization__slug", "contact_name", "contact_email", "notes")
    readonly_fields = ("provider_email_token",)
    date_hierarchy = "started_on"
    autocomplete_fields = ("plan", "organization")
    actions = (
        mark_subscriptions_active,
        mark_subscriptions_paused,
        mark_subscriptions_past_due,
        mark_subscriptions_canceled,
        extend_subscription_period,
    )

    add_fieldsets = (
        ("Who", {"fields": ("customer", "organization")}),
        ("Plan", {"fields": ("plan", "status", "price_override")}),
        ("Period", {"fields": ("started_on", "billing_period", "custom_end")}),
        ("Notes", {"fields": ("notes",)}),
    )

    def get_fieldsets(self, request, obj=None):
        return self.add_fieldsets if obj is None else super().get_fieldsets(request, obj)

    def get_form(self, request, obj=None, change=False, **kwargs):
        if obj is not None:
            return super().get_form(request, obj, change=change, **kwargs)
        from .admin_forms import SubscriptionAddForm

        kwargs["form"] = SubscriptionAddForm
        base = super().get_form(request, obj, change=change, **kwargs)
        site = self.admin_site

        class Form(base):
            def __init__(self, *args, **kw):
                super().__init__(*args, admin_site=site, **kw)

        return Form

    def get_readonly_fields(self, request, obj=None):
        return () if obj is None else super().get_readonly_fields(request, obj)

    def save_model(self, request, obj, form, change):
        if change:
            return super().save_model(request, obj, form, change)
        from .organizations import ensure_owned_organization

        data = form.cleaned_data
        customer = data.get("customer")
        org = data.get("organization") or ensure_owned_organization(customer)
        contact = customer or org.owner
        plan = data["plan"]
        price = data.get("price_override")
        obj.organization = org
        obj.contact_name = (contact.get_full_name() or "")[:150]
        obj.contact_email = (contact.email or "")[:254]
        obj.monthly_amount = plan.monthly_price if price is None else price
        obj.currency = plan.currency
        obj.seats = 1
        obj.provider = obj.provider or "manual"
        obj.current_period_end = data.get("period_end")
        super().save_model(request, obj, form, change)
        log_audit(
            AuditLog.Action.SUBSCRIPTION_CHANGED,
            resource_type=AuditLog.ResourceType.SUBSCRIPTION,
            resource_id=str(obj.pk),
            actor=request.user,
            request=request,
            metadata={"to": obj.status, "plan": plan.slug, "organization": org.name, "created_by_staff": True},
        )

    def response_add(self, request, obj, post_url_continue=None):
        self.message_user(
            request,
            f"{obj.organization.name} now has {obj.plan.name} until {obj.current_period_end:%d %b %Y}. "
            "Everyone in the organization gets it.",
            messages.SUCCESS,
        )
        return super().response_add(request, obj, post_url_continue)

    @admin.display(boolean=True, description="Current")
    def is_current_display(self, obj):
        return obj.is_current

    @admin.display(boolean=True, description="Has access")
    def has_access_display(self, obj):
        return obj.has_access
    fieldsets = (
        ("Customer", {"fields": ("organization", "contact_name", "contact_email")}),
        ("Plan", {"fields": ("plan", "status", "monthly_amount", "currency")}),
        (
            "Payment provider",
            {
                "classes": ("collapse",),
                "description": "Filled in automatically by Paystack. Leave these alone for plans added by staff.",
                "fields": (
                    "provider",
                    "provider_customer_id",
                    "provider_subscription_id",
                    "provider_email_token",
                ),
            },
        ),
        (
            "Dates",
            {
                "fields": (
                    "started_on",
                    "current_period_end",
                    "cancel_at_period_end",
                    "cancel_requested_at",
                    "cancellation_reason",
                    "canceled_on",
                )
            },
        ),
        ("Notes", {"fields": ("notes",)}),
    )


@admin.action(description="Mark selected invoices paid")
def mark_billing_paid(modeladmin, request, queryset):
    """Only open invoices (draft or sent) can be marked paid; paid, void and
    refunded records keep their status and original payment date."""
    payable = queryset.filter(status__in=[BillingRecord.Status.DRAFT, BillingRecord.Status.SENT])
    updated = payable.update(status=BillingRecord.Status.PAID, paid_on=timezone.localdate())
    skipped = queryset.count() - updated
    note = f" {skipped} skipped because they were already paid, void or refunded." if skipped else ""
    modeladmin.message_user(request, f"{updated} invoice(s) marked paid.{note}", messages.SUCCESS)


@admin.register(BillingRecord, site=admin_site)
class BillingRecordAdmin(admin.ModelAdmin):
    list_display = (
        "issued_on",
        "description",
        "subscription",
        "amount",
        "currency",
        status_column("status"),
        "paid_on",
        "provider_invoice_id",
    )
    list_filter = ("status", "currency", "issued_on", "paid_on")
    search_fields = ("description", "reference", "provider_invoice_id", "subscription__organization__name", "subscription__organization__slug")
    date_hierarchy = "issued_on"
    autocomplete_fields = ("subscription",)
    actions = (mark_billing_paid,)


@admin.register(TrafficEvent, site=admin_site)
class TrafficEventAdmin(ReadOnlyAdmin):
    list_display = (
        "created_at",
        "kind",
        "event_name",
        "path",
        "status_code",
        "duration_ms",
        "is_bot",
    )
    list_filter = ("kind", "event_name", "is_bot", "status_code", "created_at")
    search_fields = ("path", "event_name", "label", "visitor_hash", "referrer_host")
    date_hierarchy = "created_at"
    ordering = ("-created_at",)


@admin.register(PaymentEvent, site=admin_site)
class PaymentEventAdmin(ReadOnlyAdmin):
    list_display = ("received_at", "provider", "event_type", "status", "processed_at")
    list_filter = ("provider", "status", "event_type", "received_at")
    search_fields = ("event_id", "event_type", "error")
    date_hierarchy = "received_at"
    ordering = ("-received_at",)


@admin.register(CheckoutIntent, site=admin_site)
class CheckoutIntentAdmin(ReadOnlyAdmin):
    list_display = ("reference", "user", "plan", "status", "amount", "currency", "created_at")
    list_filter = ("status", "provider", "currency", "created_at")
    search_fields = ("reference", "user__email", "plan__name")
    date_hierarchy = "created_at"
    ordering = ("-created_at",)


@admin.action(description="Revoke selected API keys")
def revoke_api_keys(modeladmin, request, queryset):
    revoked = 0
    now = timezone.now()
    for key in queryset.filter(is_active=True, revoked_at__isnull=True):
        key.is_active = False
        key.revoked_at = now
        key.save(update_fields=["is_active", "revoked_at"])
        log_audit(
            AuditLog.Action.API_KEY_REVOKED,
            resource_type="api_key",
            resource_id=str(key.pk),
            actor=request.user,
            request=request,
            metadata={"prefix": key.prefix, "owner": key.user_id, "via": "admin"},
        )
        revoked += 1
    skipped = queryset.count() - revoked
    note = f" {skipped} already revoked." if skipped else ""
    modeladmin.message_user(request, f"Revoked {revoked} API key(s); they stop working immediately.{note}", messages.SUCCESS)


@admin.register(ApiKey, site=admin_site)
class ApiKeyAdmin(ReadOnlyAdmin):
    list_display = ("prefix", "user", "name", "is_active", "monthly_limit", "used", "last_used_at", "created_at")
    list_filter = ("is_active", "created_at")
    search_fields = ("prefix", "name", "user__email")
    list_select_related = ("user",)
    ordering = ("-created_at",)
    actions = (revoke_api_keys,)

    def get_queryset(self, request):
        month_start = timezone.now().replace(
            day=1, hour=0, minute=0, second=0, microsecond=0
        )
        return super().get_queryset(request).annotate(
            used_this_month_count=Count(
                "requests",
                filter=Q(requests__created_at__gte=month_start),
            )
        )

    @admin.display(description="Used this month")
    def used(self, obj: ApiKey) -> int:
        if hasattr(obj, "used_this_month_count"):
            return obj.used_this_month_count
        return obj.usage_this_month()


@admin.register(ApiRequest, site=admin_site)
class ApiRequestAdmin(ReadOnlyAdmin):
    list_display = ("key", "method", "path", "status_code", "duration_ms", "created_at")
    list_filter = ("status_code", "method", "created_at")
    search_fields = ("key__prefix", "path")
    ordering = ("-created_at",)


@admin.register(CustomerProfile, site=admin_site)
class CustomerProfileAdmin(admin.ModelAdmin):
    list_display = ("user", "company", "terms_version", "marketing_opt_in", "email_verified_at", "created_at")
    search_fields = ("user__email", "company")
    readonly_fields = ("created_at",)

    def has_add_permission(self, request):
        return False


@admin.register(Organization, site=admin_site)
class OrganizationAdmin(admin.ModelAdmin):
    list_display = ("name", "slug", "status", "owner", "member_count", "created_at")
    list_filter = ("status", "created_at")
    search_fields = ("name", "slug", "owner__email")
    readonly_fields = ("created_at", "updated_at")
    list_select_related = ("owner",)
    inlines = [SubscriptionInline]

    def get_queryset(self, request):
        return super().get_queryset(request).annotate(
            active_members_count=Count(
                "memberships",
                filter=Q(memberships__status=OrganizationMembership.Status.ACTIVE),
            )
        )

    @admin.display(description="Members")
    def member_count(self, obj):
        if hasattr(obj, "active_members_count"):
            return obj.active_members_count
        return obj.member_count


@admin.register(OrganizationMembership, site=admin_site)
class OrganizationMembershipAdmin(admin.ModelAdmin):
    list_display = ("user", "organization", "role", "status", "invited_by", "joined_at", "created_at")
    list_filter = ("role", "status", "organization")
    search_fields = ("user__email", "organization__name", "organization__slug")
    readonly_fields = ("created_at", "updated_at")
    autocomplete_fields = ("organization", "user", "invited_by")
    list_editable = ("role", "status")

    # Allow adding new memberships - creates the org/user link properly
    def has_add_permission(self, request):
        return True


@admin.register(AuditLog, site=admin_site)
class AuditLogAdmin(ReadOnlyAdmin):
    list_display = (
        "created_at",
        "action",
        "resource_type",
        "resource_id",
        "actor_type",
        "actor_id",
        "ip",
    )
    list_filter = ("action", "resource_type", "actor_type", "created_at")
    search_fields = ("resource_id", "actor_id", "ip", "user_agent")
    date_hierarchy = "created_at"
    ordering = ("-created_at",)


@admin.register(WebhookSubscription, site=admin_site)
class WebhookSubscriptionAdmin(ReadOnlyAdmin):
    list_display = (
        "customer",
        "event_type",
        "url",
        "is_active",
        "delivery_attempts",
        "last_delivered_at",
        "created_at",
    )
    list_filter = ("event_type", "is_active", "created_at")
    search_fields = ("customer__email", "customer__username", "url", "event_type")
    list_select_related = ("customer",)
    exclude = ("secret",)
    ordering = ("-created_at",)


@admin.register(WebhookDelivery, site=admin_site)
class WebhookDeliveryAdmin(ReadOnlyAdmin):
    list_display = (
        "scheduled_at",
        "subscription",
        "event_type",
        "status",
        "attempt",
        "last_status_code",
        "delivered_at",
    )
    list_filter = ("status", "event_type", "scheduled_at")
    search_fields = (
        "subscription__customer__email",
        "event_type",
        "url",
        "last_response",
    )
    list_select_related = ("subscription",)
    date_hierarchy = "scheduled_at"
    ordering = ("-scheduled_at",)


@admin.register(ScanSchedule, site=admin_site)
class ScanScheduleAdmin(ReadOnlyAdmin):
    list_display = (
        "owner",
        "target",
        "frequency",
        "status",
        "next_run_at",
        "last_run_at",
        "run_count",
        "created_at",
    )
    list_filter = ("status", "frequency", "created_at")
    search_fields = ("owner__email", "owner__username", "target", "last_error")
    list_select_related = ("owner",)
    date_hierarchy = "next_run_at"
    ordering = ("next_run_at",)


@admin.register(SsoConnection, site=admin_site)
class SsoConnectionAdmin(ReadOnlyAdmin):
    list_display = (
        "provider_name",
        "protocol",
        "status",
        "issuer_url",
        "auto_provision",
        "created_at",
    )
    list_filter = ("protocol", "status", "auto_provision")
    search_fields = ("provider_name", "issuer_url", "client_id")
    exclude = ("client_secret_hash",)
    ordering = ("provider_name",)


@admin.register(Asset, site=admin_site)
class AssetAdmin(ReadOnlyAdmin):
    list_display = (
        "hostname",
        "kind",
        "owner",
        "latest_risk",
        "last_scanned_at",
        "scan_count",
        "authorized",
    )
    list_filter = ("kind", "latest_risk", "authorized", "last_scanned_at")
    search_fields = ("hostname", "target", "label", "owner__email", "owner__username")
    list_select_related = ("owner",)
    date_hierarchy = "last_seen_at"
    ordering = ("-last_seen_at",)


@admin.register(FindingException, site=admin_site)
class FindingExceptionAdmin(ReadOnlyAdmin):
    list_display = (
        "check_id",
        "target_pattern",
        "kind",
        "status",
        "owner",
        "expires_at",
        "effective_display",
        "created_at",
    )
    list_filter = ("status", "kind", "scope", "created_at")
    search_fields = (
        "check_id",
        "target_pattern",
        "reason",
        "owner__email",
        "owner__username",
        "approved_by",
    )
    list_select_related = ("owner",)
    date_hierarchy = "created_at"
    ordering = ("-created_at",)

    @admin.display(boolean=True, description="Effective")
    def effective_display(self, obj: FindingException) -> bool:
        return obj.is_effective()



@admin.register(OrganizationInvitation, site=admin_site)
class OrganizationInvitationAdmin(admin.ModelAdmin):
    list_display = ("email", "organization", "role", "state", "invited_by", "sent_at", "expires_at")
    list_filter = ("role", "sent_at")
    search_fields = ("email", "organization__name", "invited_by__email")
    list_select_related = ("organization", "invited_by")
    readonly_fields = ("created_at", "sent_at", "accepted_at", "declined_at")
    ordering = ("-created_at",)
    actions = ("revoke_invitations",)

    @admin.display(description="State")
    def state(self, obj):
        if obj.accepted_at:
            return "Accepted"
        if obj.declined_at:
            return "Declined"
        if obj.revoked_at:
            return "Revoked"
        return "Open" if obj.is_open else "Expired"

    @admin.action(description="Revoke selected open invitations")
    def revoke_invitations(self, request, queryset):
        count = queryset.filter(pk__in=OrganizationInvitation.open().values("pk")).update(revoked_at=timezone.now())
        self.message_user(request, f"Revoked {count} invitation{'s' if count != 1 else ''}.")



@admin.register(ComplianceProgramme, site=admin_site)
class ComplianceProgrammeAdmin(admin.ModelAdmin):
    list_display = ("organization", "framework", "tier", "institution_type", "ai_opt_in", "updated_at")
    list_filter = ("framework", "tier", "ai_opt_in")
    search_fields = ("organization__name", "provider_name", "provider_licence_no")
    list_select_related = ("organization",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(ProgrammeAsset, site=admin_site)
class ProgrammeAssetAdmin(admin.ModelAdmin):
    list_display = ("programme", "asset", "schedule", "added_at")
    search_fields = ("asset__hostname", "programme__organization__name")
    list_select_related = ("programme__organization", "asset")
    raw_id_fields = ("asset", "schedule", "added_by")


@admin.register(RegisterEntry, site=admin_site)
class RegisterEntryAdmin(admin.ModelAdmin):
    list_display = ("programme", "ref", "status", "owner", "approved_on", "updated_at")
    list_filter = ("status",)
    search_fields = ("ref", "programme__organization__name", "notes")
    list_select_related = ("programme__organization", "owner")
    raw_id_fields = ("owner", "updated_by")
