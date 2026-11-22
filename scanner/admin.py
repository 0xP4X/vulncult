from __future__ import annotations

from django.contrib import admin
from django.contrib.auth import get_user_model
from django.contrib.auth.admin import GroupAdmin, UserAdmin as BaseUserAdmin
from django.contrib.auth.models import Group
from django.utils import timezone

from .admin_site import admin_site
from .models import (
    AdminChatMessage,
    Advisory,
    ApiKey,
    AssessmentJob,
    ApiRequest,
    BillingRecord,
    CheckoutIntent,
    CheckResult,
    Finding,
    ConsentRecord,
    CustomerProfile,
    Lead,
    PaymentEvent,
    Plan,
    Run,
    Subscription,
    Organization,
    OrganizationMembership,
    TrafficEvent,
)

# Use standard UserAdmin (2FA removed for now)
BaseUserAdminWith2FA = BaseUserAdmin
TWO_FACTOR_AVAILABLE = False


User = get_user_model()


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


class OrganizationAdmin(admin.ModelAdmin):
    list_display = ("name", "slug", "status", "owner", "member_count", "created_at")
    list_filter = ("status", "created_at")
    search_fields = ("name", "slug", "owner__email")
    readonly_fields = ("created_at", "updated_at")
    inlines = [SubscriptionInline]

    def member_count(self, obj):
        return obj.member_count
    member_count.short_description = "Members"


class OrganizationMembershipAdmin(admin.ModelAdmin):
    list_display = ("user", "organization", "role", "status", "invited_by", "joined_at", "created_at")
    list_filter = ("role", "status", "organization")
    search_fields = ("user__email", "organization__name", "organization__slug")
    readonly_fields = ("created_at", "updated_at")
    autocomplete_fields = ("organization", "user", "invited_by")
    list_editable = ("role", "status")
    list_filter = ("role", "status", "organization")

    def has_add_permission(self, request):
        return False


class CustomUserAdmin(BaseUserAdmin):
    list_display = ("email", "username", "is_staff", "is_active", "date_joined")
    list_filter = ("is_staff", "is_active", "is_superuser")
    search_fields = ("email", "username")
    ordering = ("-date_joined",)

    def get_inline_instances(self, request, obj=None):
        if obj is None:
            return []
        return super().get_inline_instances(request, obj)

    # Quick actions for common operations
    actions = ("create_subscription_for_user",)

    @admin.action(description="Create Business subscription for selected users")
    def create_subscription_for_user(self, request, queryset):
        from django.utils import timezone
        from datetime import timedelta
        from scanner.models import Plan, Organization, OrganizationMembership, Subscription

        plan = Plan.objects.filter(slug="business").first()
        if not plan:
            self.message_user(request, "Business plan not found", level="ERROR")
            return

        created = 0
        for user in queryset:
            # Create or get organization
            org, created = Organization.objects.get_or_create(
                owner=user,
                defaults={
                    "name": f"{user.get_full_name() or user.email}'s Organization",
                    "slug": f"{user.username}-org",
                    "status": Organization.Status.ACTIVE,
                }
            )

            # Ensure membership
            OrganizationMembership.objects.get_or_create(
                organization=created,
                user=user,
                defaults={
                    "role": OrganizationMembership.Role.OWNER,
                    "status": OrganizationMembership.Status.ACTIVE,
                    "joined_at": timezone.now(),
                }
            )

            # Create subscription
            Subscription.objects.get_or_create(
                organization=created,
                plan=plan,
                defaults={
                    "status": Subscription.Status.ACTIVE,
                    "monthly_amount": plan.monthly_price,
                    "currency": plan.currency,
                    "provider": "paystack",
                    "started_on": timezone.localdate(),
                    "current_period_end": timezone.localdate() + timedelta(days=30),
                    "seats": 1,
                }
            )
            created += 1

        self.message_user(request, f"Created subscriptions for {created} user(s)")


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
    list_display = ("id", "target", "owner", "profile", "risk", "findings", "created_at")
    list_filter = ("profile", "risk", "authorized")
    search_fields = ("id", "target", "headline", "owner__email")
    readonly_fields = ("id", "created_at", "report", "owner")
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        return False


@admin.register(AssessmentJob, site=admin_site)
class AssessmentJobAdmin(admin.ModelAdmin):
    list_display = ("id", "target", "owner", "status", "progress", "stage", "created_at")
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
    list_display = ("check_id", "run", "status", "severity", "module", "is_finding")
    list_filter = ("status", "severity", "is_finding", "module")
    search_fields = ("check_id", "title", "run__id", "run__target")
    readonly_fields = tuple(field.name for field in CheckResult._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(Finding, site=admin_site)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "status", "run", "module", "created_at")
    list_filter = ("severity", "status", "module")
    search_fields = ("check_id", "title", "run__id", "run__target")
    readonly_fields = tuple(field.name for field in Finding._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(ConsentRecord, site=admin_site)
class ConsentRecordAdmin(admin.ModelAdmin):
    list_display = ("kind", "granted", "user", "email", "version", "created_at")
    list_filter = ("kind", "granted", "version")
    search_fields = ("email", "user__email", "visitor_hash")
    readonly_fields = (
        "user",
        "email",
        "visitor_hash",
        "kind",
        "granted",
        "version",
        "user_agent",
        "created_at",
    )
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        return False


@admin.action(description="Mark selected advisories as reviewed")
def mark_reviewed(modeladmin, request, queryset):
    queryset.update(status=Advisory.Status.REVIEWED)


@admin.action(description="Mark selected advisories as retired")
def mark_retired(modeladmin, request, queryset):
    queryset.update(status=Advisory.Status.RETIRED)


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


@admin.register(AdminChatMessage, site=admin_site)
class AdminChatMessageAdmin(admin.ModelAdmin):
    list_display = ("author_name", "preview", "created_at")
    search_fields = ("author_name", "body")
    readonly_fields = ("author", "author_name", "body", "created_at")
    ordering = ("-created_at",)

    @admin.display(description="Message")
    def preview(self, obj: AdminChatMessage) -> str:
        return obj.body[:90]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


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


@admin.action(description="Mark selected leads as contacted")
def mark_lead_contacted(modeladmin, request, queryset):
    queryset.update(status=Lead.Status.CONTACTED)


@admin.action(description="Mark selected leads as qualified")
def mark_lead_qualified(modeladmin, request, queryset):
    queryset.update(status=Lead.Status.QUALIFIED)


@admin.action(description="Mark selected leads as won")
def mark_lead_won(modeladmin, request, queryset):
    queryset.update(status=Lead.Status.WON)


@admin.action(description="Mark selected leads as lost")
def mark_lead_lost(modeladmin, request, queryset):
    queryset.update(status=Lead.Status.LOST)


@admin.register(Lead, site=admin_site)
class LeadAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "company",
        "plan",
        "status",
        "estimated_value",
        "source",
        "owner",
        "created_at",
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


@admin.action(description="Mark selected subscriptions active")
def mark_subscriptions_active(modeladmin, request, queryset):
    queryset.update(status=Subscription.Status.ACTIVE)


@admin.action(description="Mark selected subscriptions paused")
def mark_subscriptions_paused(modeladmin, request, queryset):
    queryset.update(status=Subscription.Status.PAUSED)


@admin.action(description="Mark selected subscriptions past_due")
def mark_subscriptions_past_due(modeladmin, request, queryset):
    queryset.update(status=Subscription.Status.PAST_DUE)


@admin.action(description="Mark selected subscriptions canceled")
def mark_subscriptions_canceled(modeladmin, request, queryset):
    queryset.update(status=Subscription.Status.CANCELED, canceled_on=timezone.localdate())


@admin.action(description="Extend period by 30 days")
def extend_subscription_period(modeladmin, request, queryset):
    from datetime import timedelta
    for sub in queryset:
        if sub.current_period_end:
            sub.current_period_end += timedelta(days=30)
        else:
            sub.current_period_end = timezone.localdate() + timedelta(days=30)
        sub.save(update_fields=["current_period_end", "updated_at"])


@admin.register(Subscription, site=admin_site)
class SubscriptionAdmin(admin.ModelAdmin):
    list_display = (
        "organization",
        "plan",
        "status",
        "monthly_amount",
        "current_period_end",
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

    @admin.display(boolean=True, description="Current")
    def is_current_display(self, obj):
        return obj.is_current

    @admin.display(boolean=True, description="Has access")
    def has_access_display(self, obj):
        return obj.has_access
    fieldsets = (
        ("Customer", {"fields": ("organization", "contact_name", "contact_email")}),
        ("Plan", {"fields": ("plan", "status", "seats", "monthly_amount", "currency")}),
        (
            "Provider",
            {
                "fields": (
                    "provider",
                    "provider_customer_id",
                    "provider_subscription_id",
                    "provider_email_token",
                )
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


@admin.action(description="Mark selected billing records paid")
def mark_billing_paid(modeladmin, request, queryset):
    queryset.update(status=BillingRecord.Status.PAID, paid_on=timezone.localdate())


@admin.register(BillingRecord, site=admin_site)
class BillingRecordAdmin(admin.ModelAdmin):
    list_display = (
        "issued_on",
        "description",
        "subscription",
        "amount",
        "currency",
        "status",
        "paid_on",
        "provider_invoice_id",
    )
    list_filter = ("status", "currency", "issued_on", "paid_on")
    search_fields = ("description", "reference", "provider_invoice_id", "subscription__organization__name", "subscription__organization__slug")
    date_hierarchy = "issued_on"
    autocomplete_fields = ("subscription",)
    actions = (mark_billing_paid,)


@admin.register(TrafficEvent, site=admin_site)
class TrafficEventAdmin(admin.ModelAdmin):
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
    readonly_fields = (
        "kind",
        "event_name",
        "path",
        "method",
        "status_code",
        "duration_ms",
        "referrer_host",
        "user_agent",
        "visitor_hash",
        "is_bot",
        "label",
        "metadata",
        "created_at",
    )
    date_hierarchy = "created_at"
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(PaymentEvent, site=admin_site)
class PaymentEventAdmin(admin.ModelAdmin):
    list_display = ("received_at", "provider", "event_type", "status", "processed_at")
    list_filter = ("provider", "status", "event_type", "received_at")
    search_fields = ("event_id", "event_type", "error")
    readonly_fields = (
        "provider",
        "event_id",
        "event_type",
        "status",
        "payload",
        "error",
        "received_at",
        "processed_at",
    )
    date_hierarchy = "received_at"
    ordering = ("-received_at",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

@admin.register(CheckoutIntent, site=admin_site)
class CheckoutIntentAdmin(admin.ModelAdmin):
    list_display = ("reference", "user", "plan", "status", "amount", "currency", "created_at")
    list_filter = ("status", "provider", "currency", "created_at")
    search_fields = ("reference", "user__email", "plan__name")
    readonly_fields = (
        "id",
        "user",
        "plan",
        "provider",
        "reference",
        "amount",
        "currency",
        "status",
        "authorization_url",
        "provider_transaction_id",
        "subscription",
        "metadata",
        "created_at",
        "completed_at",
    )
    date_hierarchy = "created_at"
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.action(description="Revoke selected API keys")
def revoke_api_keys(modeladmin, request, queryset):
    queryset.update(is_active=False, revoked_at=timezone.now())


@admin.register(ApiKey, site=admin_site)
class ApiKeyAdmin(admin.ModelAdmin):
    list_display = ("prefix", "user", "name", "is_active", "monthly_limit", "used", "last_used_at", "created_at")
    list_filter = ("is_active", "created_at")
    search_fields = ("prefix", "name", "user__email")
    readonly_fields = (
        "id",
        "user",
        "prefix",
        "key_hash",
        "name",
        "scopes",
        "monthly_limit",
        "created_at",
        "last_used_at",
        "revoked_at",
        "expires_at",
    )
    ordering = ("-created_at",)
    actions = (revoke_api_keys,)

    @admin.display(description="Used this month")
    def used(self, obj: ApiKey) -> int:
        return obj.usage_this_month()

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(ApiRequest, site=admin_site)
class ApiRequestAdmin(admin.ModelAdmin):
    list_display = ("key", "method", "path", "status_code", "duration_ms", "created_at")
    list_filter = ("status_code", "method", "created_at")
    search_fields = ("key__prefix", "path")
    readonly_fields = ("key", "run", "method", "path", "status_code", "duration_ms", "created_at")
    ordering = ("-created_at",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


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

    def member_count(self, obj):
        return obj.member_count
    member_count.short_description = "Members"


@admin.register(OrganizationMembership, site=admin_site)
class OrganizationMembershipAdmin(admin.ModelAdmin):
    list_display = ("user", "organization", "role", "status", "invited_by", "joined_at", "created_at")
    list_filter = ("role", "status", "organization")
    search_fields = ("user__email", "organization__name", "organization__slug")
    readonly_fields = ("created_at", "updated_at")
    autocomplete_fields = ("organization", "user", "invited_by")
    list_editable = ("role", "status")
    list_filter = ("role", "status", "organization")

    # Allow adding new memberships - creates the org/user link properly
    def has_add_permission(self, request):
        return True

