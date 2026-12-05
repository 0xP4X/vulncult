from __future__ import annotations

from django.conf import settings
from django.contrib.admin import AdminSite
from django.template.response import TemplateResponse
from django.urls import path

from .admin_analytics import activity_feed, business_snapshot, traffic_snapshot
from .dashboard import dashboard_context


# Navigation grouped by what staff are doing, not by Django app. Labels are
# display-only (model verbose names are untouched, so no migrations).
# Unlisted models fall into "Other" so nothing disappears from the menu.
NAV_SECTIONS: list[tuple[str, str, list[tuple[str, str, str]]]] = [
    ("Customers", "ph-users", [
        ("User", "Accounts", "ph-user-circle"),
        ("CustomerProfile", "Customer profiles", "ph-identification-card"),
        ("Organization", "Organizations", "ph-buildings"),
        ("OrganizationMembership", "Team memberships", "ph-users-three"),
        ("OrganizationInvitation", "Team invitations", "ph-envelope-simple"),
        ("ComplianceProgramme", "Compliance programmes", "ph-seal-check"),
        ("ProgrammeAsset", "Programme assets", "ph-globe"),
        ("RegisterEntry", "Compliance register", "ph-list-checks"),
        ("Lead", "Sales leads", "ph-envelope-simple-open"),
        ("ConsentRecord", "Consent records", "ph-check-square"),
    ]),
    ("Billing", "ph-receipt", [
        ("Plan", "Plans", "ph-tag"),
        ("Subscription", "Subscriptions", "ph-arrows-clockwise"),
        ("BillingRecord", "Invoices and payments", "ph-receipt"),
        ("CheckoutIntent", "Checkout attempts", "ph-shopping-cart"),
        ("PaymentEvent", "Payment webhooks", "ph-plugs"),
    ]),
    ("Assessments", "ph-crosshair", [
        ("Run", "Reports", "ph-clipboard-text"),
        ("AssessmentJob", "Scan queue", "ph-queue"),
        ("Finding", "Findings", "ph-shield-warning"),
        ("CheckResult", "Check results", "ph-list-checks"),
        ("ScanSchedule", "Schedules", "ph-calendar-dots"),
        ("Asset", "Assets", "ph-crosshair"),
        ("FindingException", "Exceptions", "ph-shield-slash"),
    ]),
    ("Intelligence", "ph-book-open-text", [
        ("Advisory", "Advisories", "ph-book-open-text"),
        ("AffectedRange", "Affected versions", "ph-stack"),
        ("ExposureAlert", "Exposure alerts", "ph-bell-ringing"),
        ("CatalogueSync", "Catalogue syncs", "ph-arrows-clockwise"),
        ("DailyTaskRun", "Daily task runs", "ph-calendar-check"),
    ]),
    ("API and integrations", "ph-plugs-connected", [
        ("ApiKey", "API keys", "ph-key"),
        ("ApiRequest", "API requests", "ph-arrows-left-right"),
        ("WebhookSubscription", "Webhooks", "ph-webhooks-logo"),
        ("WebhookDelivery", "Webhook deliveries", "ph-paper-plane-tilt"),
        ("SsoConnection", "SSO connections", "ph-lock-key"),
    ]),
    ("Security and audit", "ph-clock-counter-clockwise", [
        ("AuditLog", "Audit log", "ph-clock-counter-clockwise"),
        ("Group", "Staff roles", "ph-user-gear"),
        ("TrafficEvent", "Traffic events", "ph-chart-line"),
        ("AdminChatMessage", "Ops chat history", "ph-chats-circle"),
    ]),
]


NAV_INDEX: dict[str, tuple[str, str]] = {
    object_name.lower(): (section, label)
    for section, _, entries in NAV_SECTIONS
    for object_name, label, _ in entries
}

_MODEL_PAGE_SUFFIXES = ("_changelist", "_change", "_add", "_delete", "_history")


def model_page_name(url_name: str) -> str:
    """'scanner_run_changelist' -> 'run'; '' for pages that are not model pages."""
    for suffix in _MODEL_PAGE_SUFFIXES:
        if url_name.endswith(suffix):
            parts = url_name[: -len(suffix)].split("_", 1)
            return parts[1] if len(parts) == 2 else ""
    return ""


class VulnCultAdminSite(AdminSite):
    site_header = "VulnCult Control"
    site_title = "VulnCult Control"
    index_title = "Dashboard"
    # Project templates/ wins over scanner/templates, so a bare
    # "admin/dashboard.html" would render the operations dashboard that
    # expects business and traffic snapshots. The Control index lives in
    # the scanner app and reads dashboard_context() plus the snapshots.
    index_template = "admin/control_dashboard.html"
    login_template = "admin/control_login.html"

    def each_context(self, request):
        context = super().each_context(request)
        context["portal_url"] = settings.SITE_URL
        # Plain-language page title for list pages ("Reports", not "Select run to change").
        # The same names are used in the sidebar, the page heading and the
        # breadcrumbs, so staff never see "Users" in one place and
        # "Accounts" in another.
        match = getattr(request, "resolver_match", None)
        url_name = getattr(match, "url_name", "") or ""
        model_name = model_page_name(url_name)
        if model_name:
            entry = NAV_INDEX.get(model_name)
            if entry:
                section, label = entry
                context["vc_section"] = section
                context["vc_model_label"] = label
                if url_name.endswith("_changelist"):
                    context["vc_page_label"] = label
        return context

    def _render(self, request, template: str, title: str, **extra_context):
        context = {
            **self.each_context(request),
            "title": title,
            **(extra_context or {}),
        }
        return TemplateResponse(request, template, context)

    PERIOD_CHOICES = (7, 14, 30, 90)
    DEFAULT_PERIOD = 30

    def _period(self, request) -> dict:
        """The dashboard time frame: ?period=N, else the last one chosen this session."""
        raw = request.GET.get("period")
        days = None
        if raw and raw.isdigit() and int(raw) in self.PERIOD_CHOICES:
            days = int(raw)
            request.session["vc_dashboard_period"] = days
        if days is None:
            stored = request.session.get("vc_dashboard_period")
            days = stored if stored in self.PERIOD_CHOICES else self.DEFAULT_PERIOD
        return {
            "days": days,
            "choices": [{"days": d, "label": f"{d} days", "short": f"{d}d", "active": d == days} for d in self.PERIOD_CHOICES],
        }

    def index(self, request, extra_context=None):
        from .admin_dashboards import needs_attention, overview_kpis, worker_status

        period = self._period(request)
        days = period["days"]
        security = dashboard_context(days)
        business = business_snapshot(days)
        traffic = traffic_snapshot(days)
        context = {
            "period": period,
            **security,
            "business": business,
            "traffic": traffic,
            "activity": activity_feed(10),
            "kpis": overview_kpis(business, traffic, security.get("dashboard", {})),
            "attention": needs_attention(),
            "worker": worker_status(),
            **(extra_context or {}),
        }
        return self._render(request, self.index_template, "Dashboard", **context)

    def business(self, request, extra_context=None):
        from .admin_dashboards import business_kpis

        period = self._period(request)
        days = period["days"]
        business = business_snapshot(days)
        context = {
            "period": period,
            "business": business,
            "traffic": traffic_snapshot(days),
            "kpis": business_kpis(business),
            "activity": activity_feed(10),
            **(extra_context or {}),
        }
        return self._render(request, "admin/business.html", "Business", **context)

    def traffic(self, request, extra_context=None):
        from .admin_dashboards import bar_rows, hourly_heat, traffic_kpis

        period = self._period(request)
        traffic = traffic_snapshot(period["days"])
        context = {
            "period": period,
            "traffic": traffic,
            "kpis": traffic_kpis(traffic),
            "heat": hourly_heat(traffic.get("hourly", [])),
            "path_rows": bar_rows(traffic.get("top_paths", []), "path", "views"),
            "referrer_rows": bar_rows(traffic.get("referrers", []), "label"),
            "event_rows": bar_rows(traffic.get("top_events", []), "name"),
            "status_bar_rows": bar_rows(traffic.get("status_rows", []), "code"),
            "activity": activity_feed(10),
            **(extra_context or {}),
        }
        return self._render(request, "admin/traffic.html", "Traffic", **context)

    def get_app_list(self, request, app_label=None):
        apps = super().get_app_list(request, app_label)
        if app_label:
            return apps
        models = {model["object_name"]: model for app in apps for model in app["models"]}
        grouped = []
        used: set[str] = set()
        for title, icon, entries in NAV_SECTIONS:
            items = []
            for object_name, label, model_icon in entries:
                model = models.get(object_name)
                if not model:
                    continue
                used.add(object_name)
                items.append({**model, "name": label, "vc_icon": model_icon})
            if items:
                grouped.append({
                    "name": title,
                    "app_label": title.lower().replace(" ", "-"),
                    "app_url": items[0]["admin_url"],
                    "has_module_perms": True,
                    "models": items,
                    "vc_icon": icon,
                })
        leftovers = [
            {**model, "vc_icon": "ph-squares-four"}
            for name, model in models.items()
            if name not in used
        ]
        if leftovers:
            grouped.append({
                "name": "Other",
                "app_label": "other",
                "app_url": leftovers[0]["admin_url"],
                "has_module_perms": True,
                "models": sorted(leftovers, key=lambda m: str(m["name"])),
                "vc_icon": "ph-squares-four",
            })
        return grouped

    def get_urls(self):
        urls = super().get_urls()
        urls = [
            path("business/", self.admin_view(self.business), name="business"),
            path("traffic/", self.admin_view(self.traffic), name="traffic"),
            *urls,
        ]
        return urls


admin_site = VulnCultAdminSite(name="admin")
