from __future__ import annotations

from django.conf import settings
from django.contrib.admin import AdminSite
from django.template.response import TemplateResponse
from django.urls import path

from .admin_analytics import activity_feed, business_snapshot, traffic_snapshot
from .dashboard import dashboard_context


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
        return context

    def _render(self, request, template: str, title: str, **extra_context):
        context = {
            **self.each_context(request),
            "title": title,
            **(extra_context or {}),
        }
        return TemplateResponse(request, template, context)

    def index(self, request, extra_context=None):
        context = {
            **dashboard_context(),
            "business": business_snapshot(),
            "traffic": traffic_snapshot(),
            "activity": activity_feed(10),
            **(extra_context or {}),
        }
        return self._render(request, self.index_template, "Dashboard", **context)

    def business(self, request, extra_context=None):
        context = {
            **dashboard_context(),
            "business": business_snapshot(),
            "activity": activity_feed(10),
            **(extra_context or {}),
        }
        return self._render(request, "admin/business.html", "Business", **context)

    def traffic(self, request, extra_context=None):
        context = {
            **dashboard_context(),
            "traffic": traffic_snapshot(),
            "activity": activity_feed(10),
            **(extra_context or {}),
        }
        return self._render(request, "admin/traffic.html", "Traffic", **context)

    def get_urls(self):
        urls = super().get_urls()
        urls = [
            path("business/", self.admin_view(self.business), name="business"),
            path("traffic/", self.admin_view(self.traffic), name="traffic"),
            *urls,
        ]
        return urls


admin_site = VulnCultAdminSite(name="admin")
