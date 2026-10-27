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
    index_title = "Operational overview"
    index_template = "admin/dashboard.html"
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
        return self._render(request, self.index_template, "Operational overview", **context)

    def business_view(self, request):
        return self._render(
            request,
            "admin/business.html",
            "Business control",
            business=business_snapshot(),
            traffic=traffic_snapshot(),
            activity=activity_feed(8),
        )

    def traffic_view(self, request):
        return self._render(
            request,
            "admin/traffic.html",
            "Traffic control",
            traffic=traffic_snapshot(),
            business=business_snapshot(),
            activity=activity_feed(8),
        )

    def get_urls(self):
        custom = [
            path("business/", self.admin_view(self.business_view), name="business"),
            path("traffic/", self.admin_view(self.traffic_view), name="traffic"),
        ]
        return custom + super().get_urls()


admin_site = VulnCultAdminSite(name="admin")
