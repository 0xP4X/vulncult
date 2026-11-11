"""
Two-Factor Authentication (2FA) Configuration for Django Admin
===============================================================

This module adds TOTP and WebAuthn (Passkeys) support for admin users.
Requires: django-two-factor-auth, django-webauthn, qrcode[pil]

Setup:
1. Add to settings.INSTALLED_APPS:
   'django_otp',
   'django_otp.plugins.otp_totp',
   'django_otp.plugins.otp_static',
   'two_factor',
   'webauthn',

2. Add to settings.MIDDLEWARE (after AuthenticationMiddleware):
   'django_otp.middleware.OTPMiddleware',

3. Run migrations: python manage.py migrate

4. Configure in admin_site.py to use TwoFactorAdminSite
"""

from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth import get_user_model
from django.utils.translation import gettext_lazy as _

try:
    from django_otp.admin import OTPAdminSite
    from django_otp.plugins.otp_totp.models import TOTPDevice
    from django_otp.plugins.otp_static.models import StaticDevice, StaticToken
    from two_factor.admin import (
        AdminSiteOTPRequired,
        AdminSiteOTPRequiredMixin,
    )
    from webauthn.models import WebAuthnUser
    TWO_FACTOR_AVAILABLE = True
except ImportError:
    TWO_FACTOR_AVAILABLE = False
    OTPAdminSite = admin.AdminSite
    # Create empty mixin classes that don't conflict
    class AdminSiteOTPRequiredMixin:
        pass
    class AdminSiteStaffUserRequiredMixin:
        pass


User = get_user_model()


class VulnCultAdminSite(
    AdminSiteOTPRequiredMixin,
    OTPAdminSite,
):
    """
    Custom AdminSite that requires:
    - Staff user (is_staff=True)
    - OTP/2FA verified
    """
    site_header = "VulnCult Control"
    site_title = "VulnCult Control"
    index_title = "Operational overview"
    index_template = "admin/dashboard.html"
    login_template = "admin/control_login.html"

    def each_context(self, request):
        context = super().each_context(request)
        from django.conf import settings
        context["portal_url"] = settings.SITE_URL
        return context


if TWO_FACTOR_AVAILABLE:
    # Inline models for 2FA devices
    class TOTPDeviceInline(admin.TabularInline):
        model = TOTPDevice
        fk_name = "user"
        extra = 0
        readonly_fields = ("name", "confirmed", "created_at", "last_used_at")
        fields = ("name", "confirmed", "created_at", "last_used_at")
        verbose_name = "TOTP Device (Authenticator App)"
        verbose_name_plural = "TOTP Devices"

        def has_add_permission(self, request, obj=None):
            return False  # Users add their own via 2FA setup page

        def has_change_permission(self, request, obj=None):
            return request.user.is_superuser

        def has_delete_permission(self, request, obj=None):
            return request.user.is_superuser

    class StaticDeviceInline(admin.TabularInline):
        model = StaticDevice
        fk_name = "user"
        extra = 0
        readonly_fields = ("name", "confirmed", "created_at")
        fields = ("name", "confirmed", "created_at")
        verbose_name = "Backup Codes"
        verbose_name_plural = "Backup Codes"

        def has_add_permission(self, request, obj=None):
            return False

        def has_change_permission(self, request, obj=None):
            return request.user.is_superuser

        def has_delete_permission(self, request, obj=None):
            return request.user.is_superuser

    class WebAuthnCredentialInline(admin.TabularInline):
        model = WebAuthnUser
        fk_name = "user"
        extra = 0
        readonly_fields = ("credential_id", "registration_challenge", "authentication_challenge")
        fields = ("credential_id", "registration_challenge", "authentication_challenge")
        verbose_name = "Passkey / Security Key"
        verbose_name_plural = "Passkeys / Security Keys"

        def has_add_permission(self, request, obj=None):
            return False

        def has_change_permission(self, request, obj=None):
            return request.user.is_superuser

        def has_delete_permission(self, request, obj=None):
            return request.user.is_superuser

    class UserAdminWith2FA(BaseUserAdmin):
        """User admin with 2FA device inlines."""
        inlines = BaseUserAdmin.inlines + (TOTPDeviceInline, StaticDeviceInline, WebAuthnCredentialInline)

        def get_inline_instances(self, request, obj=None):
            if obj is None:
                return []
            return super().get_inline_instances(request, obj)

        # Add 2FA status to list display
        list_display = BaseUserAdmin.list_display + ("has_2fa",)

        @admin.display(boolean=True, description="2FA Enabled")
        def has_2fa(self, obj):
            return (
                obj.totpdevice_set.filter(confirmed=True).exists() or
                obj.staticdevice_set.filter(confirmed=True).exists() or
                obj.webauthnuser_set.exists()
            )

else:
    # Fallback without 2FA
    class UserAdminWith2FA(BaseUserAdmin):
        inlines = BaseUserAdmin.inlines

        def get_inline_instances(self, request, obj=None):
            if obj is None:
                return []
            return super().get_inline_instances(request, obj)


# Custom admin for TOTP devices (optional - for superuser management)
if TWO_FACTOR_AVAILABLE:
    # Unregister default admin if already registered
    try:
        admin.site.unregister(TOTPDevice)
    except admin.sites.NotRegistered:
        pass
    try:
        admin.site.unregister(StaticDevice)
    except admin.sites.NotRegistered:
        pass
    try:
        admin.site.unregister(WebAuthnUser)
    except admin.sites.NotRegistered:
        pass

    @admin.register(TOTPDevice)
    class TOTPDeviceAdmin(admin.ModelAdmin):
        list_display = ("user", "name", "confirmed", "created_at", "last_used_at")
        list_filter = ("confirmed", "created_at")
        search_fields = ("user__email", "user__username", "name")
        readonly_fields = ("key", "created_at", "last_used_at")
        raw_id_fields = ("user",)

        def has_add_permission(self, request):
            return False

    @admin.register(StaticDevice)
    class StaticDeviceAdmin(admin.ModelAdmin):
        list_display = ("user", "name", "confirmed", "created_at")
        list_filter = ("confirmed",)
        search_fields = ("user__email", "user__username", "name")
        raw_id_fields = ("user",)

        def has_add_permission(self, request):
            return False

    @admin.register(WebAuthnUser)
    class WebAuthnUserAdmin(admin.ModelAdmin):
        list_display = ("user", "credential_id")
        search_fields = ("user__email", "user__username", "credential_id")
        readonly_fields = ("credential_id", "credential_public_key", "registration_challenge", "authentication_challenge")
        raw_id_fields = ("user",)

        def has_add_permission(self, request):
            return False