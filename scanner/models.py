from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import date, datetime, timedelta

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models.signals import pre_delete
from django.dispatch import receiver
from django.utils import timezone


def billing_grace_days() -> int:
    try:
        return max(0, int(settings.BILLING_GRACE_DAYS))
    except (AttributeError, TypeError, ValueError):
        return 3


def parse_timestamp(value: object) -> datetime:
    if isinstance(value, datetime):
        return value if timezone.is_aware(value) else timezone.make_aware(value)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return timezone.now()
        return parsed if timezone.is_aware(parsed) else timezone.make_aware(parsed)
    return timezone.now()


class Run(models.Model):
    id = models.CharField(max_length=64, primary_key=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="vulncult_runs",
    )
    target = models.CharField(max_length=2048)
    created_at = models.DateTimeField(db_index=True)
    profile = models.CharField(max_length=32, default="full")
    report_version = models.CharField(max_length=32, default="2026.10", blank=True)
    modules = models.JSONField(default=list)
    authorized = models.BooleanField(default=False)
    risk = models.CharField(max_length=16, default="info")
    headline = models.CharField(max_length=255, default="")
    findings = models.PositiveIntegerField(default=0, help_text="Number of confirmed/fail vulnerabilities")
    indicators = models.PositiveIntegerField(
        default=0, help_text="Number of warning-level hardening indicators"
    )
    report = models.JSONField()

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.id} {self.target}"

    @classmethod
    def from_report(cls, report: dict, owner=None) -> "Run":
        summary = report.get("summary") or {}
        counts = summary.get("counts") or {}
        return cls(
            id=str(report.get("id") or ""),
            target=str(report.get("target") or ""),
            created_at=parse_timestamp(report.get("created_at")),
            profile=str(report.get("profile") or "full"),
            report_version=str(
                report.get("schema_version") or settings.REPORT_SCHEMA_VERSION
            ),
            modules=list(report.get("modules") or []),
            authorized=bool(report.get("authorized")),
            risk=str(summary.get("risk") or "info"),
            headline=str(summary.get("headline") or ""),
            findings=int(counts.get("affected") or 0),
            indicators=int(counts.get("indicators") or 0),
            report=report,
            owner=owner,
        )

    def to_summary(self) -> dict:
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat(),
            "target": self.target,
            "profile": self.profile,
            "report_version": self.report_version,
            "modules": self.modules,
            "risk": self.risk,
            "headline": self.headline,
            "findings": self.findings,
            "affected": self.findings,
            "indicators": getattr(self, "indicators", 0),
        }


class AssessmentJob(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="vulncult_assessment_jobs",
    )
    target = models.CharField(max_length=2048)
    profile = models.CharField(max_length=32, default="full")
    modules = models.JSONField(default=list)
    payload = models.JSONField(default=dict)
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.QUEUED,
        db_index=True,
    )
    progress = models.PositiveSmallIntegerField(default=0)
    stage = models.CharField(max_length=80, default="Queued")
    current_module = models.CharField(max_length=64, blank=True)
    modules_completed = models.PositiveSmallIntegerField(default=0)
    completed_modules = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True)
    run = models.ForeignKey(
        Run,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="assessment_jobs",
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["owner", "status", "created_at"])]

    def __str__(self) -> str:
        return f"{self.target} ({self.status})"

    @property
    def module_ids(self) -> list[str]:
        """The modules this job runs: the explicit list, else the profile's."""
        if self.modules:
            return list(self.modules)
        try:
            from verifier import modules_for_profile

            return list(modules_for_profile(self.profile or "full"))
        except Exception:
            return []

    def to_public(self) -> dict:
        return {
            "id": str(self.id),
            "status": self.status,
            "progress": int(self.progress),
            "stage": self.stage,
            "target": self.target,
            "profile": self.profile,
            "modules": self.module_ids,
            "current_module": self.current_module,
            "modules_completed": int(self.modules_completed),
            "completed_modules": list(self.completed_modules or []),
            "total_modules": len(self.module_ids),
            "error": self.error,
            "run_id": self.run_id,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }


class CheckResult(models.Model):
    run = models.ForeignKey(
        Run,
        on_delete=models.CASCADE,
        related_name="normalized_checks",
    )
    check_id = models.CharField(max_length=128, db_index=True)
    title = models.CharField(max_length=255)
    status = models.CharField(max_length=24, db_index=True)
    severity = models.CharField(max_length=16, db_index=True)
    summary = models.TextField(blank=True)
    module = models.CharField(max_length=64, blank=True, db_index=True)
    module_name = models.CharField(max_length=128, blank=True)
    recommendation = models.TextField(blank=True)
    evidence = models.JSONField(default=dict, blank=True)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    confidence = models.CharField(max_length=16, blank=True)
    is_finding = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["check_id"]
        constraints = [
            models.UniqueConstraint(
                fields=["run", "check_id"],
                name="unique_check_result_per_run",
            )
        ]
        indexes = [
            models.Index(fields=["run", "severity"]),
            models.Index(fields=["run", "status"]),
        ]

    def __str__(self) -> str:
        return f"{self.run_id} {self.check_id} ({self.status})"


class Finding(models.Model):
    run = models.ForeignKey(
        Run,
        on_delete=models.CASCADE,
        related_name="normalized_findings",
    )
    check_result = models.OneToOneField(
        CheckResult,
        on_delete=models.CASCADE,
        related_name="finding",
    )
    check_id = models.CharField(max_length=128, db_index=True)
    title = models.CharField(max_length=255)
    status = models.CharField(max_length=24, db_index=True)
    severity = models.CharField(max_length=16, db_index=True)
    summary = models.TextField(blank=True)
    module = models.CharField(max_length=64, blank=True, db_index=True)
    module_name = models.CharField(max_length=128, blank=True)
    recommendation = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-severity"]
        constraints = [
            models.UniqueConstraint(
                fields=["run", "check_id"],
                name="unique_finding_per_run",
            )
        ]
        indexes = [
            models.Index(fields=["severity", "created_at"]),
            models.Index(fields=["module", "created_at"]),
            models.Index(fields=["run", "severity"]),
        ]

    def __str__(self) -> str:
        return f"{self.title} ({self.severity})"


class ApiKey(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="vulncult_api_keys",
    )
    organization = models.ForeignKey(
        "Organization",
        on_delete=models.CASCADE,
        related_name="api_keys",
        null=True,
        blank=True,
    )
    name = models.CharField(max_length=80, default="Default key")
    prefix = models.CharField(max_length=32, unique=True, db_index=True)
    key_hash = models.CharField(max_length=64, unique=True)
    scopes = models.JSONField(default=list, blank=True)
    monthly_limit = models.PositiveIntegerField(default=1000)
    is_active = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "is_active"]),
            models.Index(fields=["organization", "is_active"]),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.prefix})"

    @staticmethod
    def hash_key(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    @classmethod
    def issue(
        cls,
        user,
        *,
        name: str = "Default key",
        monthly_limit: int | None = None,
        scopes: list[str] | None = None,
        expires_at=None,
    ) -> tuple["ApiKey", str]:
        prefix = f"{getattr(settings, 'API_KEY_PREFIX', 'vc_live')}_{secrets.token_hex(4)}"
        secret = secrets.token_urlsafe(32)
        plaintext = f"{prefix}_{secret}"
        key = cls.objects.create(
            user=user,
            name=name[:80] or "Default key",
            prefix=prefix,
            key_hash=cls.hash_key(plaintext),
            scopes=scopes or ["assess", "reports"],
            monthly_limit=monthly_limit or getattr(settings, "API_DEFAULT_MONTHLY_LIMIT", 1000),
            expires_at=expires_at,
        )
        return key, plaintext

    @property
    def masked(self) -> str:
        return f"{self.prefix}...{self.key_hash[-4:]}"

    @property
    def is_usable(self) -> bool:
        if not self.is_active or self.revoked_at is not None:
            return False
        if self.expires_at and self.expires_at <= timezone.now():
            return False
        return True

    def usage_this_month(self) -> int:
        now = timezone.now()
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return self.requests.filter(created_at__gte=start).count()

    def remaining_this_month(self) -> int:
        return max(0, self.monthly_limit - self.usage_this_month())

    def to_public(self) -> dict:
        used = self.usage_this_month()
        return {
            "id": str(self.id),
            "name": self.name,
            "prefix": self.prefix,
            "masked": self.masked,
            "scopes": self.scopes,
            "monthly_limit": self.monthly_limit,
            "used_this_month": used,
            "remaining_this_month": max(0, self.monthly_limit - used),
            "active": self.is_usable,
            "created_at": self.created_at.isoformat(),
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


class ApiRequest(models.Model):
    key = models.ForeignKey(ApiKey, on_delete=models.CASCADE, related_name="requests")
    run = models.ForeignKey(
        Run,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="api_requests",
    )
    method = models.CharField(max_length=8, default="POST")
    path = models.CharField(max_length=512)
    status_code = models.PositiveSmallIntegerField()
    duration_ms = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["key", "created_at"])]

    def __str__(self) -> str:
        return f"{self.key.prefix} {self.method} {self.path} {self.status_code}"


class Organization(models.Model):
    """Organization/Team entity for multi-user access and billing."""
    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        INACTIVE = "inactive", "Inactive"
        SUSPENDED = "suspended", "Suspended"

    name = models.CharField(max_length=200)
    slug = models.SlugField(max_length=200, unique=True)
    description = models.TextField(blank=True)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.ACTIVE, db_index=True
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="owned_organizations",
    )
    billing_email = models.EmailField(blank=True)
    stripe_customer_id = models.CharField(max_length=128, blank=True, db_index=True)
    paystack_customer_id = models.CharField(max_length=128, blank=True, db_index=True)
    settings = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["status", "owner"]),
        ]

    def __str__(self) -> str:
        return self.name

    @property
    def member_count(self) -> int:
        return self.memberships.filter(status=OrganizationMembership.Status.ACTIVE).count()

    def get_active_subscription(self):
        return self.subscriptions.filter(
            status__in=[Subscription.Status.ACTIVE, Subscription.Status.TRIALING]
        ).first()


class OrganizationMembership(models.Model):
    """Membership linking users to organizations with roles."""
    class Role(models.TextChoices):
        OWNER = "owner", "Owner"
        ADMIN = "admin", "Admin"
        MEMBER = "member", "Member"
        VIEWER = "viewer", "Viewer"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        PENDING = "pending", "Pending"
        REVOKED = "revoked", "Revoked"

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="memberships",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="organization_memberships",
    )
    role = models.CharField(
        max_length=16, choices=Role.choices, default=Role.MEMBER, db_index=True
    )
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING, db_index=True
    )
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="sent_invitations",
    )
    joined_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization", "status"]),
            models.Index(fields=["user", "status"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "user"],
                name="unique_membership_per_user_per_org",
            )
        ]

    def __str__(self) -> str:
        return f"{self.user.email} — {self.organization.name} ({self.role})"

    @property
    def is_active(self) -> bool:
        return self.status == self.Status.ACTIVE

    @property
    def can_manage_billing(self) -> bool:
        return self.role in {self.Role.OWNER, self.Role.ADMIN}

    @property
    def can_manage_members(self) -> bool:
        return self.role in {self.Role.OWNER, self.Role.ADMIN}

    @property
    def can_create_scans(self) -> bool:
        return self.role in {self.Role.OWNER, self.Role.ADMIN, self.Role.MEMBER}

    @property
    def can_view_reports(self) -> bool:
        return self.role in {self.Role.OWNER, self.Role.ADMIN, self.Role.MEMBER, self.Role.VIEWER}


class OrganizationInvitation(models.Model):
    """An emailed invitation to join an organization.

    Invitations are addressed to an email, not a user, so people without an
    account can be invited. Joining always needs the invitee to accept while
    signed in with that (verified) email address.
    """

    EXPIRY_DAYS = 14

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="invitations")
    email = models.EmailField(db_index=True)
    role = models.CharField(
        max_length=16, choices=OrganizationMembership.Role.choices, default=OrganizationMembership.Role.MEMBER
    )
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    accepted_at = models.DateTimeField(null=True, blank=True)
    declined_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["organization", "email"])]

    def __str__(self) -> str:
        return f"{self.email} → {self.organization.name} ({self.role})"

    @property
    def is_open(self) -> bool:
        return (
            self.accepted_at is None
            and self.declined_at is None
            and self.revoked_at is None
            and self.expires_at > timezone.now()
        )

    @classmethod
    def open(cls):
        return cls.objects.filter(
            accepted_at__isnull=True,
            declined_at__isnull=True,
            revoked_at__isnull=True,
            expires_at__gt=timezone.now(),
        )


class CustomerProfile(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="vulncult_profile",
    )
    company = models.CharField(max_length=200, blank=True)
    terms_version = models.CharField(max_length=32, blank=True)
    terms_accepted_at = models.DateTimeField(null=True, blank=True)
    marketing_opt_in = models.BooleanField(default=False)
    email_verified_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"Profile for {self.user.email or self.user.username}"


class Advisory(models.Model):
    class Status(models.TextChoices):
        IMPORTED = "imported", "Imported metadata"
        REVIEWED = "reviewed", "Reviewed"
        CHECK_READY = "check_ready", "Check implemented"
        LAB_VERIFIED = "lab_verified", "Lab verified"
        RETIRED = "retired", "Retired"

    class SafetyClass(models.TextChoices):
        PASSIVE = "passive", "Passive"
        ACTIVE_SAFE = "active_safe", "Active safe"
        LAB_ONLY = "lab_only", "Lab only"

    cve_id = models.CharField(max_length=32, unique=True)
    title = models.CharField(max_length=512)
    description = models.TextField(blank=True)
    published = models.DateTimeField(null=True, blank=True, db_index=True)
    modified = models.DateTimeField(null=True, blank=True)
    severity = models.CharField(max_length=16, default="unknown", db_index=True)
    cvss_score = models.CharField(max_length=32, blank=True)
    cvss_vector = models.CharField(max_length=255, blank=True)
    cwe_ids = models.JSONField(default=list)
    references = models.JSONField(default=list)
    products = models.JSONField(default=list)
    affected = models.JSONField(default=list)
    fixed_versions = models.JSONField(default=list)
    known_exploited = models.BooleanField(default=False, db_index=True)
    known_ransomware = models.BooleanField(default=False)
    exploit_added = models.DateField(null=True, blank=True)
    kev_due_date = models.DateField(null=True, blank=True)
    required_action = models.TextField(blank=True)
    epss_score = models.CharField(max_length=32, blank=True, db_index=True)
    epss_percentile = models.CharField(max_length=32, blank=True)
    epss_source = models.CharField(max_length=64, blank=True)
    epss_fetched_at = models.DateTimeField(null=True, blank=True)
    source = models.CharField(max_length=64, default="nvd")
    source_url = models.URLField(max_length=1024, blank=True)
    status = models.CharField(
        max_length=24, choices=Status.choices, default=Status.IMPORTED, db_index=True
    )
    safety_class = models.CharField(
        max_length=24, choices=SafetyClass.choices, default=SafetyClass.PASSIVE
    )
    check_id = models.CharField(max_length=128, blank=True)
    notes = models.TextField(blank=True)
    raw = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-published", "cve_id"]
        indexes = [
            models.Index(fields=["status", "severity"]),
            models.Index(fields=["source", "modified"]),
        ]

    def __str__(self) -> str:
        return f"{self.cve_id} {self.title}"

    @property
    def has_check(self) -> bool:
        return bool(self.check_id)

    def to_summary(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "title": self.title,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "published": self.published.isoformat() if self.published else None,
            "known_exploited": self.known_exploited,
            "known_ransomware": self.known_ransomware,
            "exploit_added": self.exploit_added.isoformat() if self.exploit_added else None,
            "epss_score": self.epss_score,
            "epss_percentile": self.epss_percentile,
            "status": self.status,
            "safety_class": self.safety_class,
            "check_id": self.check_id,
            "products": self.products,
        }

    def to_detail(self) -> dict:
        return {
            **self.to_summary(),
            "description": self.description,
            "modified": self.modified.isoformat() if self.modified else None,
            "cvss_vector": self.cvss_vector,
            "cwe_ids": self.cwe_ids,
            "references": self.references,
            "affected": self.affected,
            "fixed_versions": self.fixed_versions,
            "source": self.source,
            "source_url": self.source_url,
            "required_action": self.required_action,
            "kev_due_date": self.kev_due_date.isoformat() if self.kev_due_date else None,
            "notes": self.notes,
            "epss_source": self.epss_source,
            "epss_fetched_at": self.epss_fetched_at.isoformat() if self.epss_fetched_at else None,
        }


class AffectedRange(models.Model):
    """One affected version range of a product (key from scanner.vulns.products) for an advisory."""

    class Source(models.TextChoices):
        NVD = "nvd", "NVD"
        OSV = "osv", "OSV"

    advisory = models.ForeignKey(Advisory, on_delete=models.CASCADE, related_name="ranges")
    product_key = models.CharField(max_length=64, db_index=True)
    version_start = models.CharField(max_length=64, blank=True)
    start_inclusive = models.BooleanField(default=True)
    version_end = models.CharField(max_length=64, blank=True)
    end_inclusive = models.BooleanField(default=False)
    fixed_version = models.CharField(max_length=64, blank=True)
    source = models.CharField(max_length=8, choices=Source.choices)

    class Meta:
        ordering = ["advisory_id", "product_key", "id"]
        constraints = [
            models.UniqueConstraint(
                fields=[
                    "advisory",
                    "product_key",
                    "version_start",
                    "start_inclusive",
                    "version_end",
                    "end_inclusive",
                    "source",
                ],
                name="uniq_affected_range",
            )
        ]

    def __str__(self) -> str:
        low = f"{'[' if self.start_inclusive else '('}{self.version_start or '*'}"
        high = f"{self.version_end or '*'}{']' if self.end_inclusive else ')'}"
        return f"{self.product_key} {low}, {high}"


class CatalogueSync(models.Model):
    """One run of the daily vulnerability catalogue sync."""

    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        OK = "ok", "OK"
        PARTIAL = "partial", "Partial"
        FAILED = "failed", "Failed"

    started_at = models.DateTimeField(default=timezone.now, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    # Updated every minute while the sync runs; recovery treats a silent row as dead.
    heartbeat_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.RUNNING, db_index=True
    )
    counts = models.JSONField(default=dict, blank=True)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"Catalogue sync {self.started_at:%Y-%m-%d %H:%M} {self.status}"

    @classmethod
    def latest_ok(cls) -> CatalogueSync | None:
        """Newest finished sync that refreshed data: status ok or partial, by finished_at.

        Partial counts because one failing source must not make the whole catalogue
        look stale while the other feeds are current. Running and failed rows, and
        rows without finished_at, are never returned.
        """
        return (
            cls.objects.filter(
                status__in=[cls.Status.OK, cls.Status.PARTIAL], finished_at__isnull=False
            )
            .order_by("-finished_at")
            .first()
        )


class ExposureAlert(models.Model):
    """A customer's host appears exposed to a known-exploited or high-EPSS advisory."""

    class Reason(models.TextChoices):
        KEV = "kev", "Known exploited"
        EPSS = "epss", "High EPSS"

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="exposure_alerts",
    )
    hostname = models.CharField(max_length=255)
    advisory = models.ForeignKey(Advisory, on_delete=models.CASCADE, related_name="exposure_alerts")
    run = models.ForeignKey(
        Run, on_delete=models.SET_NULL, null=True, blank=True, related_name="exposure_alerts"
    )
    reason = models.CharField(max_length=16, choices=Reason.choices)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    read_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "hostname", "advisory"], name="uniq_exposure_alert"
            )
        ]

    def __str__(self) -> str:
        return f"{self.hostname} {self.advisory.cve_id} ({self.reason})"


class DailyTaskRun(models.Model):
    """Claim row so a named daily task runs at most once per day across workers."""

    name = models.CharField(max_length=64)
    day = models.DateField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-day", "name"]
        constraints = [models.UniqueConstraint(fields=["name", "day"], name="uniq_daily_task_run")]

    def __str__(self) -> str:
        return f"{self.name} {self.day}"


class AdminChatMessage(models.Model):
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="vulncult_chat_messages",
    )
    author_name = models.CharField(max_length=150, blank=True)
    body = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["created_at"])]

    def __str__(self) -> str:
        return f"{self.author_name or 'operator'}: {self.body[:60]}"


class Plan(models.Model):
    slug = models.SlugField(max_length=64, unique=True)
    name = models.CharField(max_length=128)
    description = models.CharField(max_length=255, blank=True)
    price_label = models.CharField(max_length=32, default="$0")
    cadence = models.CharField(max_length=32, blank=True, default="no cost")
    monthly_price = models.DecimalField(max_digits=8, decimal_places=2, default=0)
    currency = models.CharField(max_length=3, default="USD")
    features = models.JSONField(default=list, blank=True)
    badge = models.CharField(max_length=64, blank=True)
    cta_label = models.CharField(max_length=64, default="Start assessment")
    paystack_plan_code = models.CharField(max_length=128, blank=True)
    includes_full_report = models.BooleanField(default=False)
    includes_report_export = models.BooleanField(default=False)
    includes_api_access = models.BooleanField(default=False)
    api_monthly_limit = models.PositiveIntegerField(default=0)
    is_featured = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    sort_order = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["sort_order", "monthly_price", "name"]

    def __str__(self) -> str:
        return self.name

    def to_public(self) -> dict:
        return {
            "slug": self.slug,
            "name": self.name,
            "description": self.description,
            "price": self.price_label,
            "cadence": self.cadence,
            "features": self.features,
            "badge": self.badge,
            "cta_label": self.cta_label,
            "checkout_ready": bool(
                getattr(settings, "PAYSTACK_ENABLED", False)
                and settings.PAYSTACK_SECRET_KEY
                and self.paystack_plan_code
                and self.includes_full_report
                and self.monthly_price > 0
            ),
            "api_access": self.includes_api_access,
            "full_report": self.includes_full_report,
            "featured": self.is_featured,
        }


class Lead(models.Model):
    class Status(models.TextChoices):
        NEW = "new", "New"
        CONTACTED = "contacted", "Contacted"
        QUALIFIED = "qualified", "Qualified"
        PROPOSAL = "proposal", "Proposal sent"
        WON = "won", "Won"
        LOST = "lost", "Lost"

    name = models.CharField(max_length=150)
    email = models.EmailField()
    company = models.CharField(max_length=200, blank=True)
    role = models.CharField(max_length=120, blank=True)
    plan = models.ForeignKey(
        Plan,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="leads",
    )
    source = models.CharField(max_length=64, blank=True, default="pricing")
    message = models.TextField(blank=True)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.NEW, db_index=True
    )
    estimated_value = models.DecimalField(max_digits=10, decimal_places=2, null=True, blank=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="vulncult_leads",
    )
    consent = models.BooleanField(default=False)
    consent_version = models.CharField(max_length=32, blank=True)
    consent_at = models.DateTimeField(null=True, blank=True)
    next_action_on = models.DateField(null=True, blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["status", "created_at"])]

    def __str__(self) -> str:
        return f"{self.name} <{self.email}>"


class Subscription(models.Model):
    class Status(models.TextChoices):
        TRIALING = "trialing", "Trialing"
        ACTIVE = "active", "Active"
        PAST_DUE = "past_due", "Past due"
        PAUSED = "paused", "Paused"
        CANCELED = "canceled", "Canceled"

    organization = models.ForeignKey(
        Organization,
        on_delete=models.CASCADE,
        related_name="subscriptions",
    )
    contact_name = models.CharField(max_length=150, blank=True)
    contact_email = models.EmailField(blank=True)
    plan = models.ForeignKey(Plan, on_delete=models.PROTECT, related_name="subscriptions")
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.ACTIVE, db_index=True
    )
    seats = models.PositiveSmallIntegerField(default=1)
    monthly_amount = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    currency = models.CharField(max_length=3, default="USD")
    provider = models.CharField(max_length=32, blank=True)
    provider_customer_id = models.CharField(max_length=128, blank=True, db_index=True)
    provider_subscription_id = models.CharField(max_length=128, blank=True, db_index=True)
    provider_email_token = models.CharField(max_length=128, blank=True)
    started_on = models.DateField(default=timezone.localdate)
    current_period_end = models.DateField(null=True, blank=True)
    cancel_at_period_end = models.BooleanField(default=False)
    cancel_requested_at = models.DateTimeField(null=True, blank=True)
    cancellation_reason = models.CharField(max_length=255, blank=True)
    canceled_on = models.DateField(null=True, blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["status", "plan"]), models.Index(fields=["organization", "status"])]

    def __str__(self) -> str:
        return f"{self.organization.name} — {self.plan.name}"

    @property
    def is_current(self) -> bool:
        if self.status not in {self.Status.ACTIVE, self.Status.TRIALING}:
            return False
        return self.current_period_end is None or self.current_period_end >= timezone.localdate()

    @property
    def grace_ends_on(self) -> date | None:
        if self.status != self.Status.PAST_DUE:
            return None
        base = self.current_period_end or timezone.localdate(self.updated_at)
        return base + timedelta(days=billing_grace_days())

    @property
    def has_access(self) -> bool:
        if self.is_current:
            return True
        grace_ends_on = self.grace_ends_on
        return bool(
            grace_ends_on is not None
            and grace_ends_on >= timezone.localdate()
        )

    def to_public(self) -> dict:
        return {
            "organization": self.organization.slug,
            "plan": self.plan.slug,
            "plan_name": self.plan.name,
            "status": self.status,
            "provider": self.provider,
            "monthly_amount": str(self.monthly_amount),
            "currency": self.currency,
            "seats": self.seats,
            "started_on": self.started_on.isoformat() if self.started_on else None,
            "current_period_end": (
                self.current_period_end.isoformat() if self.current_period_end else None
            ),
            "cancel_at_period_end": self.cancel_at_period_end,
            "cancel_requested_at": (
                self.cancel_requested_at.isoformat() if self.cancel_requested_at else None
            ),
            "cancellation_reason": self.cancellation_reason,
            "canceled_on": self.canceled_on.isoformat() if self.canceled_on else None,
            "is_current": self.is_current,
            "has_access": self.has_access,
            "grace_ends_on": (
                self.grace_ends_on.isoformat() if self.grace_ends_on else None
            ),
            "can_cancel": bool(
                self.status in {
                    self.Status.ACTIVE,
                    self.Status.TRIALING,
                    self.Status.PAST_DUE,
                }
                and not self.cancel_at_period_end
                and self.provider == "paystack"
                and self.provider_subscription_id
                and self.provider_email_token
            ),
            "can_resume": bool(
                self.is_current
                and self.cancel_at_period_end
                and self.provider == "paystack"
                and self.provider_subscription_id
                and self.provider_email_token
            ),
            "can_manage_payment": bool(
                self.status in {
                    self.Status.ACTIVE,
                    self.Status.TRIALING,
                    self.Status.PAST_DUE,
                }
                and self.provider == "paystack"
                and self.provider_subscription_id
            ),
        }


class CheckoutIntent(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        PAID = "paid", "Paid"
        FAILED = "failed", "Failed"
        ABANDONED = "abandoned", "Abandoned"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="vulncult_checkouts",
    )
    plan = models.ForeignKey(Plan, on_delete=models.PROTECT, related_name="checkout_intents")
    provider = models.CharField(max_length=32, default="paystack")
    reference = models.CharField(max_length=128, unique=True, db_index=True)
    amount = models.DecimalField(max_digits=10, decimal_places=2)
    currency = models.CharField(max_length=3, default="USD")
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING, db_index=True
    )
    authorization_url = models.URLField(max_length=500, blank=True)
    provider_transaction_id = models.CharField(max_length=128, blank=True)
    subscription = models.ForeignKey(
        Subscription,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="checkout_intents",
    )
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["user", "status"])]

    def __str__(self) -> str:
        return f"{self.user} — {self.plan.name} — {self.status}"


class BillingRecord(models.Model):
    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        SENT = "sent", "Sent"
        PAID = "paid", "Paid"
        REFUNDED = "refunded", "Refunded"
        VOID = "void", "Void"

    subscription = models.ForeignKey(
        Subscription,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="billing_records",
    )
    description = models.CharField(max_length=255, blank=True)
    amount = models.DecimalField(max_digits=10, decimal_places=2)
    currency = models.CharField(max_length=3, default="USD")
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PAID, db_index=True
    )
    issued_on = models.DateField(default=timezone.localdate)
    paid_on = models.DateField(null=True, blank=True, db_index=True)
    reference = models.CharField(max_length=128, blank=True)
    provider_invoice_id = models.CharField(max_length=128, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-issued_on", "-created_at"]
        indexes = [models.Index(fields=["status", "paid_on"])]
        constraints = [
            models.UniqueConstraint(
                fields=["provider_invoice_id"],
                condition=~models.Q(provider_invoice_id=""),
                name="unique_nonblank_provider_invoice",
            )
        ]

    def __str__(self) -> str:
        return f"{self.amount} {self.currency} — {self.description or 'billing record'}"

    def to_public(self) -> dict:
        return {
            "id": self.id,
            "description": self.description,
            "amount": str(self.amount),
            "currency": self.currency,
            "status": self.status,
            "issued_on": self.issued_on.isoformat() if self.issued_on else None,
            "paid_on": self.paid_on.isoformat() if self.paid_on else None,
            "reference": self.reference,
        }


class TrafficEvent(models.Model):
    class Kind(models.TextChoices):
        PAGE = "page", "Page view"
        API = "api", "API request"
        EVENT = "event", "Product event"

    kind = models.CharField(max_length=16, choices=Kind.choices, db_index=True)
    event_name = models.CharField(max_length=64, blank=True, db_index=True)
    path = models.CharField(max_length=512, db_index=True)
    method = models.CharField(max_length=8, default="GET")
    status_code = models.PositiveSmallIntegerField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    referrer_host = models.CharField(max_length=255, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    visitor_hash = models.CharField(max_length=64, blank=True, db_index=True)
    is_bot = models.BooleanField(default=False)
    label = models.CharField(max_length=255, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["kind", "created_at"]),
            models.Index(fields=["event_name", "created_at"]),
        ]

    def __str__(self) -> str:
        return f"{self.kind} {self.event_name or self.path}"


class ConsentRecord(models.Model):
    """Append-only evidence of consent choices shown to a user or visitor."""

    class Kind(models.TextChoices):
        TERMS = "terms", "Terms and privacy"
        MARKETING = "marketing", "Marketing"
        ANALYTICS = "analytics", "Analytics"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="vulncult_consent_records",
    )
    email = models.EmailField(blank=True)
    visitor_hash = models.CharField(max_length=64, blank=True, db_index=True)
    kind = models.CharField(max_length=16, choices=Kind.choices, db_index=True)
    granted = models.BooleanField(default=False)
    version = models.CharField(max_length=32, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["kind", "created_at"])]

    def __str__(self) -> str:
        return f"{self.kind}: {'granted' if self.granted else 'declined'}"


class PaymentEvent(models.Model):
    """Idempotency and audit record for payment-provider webhooks."""

    provider = models.CharField(max_length=32, default="paystack")
    event_id = models.CharField(max_length=128, unique=True)
    event_type = models.CharField(max_length=128, blank=True)
    status = models.CharField(max_length=32, default="received", db_index=True)
    payload = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True)
    received_at = models.DateTimeField(auto_now_add=True, db_index=True)
    processed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-received_at"]
        indexes = [models.Index(fields=["provider", "event_type"])]

    def __str__(self) -> str:
        return f"{self.provider} {self.event_id} {self.status}"


class WebhookSubscription(models.Model):
    """Customer-facing webhook event subscription for real-time notifications."""

    class EventType(models.TextChoices):
        FINDING_ADDED = "finding_added", "Finding added"
        FINDING_UPDATED = "finding_updated", "Finding updated"
        ASSESSMENT_COMPLETED = "assessment_completed", "Assessment completed"
        ASSESSMENT_FAILED = "assessment_failed", "Assessment failed"
        REPORT_READY = "report_ready", "Report ready"
        KEY_QUOTA_WARNING = "key_quota_warning", "Key quota warning"
        KEY_QUOTA_EXHAUSTED = "key_quota_exhausted", "Key quota exhausted"
        VULNERABILITY_ALERT = "vulnerability_alert", "Vulnerability alert"

    customer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="webhook_subscriptions",
    )
    event_type = models.CharField(
        max_length=32,
        choices=EventType.choices,
    )
    url = models.URLField()
    secret = models.CharField(max_length=128)
    is_active = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    last_delivered_at = models.DateTimeField(null=True, blank=True)
    delivery_attempts = models.PositiveIntegerField(default=0)
    max_delivery_attempts = models.PositiveIntegerField(default=5)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["customer", "event_type", "is_active"]),
        ]

    def __str__(self) -> str:
        return f"{self.customer.email} {self.event_type} -> {self.url[:40]}"


def _hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class WebhookDelivery(models.Model):
    """Attempted webhook delivery, signed and retried with backoff."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        DELIVERED = "delivered", "Delivered"
        FAILED = "failed", "Failed"

    subscription = models.ForeignKey(
        WebhookSubscription,
        on_delete=models.CASCADE,
        related_name="deliveries",
    )
    event_type = models.CharField(max_length=32)
    payload = models.JSONField(default=dict, blank=True)
    url = models.URLField()
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING, db_index=True
    )
    attempt = models.PositiveIntegerField(default=0)
    next_attempt_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_response = models.TextField(blank=True)
    last_status_code = models.PositiveIntegerField(null=True, blank=True)
    delivered_at = models.DateTimeField(null=True, blank=True)
    scheduled_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["next_attempt_at", "id"]
        indexes = [
            models.Index(fields=["status", "next_attempt_at"]),
        ]

    def __str__(self) -> str:
        return f"{self.event_type} {self.status} attempt {self.attempt}"

    def sign_payload(self) -> str:
        """Return an HMAC-SHA256 signature over the payload body."""
        import hmac

        body = json.dumps(self.payload, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        return hmac.new(self.subscription.secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


class AuditLog(models.Model):
    """Append-only audit trail for system actions, compliant with SOC2/PCI retention needs.

    Writable from anywhere via `audit.log_audit()`.
    Never stores secrets/tokens in the payload.

    Indexes support common queries: by actor, by resource, by time-window.
    """

    class Action(models.TextChoices):
        RUN_STARTED = "run_started", "Run assessment started"
        RUN_COMPLETED = "run_completed", "Run assessment completed"
        RUN_FAILED = "run_failed", "Run assessment failed"
        SCAN_SCHEDULED = "scan_scheduled", "Scheduled scan created"
        SCAN_EXECUTED = "scan_executed", "Scheduled scan executed"
        EXCEPTION_ADDED = "exception_added", "False-positive exception added"
        EXCEPTION_REMOVED = "exception_removed", "Exception removed"
        REPORT_EXPORTED = "report_exported", "Report exported"
        API_KEY_CREATED = "api_key_created", "API key created"
        API_KEY_REVOKED = "api_key_revoked", "API key revoked"
        SUBSCRIPTION_CHANGED = "subscription_changed", "Subscription status changed"
        SSO_LOGIN = "sso_login", "SSO login"
        SSO_LOGOUT = "sso_logout", "SSO logout"
        SETTING_CHANGED = "setting_changed", "Setting modified"
        WEBHOOK_DELIVERED = "webhook_delivered", "Webhook delivery completed"
        WEBHOOK_FAILED = "webhook_failed", "Webhook delivery failed"
        TEAM_INVITED = "team_invited", "Team member invited"
        TEAM_JOINED = "team_joined", "Team member joined"
        TEAM_ROLE_CHANGED = "team_role_changed", "Team member role changed"
        TEAM_REMOVED = "team_removed", "Team member removed"
        TEAM_LEFT = "team_left", "Team member left"
        ORG_UPDATED = "org_updated", "Organization updated"
        ORG_TRANSFERRED = "org_transferred", "Organization ownership transferred"
        ORG_DELETED = "org_deleted", "Organization deleted"

    class ResourceType(models.TextChoices):
        RUN = "run", "Run assessment"
        SCAN_SCHEDULE = "scan_schedule", "Scheduled scan"
        EXCEPTION = "exception", "False-positive exception"
        REPORT = "report", "PDF/JSON report"
        API_KEY = "api_key", "API key"
        SUBSCRIPTION = "subscription", "Subscription"
        USER = "user", "User account"
        SSO_CONNECTION = "sso_connection", "SSO connection"
        SETTING = "setting", "Setting"
        WEBHOOK_DELIVERY = "webhook_delivery", "Webhook delivery"
        ORGANIZATION = "organization", "Organization"

    actor_id = models.IntegerField(null=True, blank=True, db_index=True)
    actor_type = models.CharField(
        max_length=32,
        null=True,
        blank=True,
        db_index=True,
        help_text="e.g. 'user', 'system', 'admin'",
    )
    action = models.CharField(max_length=32, choices=Action.choices, db_index=True)
    resource_type = models.CharField(
        max_length=32, choices=ResourceType.choices, db_index=True
    )
    resource_id = models.CharField(
        max_length=128, null=True, blank=True, db_index=True
    )
    ip = models.CharField(max_length=64, null=True, blank=True)
    user_agent = models.TextField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["action", "created_at"]),
            models.Index(fields=["resource_type", "resource_id", "created_at"]),
            models.Index(fields=["actor_id", "created_at"]),
        ]

    def __str__(self) -> str:
        actor = f"actor={self.actor_id}" if self.actor_id else ""
        return f"{self.action} {self.resource_type}/{self.resource_id} [{actor}] @ {self.created_at:%Y-%m-%d %H:%M:%S}"


class FindingException(models.Model):
    """Time-boxed false-positive / accepted-risk waiver layered on top of runs.

    Never mutates Run.report (reports stay immutable snapshots). Exceptions are
    applied as an overlay at read/export time by `scanner.exceptions.apply_exceptions`.
    """

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        EXPIRED = "expired", "Expired"
        REVOKED = "revoked", "Revoked"

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="finding_exceptions",
    )
    check_id = models.CharField(max_length=128, db_index=True)
    target_pattern = models.CharField(
        max_length=512,
        blank=True,
        db_index=True,
        help_text="Hostname or URL prefix this exception applies to; empty = all targets",
    )
    scope = models.CharField(
        max_length=32,
        choices=[
            ("finding", "This check on matching targets"),
            ("check", "Every instance of this check"),
        ],
        default="finding",
    )
    reason = models.TextField()
    kind = models.CharField(
        max_length=32,
        choices=[
            ("false_positive", "False positive"),
            ("accepted_risk", "Accepted risk"),
            ("remediated", "Remediated elsewhere"),
        ],
        default="false_positive",
    )
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.ACTIVE, db_index=True
    )
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        db_index=True,
        help_text="Exception auto-expires; null = permanent until revoked",
    )
    approved_by = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="finding_exceptions_created",
    )
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["owner", "check_id", "status"]),
            models.Index(fields=["owner", "status", "expires_at"]),
        ]

    def is_effective(self, at=None) -> bool:
        if self.status != self.Status.ACTIVE:
            return False
        if self.expires_at is not None and (at or timezone.now()) >= self.expires_at:
            return False
        return True

    def to_public(self) -> dict:
        return {
            "id": self.id,
            "check_id": self.check_id,
            "target_pattern": self.target_pattern,
            "scope": self.scope,
            "reason": self.reason,
            "kind": self.kind,
            "status": self.status,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "approved_by": self.approved_by,
            "created_at": self.created_at.isoformat(),
            "effective": self.is_effective(),
        }

    def __str__(self) -> str:
        return f"{self.check_id} [{self.kind}] {'*' if not self.target_pattern else self.target_pattern}"


class ScanSchedule(models.Model):
    """Recurring assessment schedule. Claims are guarded by ScanSchedule.lock."""

    class Frequency(models.TextChoices):
        DAILY = "daily", "Daily"
        WEEKLY = "weekly", "Weekly"
        MONTHLY = "monthly", "Monthly"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        PAUSED = "paused", "Paused"
        ERROR = "error", "Error"

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="scan_schedules",
    )
    target = models.CharField(max_length=2048)
    profile = models.CharField(max_length=32, default="full")
    modules = models.JSONField(default=list)
    path = models.CharField(max_length=1024, blank=True, default="/")
    frequency = models.CharField(max_length=16, choices=Frequency.choices)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.ACTIVE, db_index=True
    )
    next_run_at = models.DateTimeField(db_index=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_run = models.ForeignKey(
        Run,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    last_error = models.TextField(blank=True)
    run_count = models.PositiveIntegerField(default=0)
    compliance = models.BooleanField(
        default=False, help_text="Runs for a compliance programme asset; ownership is re-checked before each run."
    )
    verification_retries = models.PositiveSmallIntegerField(default=0)
    # Distributed-claim fields: a worker claims a due schedule by flipping
    # claimed_at within a transaction, so multiple uvicorn workers / scheduler
    # threads never double-fire the same schedule.
    claimed_at = models.DateTimeField(null=True, blank=True)
    claimed_by = models.CharField(max_length=128, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["next_run_at"]
        indexes = [
            models.Index(fields=["status", "next_run_at"]),
            models.Index(fields=["owner", "status"]),
        ]

    @staticmethod
    def compute_next_run(frequency: str, from_time=None):
        from datetime import timedelta

        base = from_time or timezone.now()
        delta = {
            ScanSchedule.Frequency.DAILY: timedelta(days=1),
            ScanSchedule.Frequency.WEEKLY: timedelta(weeks=1),
            ScanSchedule.Frequency.MONTHLY: timedelta(days=30),
        }.get(frequency, timedelta(days=1))
        return base + delta

    def to_public(self) -> dict:
        return {
            "id": self.id,
            "target": self.target,
            "profile": self.profile,
            "modules": self.modules,
            "path": self.path,
            "frequency": self.frequency,
            "status": self.status,
            "next_run_at": self.next_run_at.isoformat(),
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "last_run_id": str(self.last_run_id or "") or None,
            "last_error": self.last_error,
            "run_count": self.run_count,
            "created_at": self.created_at.isoformat(),
        }

    def __str__(self) -> str:
        return f"{self.target} ({self.frequency}) {self.status}"


class SsoConnection(models.Model):
    """OIDC single sign-on configuration (SAML requires an extra dependency)."""

    class Protocol(models.TextChoices):
        OIDC = "oidc", "OpenID Connect"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        DISABLED = "disabled", "Disabled"

    provider_name = models.CharField(max_length=128, help_text="e.g. Okta, Azure AD")
    protocol = models.CharField(
        max_length=16, choices=Protocol.choices, default=Protocol.OIDC
    )
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.ACTIVE)
    issuer_url = models.URLField(max_length=1024)
    client_id = models.CharField(max_length=255)
    # Only the client secret's hash is stored (mirrors webhook secret handling).
    client_secret_hash = models.CharField(max_length=128, blank=True)
    discovery_url = models.URLField(max_length=1024, blank=True)
    authorize_url = models.URLField(max_length=1024, blank=True)
    token_url = models.URLField(max_length=1024, blank=True)
    jwks_uri = models.URLField(max_length=1024, blank=True)
    userinfo_url = models.URLField(max_length=1024, blank=True)
    scopes = models.CharField(max_length=255, default="openid email profile")
    auto_provision = models.BooleanField(
        default=True,
        help_text="Create a user account on first successful SSO login",
    )
    allowed_domains = models.JSONField(
        default=list,
        blank=True,
        help_text="Restrict logins to these email domains; empty = any",
    )
    require_email_verified = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["provider_name"]

    @staticmethod
    def hash_secret(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def domain_allowed(self, email: str) -> bool:
        if not self.allowed_domains:
            return True
        domain = (email or "").rsplit("@", 1)[-1].lower()
        return domain in {str(d).lower().strip() for d in self.allowed_domains}

    def to_public(self) -> dict:
        return {
            "id": self.id,
            "provider_name": self.provider_name,
            "protocol": self.protocol,
            "status": self.status,
            "issuer_url": self.issuer_url,
            "client_id": self.client_id,
            "scopes": self.scopes,
            "auto_provision": self.auto_provision,
            "allowed_domains": self.allowed_domains,
            "created_at": self.created_at.isoformat(),
        }

    def __str__(self) -> str:
        return f"{self.provider_name} ({self.status})"


class Asset(models.Model):
    """Persistent asset inventory seeded from scan targets; single-user scoped
    (no orgs/teaming per product decision)."""

    class Kind(models.TextChoices):
        HOST = "host", "Host"
        URL = "url", "URL"

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="assets",
    )
    kind = models.CharField(max_length=8, choices=Kind.choices, default=Kind.URL)
    hostname = models.CharField(max_length=255, db_index=True)
    target = models.CharField(max_length=2048, db_index=True)
    label = models.CharField(max_length=255, blank=True)
    tags = models.JSONField(default=list, blank=True)
    first_seen_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True, db_index=True)
    last_scanned_at = models.DateTimeField(null=True, blank=True, db_index=True)
    scan_count = models.PositiveIntegerField(default=0)
    latest_risk = models.CharField(max_length=16, default="info")
    latest_run = models.ForeignKey(
        Run,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    authorized = models.BooleanField(
        default=False,
        help_text="Authorization attested for scans of this asset",
    )
    authorization_reference = models.CharField(max_length=255, blank=True)
    # Domain ownership verification (Regulator Autopilot and active testing).
    verification_token = models.CharField(max_length=64, blank=True)
    verification_method = models.CharField(
        max_length=8, blank=True, choices=[("dns", "DNS TXT record"), ("file", "Well-known file")]
    )
    verified_at = models.DateTimeField(null=True, blank=True)
    verification_checked_at = models.DateTimeField(null=True, blank=True)
    verification_error = models.CharField(max_length=255, blank=True)

    @property
    def is_verified(self) -> bool:
        return self.verified_at is not None

    class Meta:
        ordering = ["-last_seen_at"]
        indexes = [
            models.Index(fields=["owner", "hostname"]),
            models.Index(fields=["owner", "last_scanned_at"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "hostname"], name="uniq_asset_owner_host"
            ),
        ]

    def to_public(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "hostname": self.hostname,
            "target": self.target,
            "label": self.label,
            "tags": self.tags,
            "first_seen_at": self.first_seen_at.isoformat(),
            "last_seen_at": self.last_seen_at.isoformat(),
            "last_scanned_at": self.last_scanned_at.isoformat() if self.last_scanned_at else None,
            "scan_count": self.scan_count,
            "latest_risk": self.latest_risk,
            "latest_run_id": str(self.latest_run_id or "") or None,
            "authorized": self.authorized,
            "authorization_reference": self.authorization_reference,
        }

    def __str__(self) -> str:
        return f"{self.hostname} [{self.latest_risk}]"



class LedgerKey(models.Model):
    """A public signing key of the security ledger. Kept forever so old receipts stay verifiable."""

    key_id = models.CharField(max_length=32, primary_key=True)
    algorithm = models.CharField(max_length=16, default="Ed25519")
    public_key = models.CharField(max_length=128, help_text="Raw public key, base64url")
    created_at = models.DateTimeField(auto_now_add=True)
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"{self.algorithm} {self.key_id}"


class LedgerEntry(models.Model):
    """One signed, hash-chained statement about an assessment.

    ``body`` is the exact canonical JSON that was hashed and signed. Entries are
    never updated or deleted; they outlive the report they describe.
    """

    seq = models.PositiveBigIntegerField(primary_key=True)
    entry_hash = models.CharField(max_length=64, unique=True)
    prev_hash = models.CharField(max_length=64)
    body = models.TextField()
    signature = models.CharField(max_length=128)
    key = models.ForeignKey(LedgerKey, on_delete=models.PROTECT, related_name="entries")
    recorded_at = models.DateTimeField()
    run_id = models.CharField(max_length=64, db_index=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    host = models.CharField(max_length=255, db_index=True)
    share_token = models.CharField(max_length=64, null=True, blank=True, unique=True)
    shared_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-seq"]
        verbose_name_plural = "ledger entries"

    def __str__(self) -> str:
        return f"#{self.seq} {self.host}"


class LedgerCheckpoint(models.Model):
    """A signed statement of the chain head at a point in time, published openly."""

    seq = models.PositiveBigIntegerField(unique=True, help_text="Last entry covered")
    head_hash = models.CharField(max_length=64)
    body = models.TextField()
    signature = models.CharField(max_length=128)
    key = models.ForeignKey(LedgerKey, on_delete=models.PROTECT, related_name="checkpoints")
    created_at = models.DateTimeField()

    class Meta:
        ordering = ["-seq"]

    def __str__(self) -> str:
        return f"checkpoint {self.seq}"



class ComplianceProgramme(models.Model):
    """An organization's regulatory compliance programme (Regulator Autopilot)."""

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="compliance_programme"
    )
    framework = models.CharField(max_length=32, default="")
    catalogue_version = models.CharField(max_length=16)
    tier = models.PositiveSmallIntegerField(validators=[MinValueValidator(1), MaxValueValidator(5)])
    institution_type = models.CharField(max_length=64)
    quarter_start_month = models.PositiveSmallIntegerField(
        default=1, validators=[MinValueValidator(1), MaxValueValidator(12)]
    )
    provider_name = models.CharField(max_length=200, blank=True)
    provider_licence_no = models.CharField(max_length=64, blank=True)
    ai_opt_in = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"{self.organization} · {self.framework} tier {self.tier}"


class ProgrammeAsset(models.Model):
    programme = models.ForeignKey(ComplianceProgramme, on_delete=models.CASCADE, related_name="assets")
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="programme_links")
    schedule = models.ForeignKey(ScanSchedule, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    added_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["programme", "asset"], name="uniq_programme_asset")]

    def __str__(self) -> str:
        return f"{self.programme_id} · {self.asset.hostname}"



@receiver(pre_delete, sender=ProgrammeAsset)
def _drop_programme_schedule(sender, instance, **kwargs):
    """A programme asset's monthly scans end with the link, however it is deleted."""
    if instance.schedule_id:
        ScanSchedule.objects.filter(pk=instance.schedule_id).delete()

class RegisterEntry(models.Model):
    """The institution's own record for a directive section VulnCult cannot fully test."""

    class Status(models.TextChoices):
        NOT_STARTED = "not_started", "Not started"
        IN_PROGRESS = "in_progress", "In progress"
        IMPLEMENTED = "implemented", "Implemented"
        NOT_APPLICABLE = "not_applicable", "Not applicable"
        EXEMPT = "exempt_proportionality", "Exempt (proportionality)"

    programme = models.ForeignKey(ComplianceProgramme, on_delete=models.CASCADE, related_name="register")
    ref = models.CharField(max_length=16)
    status = models.CharField(max_length=24, choices=Status.choices, default=Status.NOT_STARTED)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    notes = models.TextField(blank=True)
    last_reviewed_on = models.DateField(null=True, blank=True)
    approved_by = models.CharField(max_length=150, blank=True)
    approved_on = models.DateField(null=True, blank=True)
    approval_ref = models.CharField(max_length=120, blank=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="+"
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["programme", "ref"], name="uniq_register_ref")]
        verbose_name_plural = "register entries"

    def __str__(self) -> str:
        return f"{self.programme_id} §{self.ref} {self.status}"
