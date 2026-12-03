"""Regulator Autopilot data models."""
from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.test import TestCase
from django.utils import timezone

from scanner.models import Asset, ComplianceProgramme, Organization, ProgrammeAsset, RegisterEntry
from scanner.regulatory.testing import TEST_FRAMEWORK_ID

User = get_user_model()


def make_user(email="ciso@bank.test"):
    return User.objects.create_user(email, email, "x" * 16)


def make_org(owner=None, slug="bank"):
    owner = owner or make_user(f"owner-{slug}@bank.test")
    return Organization.objects.create(name=slug.title(), slug=slug, owner=owner)


def make_programme(org=None, tier=2):
    return ComplianceProgramme.objects.create(
        organization=org or make_org(), framework=TEST_FRAMEWORK_ID, catalogue_version="1.0", tier=tier,
        institution_type="bank",
    )


class RegulatoryModelTests(TestCase):
    def test_one_programme_per_org(self):
        org = make_org()
        make_programme(org)
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_programme(org, tier=3)

    def test_invalid_tier_rejected_by_full_clean(self):
        programme = ComplianceProgramme(organization=make_org(), framework=TEST_FRAMEWORK_ID, catalogue_version="1.0", tier=6, institution_type="bank")
        with self.assertRaises(ValidationError):
            programme.full_clean()

    def test_defaults(self):
        self.assertEqual(ComplianceProgramme._meta.get_field("framework").default, "")
        programme = make_programme()
        self.assertFalse(programme.ai_opt_in)
        self.assertEqual(programme.quarter_start_month, 1)

    def test_register_ref_unique_per_programme(self):
        programme = make_programme()
        RegisterEntry.objects.create(programme=programme, ref="2")
        with self.assertRaises(IntegrityError), transaction.atomic():
            RegisterEntry.objects.create(programme=programme, ref="2")

    def test_register_default_status(self):
        self.assertEqual(RegisterEntry.objects.create(programme=make_programme(), ref="1").status, "not_started")

    def test_programme_asset_unique(self):
        programme = make_programme()
        asset = Asset.objects.create(owner=programme.organization.owner, hostname="bank.test", target="https://bank.test")
        ProgrammeAsset.objects.create(programme=programme, asset=asset)
        with self.assertRaises(IntegrityError), transaction.atomic():
            ProgrammeAsset.objects.create(programme=programme, asset=asset)

    def test_asset_is_verified_property(self):
        asset = Asset.objects.create(owner=make_user(), hostname="a.test", target="https://a.test")
        self.assertFalse(asset.is_verified)
        asset.verified_at = timezone.now()
        self.assertTrue(asset.is_verified)
