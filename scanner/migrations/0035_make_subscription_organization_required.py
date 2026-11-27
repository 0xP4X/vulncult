from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


def backfill_subscription_organizations(apps, schema_editor):
    Subscription = apps.get_model("scanner", "Subscription")
    Organization = apps.get_model("scanner", "Organization")
    OrganizationMembership = apps.get_model("scanner", "OrganizationMembership")
    User = apps.get_model(*settings.AUTH_USER_MODEL.split("."))

    for subscription in Subscription.objects.filter(organization__isnull=True).iterator():
        user = (
            User.objects.filter(email=subscription.contact_email).first()
            if subscription.contact_email
            else None
        )
        user = (
            user
            or User.objects.filter(is_superuser=True).first()
            or User.objects.first()
        )
        if user is None:
            raise RuntimeError(
                "Cannot backfill subscriptions without a user; create a user first."
            )

        organization, _ = Organization.objects.get_or_create(
            slug=f"subscription-{subscription.pk}",
            defaults={
                "name": (subscription.contact_name or user.get_username() or "Customer")[:200],
                "owner": user,
                "status": "active",
            },
        )
        OrganizationMembership.objects.get_or_create(
            organization=organization,
            user=user,
            defaults={"role": "owner", "status": "active"},
        )
        subscription.organization = organization
        subscription.save(update_fields=["organization"])


class Migration(migrations.Migration):
    dependencies = [
        ("scanner", "0034_organization_organizationmembership_and_more"),
    ]

    operations = [
        migrations.RunPython(
            backfill_subscription_organizations,
            reverse_code=migrations.RunPython.noop,
        ),
        migrations.AlterField(
            model_name="subscription",
            name="organization",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="subscriptions",
                to="scanner.organization",
            ),
        ),
    ]
