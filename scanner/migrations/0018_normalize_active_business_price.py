from decimal import Decimal

from django.db import migrations


def normalize_active_price(apps, schema_editor):
    Subscription = apps.get_model("scanner", "Subscription")
    Plan = apps.get_model("scanner", "Plan")
    plan = Plan.objects.filter(slug="business").values_list("monthly_price", flat=True).first()
    if plan is None:
        return
    Subscription.objects.filter(
        plan__slug="business",
        status__in=["active", "trialing"],
    ).update(monthly_amount=plan)


def restore_former_price(apps, schema_editor):
    Subscription = apps.get_model("scanner", "Subscription")
    Subscription.objects.filter(
        plan__slug="business",
        status__in=["active", "trialing"],
        monthly_amount=F("plan__monthly_price"),
    ).update(monthly_amount=Decimal("79.00"))


class Migration(migrations.Migration):
    dependencies = [
        ("scanner", "0017_free_tier_pricing"),
    ]

    operations = [
        migrations.RunPython(normalize_active_price, restore_former_price),
    ]
