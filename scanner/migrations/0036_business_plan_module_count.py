from django.db import migrations

OLD = "All 9 modules and every profile"
NEW = "All 27 modules and every profile"


def _swap(apps, before: str, after: str) -> None:
    """Replace one feature line on every plan that has it, leaving the rest as-is."""
    Plan = apps.get_model("scanner", "Plan")
    for plan in Plan.objects.all():
        features = list(plan.features or [])
        if before not in features:
            continue
        plan.features = [after if item == before else item for item in features]
        plan.save(update_fields=["features"])


def forwards(apps, schema_editor):
    # The external catalog has 27 modules; 0017 seeded the old count of nine.
    _swap(apps, OLD, NEW)


def backwards(apps, schema_editor):
    _swap(apps, NEW, OLD)


class Migration(migrations.Migration):
    dependencies = [
        ("scanner", "0035_make_subscription_organization_required"),
    ]

    operations = [
        migrations.RunPython(forwards, backwards),
    ]
