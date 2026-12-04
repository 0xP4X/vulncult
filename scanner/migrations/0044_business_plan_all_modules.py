from django.db import migrations

OLD = "All 27 modules and every profile"
NEW = "All modules and every profile"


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
    # The catalog grew past 27 modules; drop the count so the line stays true.
    _swap(apps, OLD, NEW)


def backwards(apps, schema_editor):
    _swap(apps, NEW, OLD)


class Migration(migrations.Migration):
    dependencies = [
        ("scanner", "0043_cve_intelligence"),
    ]

    operations = [
        migrations.RunPython(forwards, backwards),
    ]
