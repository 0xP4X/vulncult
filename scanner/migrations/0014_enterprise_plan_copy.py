from django.db import migrations


def update_copy(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    Plan.objects.filter(slug="enterprise").update(
        description="For organizations with custom assessment and audit requirements."
    )


def restore_copy(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    Plan.objects.filter(slug="enterprise").update(
        description="For custom deployment and audit requirements."
    )


class Migration(migrations.Migration):
    dependencies = [("scanner", "0013_seed_paid_entitlements")]
    operations = [migrations.RunPython(update_copy, restore_copy)]
