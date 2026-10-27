from django.db import migrations

PLANS = {
    "standard": {
        "features": [
            "Bounded single-target assessments",
            "All assessment modules",
            "JSON report export",
            "Local scan history",
            "No account required",
        ],
    },
    "business": {
        "features": [
            "Multi-target assessment workflow",
            "Web, infrastructure and PHP profiles",
            "All assessment modules",
            "Report export and local history",
            "Deployment guidance",
        ],
    },
    "enterprise": {
        "features": [
            "Organization-wide assessment scope",
            "Self-hosted deployment",
            "Custom module scoping",
            "Deployment planning and access review",
            "Commercial terms by order form",
        ],
    },
}


def refine(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    for slug, values in PLANS.items():
        Plan.objects.filter(slug=slug).update(**values)


def restore(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    original = {
        "standard": ["1 authorized target", "Full assessment profile", "All assessment modules", "JSON report export", "Local assessment history"],
        "business": ["Multiple authorized targets", "Web, infrastructure and PHP profiles", "Shared assessment workflow", "Report export and local history", "Deployment assistance"],
        "enterprise": ["Organization-wide assessment scope", "Self-hosted deployment", "Custom assessment modules", "SSO and audit log integration", "Dedicated support"],
    }
    for slug, features in original.items():
        Plan.objects.filter(slug=slug).update(features=features)


class Migration(migrations.Migration):
    dependencies = [("scanner", "0009_legal_consent_payments_orchestration")]
    operations = [migrations.RunPython(refine, restore)]
