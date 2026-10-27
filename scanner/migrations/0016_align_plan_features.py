from django.db import migrations


FEATURES = {
    "standard": [
        "Bounded single-target assessments",
        "All assessment modules",
        "Report preview and finding summary",
        "Local scan history",
        "No account required",
    ],
    "business": [
        "Full evidence and remediation guidance",
        "PDF and JSON report exports",
        "10,000 API requests per month",
        "Saved account history and scoped API keys",
        "Email support",
    ],
    "enterprise": [
        "Custom API limits and access review",
        "Full evidence and remediation guidance",
        "PDF and JSON report exports",
        "Priority onboarding and support",
        "Commercial terms by order form",
    ],
}


def update_features(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    for slug, features in FEATURES.items():
        Plan.objects.filter(slug=slug).update(features=features)


def restore_features(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    Plan.objects.filter(slug="standard").update(features=FEATURES["standard"])
    Plan.objects.filter(slug="business").update(
        features=[
            "Full evidence and remediation guidance",
            "PDF and JSON report exports",
            "10,000 API requests per month",
            "Saved report history and API keys",
            "Multi-target assessment workflow",
        ]
    )
    Plan.objects.filter(slug="enterprise").update(
        features=[
            "Organization-wide assessment scope",
            "Full evidence and remediation guidance",
            "PDF and JSON report exports",
            "Custom API limits and access review",
            "Commercial terms by order form",
        ]
    )


class Migration(migrations.Migration):
    dependencies = [("scanner", "0015_subscription_cancel_at_period_end_and_more")]
    operations = [migrations.RunPython(update_features, restore_features)]
