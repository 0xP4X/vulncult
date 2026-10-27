from django.db import migrations


PLANS = {
    "standard": {
        "features": [
            "Bounded single-target assessments",
            "All assessment modules",
            "Report preview and finding summary",
            "Local scan history",
            "No account required",
        ],
        "includes_full_report": False,
        "includes_report_export": False,
        "includes_api_access": False,
        "api_monthly_limit": 0,
    },
    "business": {
        "features": [
            "Full evidence and remediation guidance",
            "PDF and JSON report exports",
            "10,000 API requests per month",
            "Saved report history and API keys",
            "Multi-target assessment workflow",
        ],
        "includes_full_report": True,
        "includes_report_export": True,
        "includes_api_access": True,
        "api_monthly_limit": 10000,
    },
    "enterprise": {
        "features": [
            "Organization-wide assessment scope",
            "Full evidence and remediation guidance",
            "PDF and JSON report exports",
            "Custom API limits and access review",
            "Commercial terms by order form",
        ],
        "includes_full_report": True,
        "includes_report_export": True,
        "includes_api_access": True,
        "api_monthly_limit": 50000,
    },
}


def seed(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    for slug, values in PLANS.items():
        Plan.objects.filter(slug=slug).update(**values)


def restore(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    Plan.objects.update(
        includes_full_report=False,
        includes_report_export=False,
        includes_api_access=False,
        api_monthly_limit=0,
    )


class Migration(migrations.Migration):
    dependencies = [("scanner", "0012_paystack_subscriptions_report_entitlements")]
    operations = [migrations.RunPython(seed, restore)]
