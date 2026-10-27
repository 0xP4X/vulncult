from django.db import migrations


PLANS = [
    {
        "slug": "standard",
        "name": "Standard",
        "description": "For individual developers and small labs.",
        "price_label": "$0",
        "cadence": "no cost",
        "monthly_price": 0,
        "features": [
            "1 authorized target",
            "Full assessment profile",
            "All assessment modules",
            "JSON report export",
            "Local assessment history",
        ],
        "badge": "",
        "cta_label": "Start a free assessment",
        "is_featured": False,
        "sort_order": 10,
    },
    {
        "slug": "business",
        "name": "Business",
        "description": "For teams protecting production applications.",
        "price_label": "$79",
        "cadence": "/ month",
        "monthly_price": 79,
        "features": [
            "Multiple authorized targets",
            "Web, infrastructure and PHP profiles",
            "Shared assessment workflow",
            "Report export and local history",
            "Deployment assistance",
        ],
        "badge": "Recommended",
        "cta_label": "Request a seat",
        "is_featured": True,
        "sort_order": 20,
    },
    {
        "slug": "enterprise",
        "name": "Enterprise",
        "description": "For custom deployment and audit requirements.",
        "price_label": "Custom",
        "cadence": "annual contract",
        "monthly_price": 0,
        "features": [
            "Organization-wide assessment scope",
            "Self-hosted deployment",
            "Custom assessment modules",
            "SSO and audit log integration",
            "Dedicated support",
        ],
        "badge": "",
        "cta_label": "Book a walkthrough",
        "is_featured": False,
        "sort_order": 30,
    },
]


def seed_plans(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    for item in PLANS:
        Plan.objects.update_or_create(slug=item["slug"], defaults=item)


def remove_plans(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    Plan.objects.filter(slug__in=[item["slug"] for item in PLANS]).delete()


class Migration(migrations.Migration):
    dependencies = [("scanner", "0007_plan_subscription_billingrecord_trafficevent_lead_and_more")]

    operations = [migrations.RunPython(seed_plans, remove_plans)]
