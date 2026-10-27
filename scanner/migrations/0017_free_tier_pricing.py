from django.db import migrations


def update_plans(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    Plan.objects.filter(slug="standard").update(
        name="Free",
        description="A limited daily check for a single external target.",
        price_label="$0",
        cadence="forever",
        monthly_price=0,
        features=[
            "1 limited check every 24 hours",
            "2 core modules: headers and cookies",
            "Preview of 1 finding",
            "No evidence, exports or API access",
        ],
        badge="",
        cta_label="Start free check",
        includes_full_report=False,
        includes_report_export=False,
        includes_api_access=False,
        api_monthly_limit=0,
        is_featured=False,
        sort_order=0,
    )
    Plan.objects.filter(slug="business").update(
        name="Business",
        description="Full assessments and API access for production teams.",
        price_label="$29",
        cadence="/ month",
        monthly_price=29,
        features=[
            "Full assessments without daily limits",
            "All 9 modules and every profile",
            "Full findings, evidence and remediation",
            "PDF and JSON report exports",
            "10,000 API requests per month",
            "Email support",
        ],
        badge="Most popular",
        cta_label="Choose Business",
        includes_full_report=True,
        includes_report_export=True,
        includes_api_access=True,
        api_monthly_limit=10000,
        is_featured=True,
        sort_order=1,
    )
    Plan.objects.filter(slug="enterprise").update(
        name="Enterprise",
        description="Custom limits and commercial terms for larger security teams.",
        price_label="Custom",
        cadence="annual contract",
        features=[
            "Custom API limits and access review",
            "Priority onboarding and support",
            "Full reports, evidence and exports",
            "Commercial terms by order form",
        ],
        badge="",
        cta_label="Talk to sales",
        includes_full_report=True,
        includes_report_export=True,
        includes_api_access=True,
        api_monthly_limit=50000,
        is_featured=False,
        sort_order=2,
    )


def restore_plans(apps, schema_editor):
    Plan = apps.get_model("scanner", "Plan")
    Plan.objects.filter(slug="standard").update(
        name="Standard",
        description="For individual developers and small labs.",
        price_label="$0",
        cadence="no cost",
        monthly_price=0,
        features=[
            "Bounded single-target assessments",
            "All assessment modules",
            "Report preview and finding summary",
            "Local scan history",
            "No account required",
        ],
        badge="",
        cta_label="Start a free assessment",
        includes_full_report=False,
        includes_report_export=False,
        includes_api_access=False,
        api_monthly_limit=0,
        is_featured=False,
        sort_order=0,
    )
    Plan.objects.filter(slug="business").update(
        name="Business",
        description="For teams protecting production applications.",
        price_label="$79",
        cadence="/ month",
        monthly_price=79,
        features=[
            "Full evidence and remediation guidance",
            "PDF and JSON report exports",
            "10,000 API requests per month",
            "Saved account history and scoped API keys",
            "Email support",
        ],
        badge="Recommended",
        cta_label="Request access",
        includes_full_report=True,
        includes_report_export=True,
        includes_api_access=True,
        api_monthly_limit=10000,
        is_featured=True,
        sort_order=1,
    )
    Plan.objects.filter(slug="enterprise").update(
        name="Enterprise",
        description="For organizations with custom assessment and audit requirements.",
        price_label="Custom",
        cadence="annual contract",
        features=[
            "Custom API limits and access review",
            "Full evidence and remediation guidance",
            "PDF and JSON report exports",
            "Priority onboarding and support",
            "Commercial terms by order form",
        ],
        badge="",
        cta_label="Book a walkthrough",
        includes_full_report=True,
        includes_report_export=True,
        includes_api_access=True,
        api_monthly_limit=50000,
        is_featured=False,
        sort_order=2,
    )


class Migration(migrations.Migration):
    dependencies = [
        ("scanner", "0016_align_plan_features"),
    ]

    operations = [
        migrations.RunPython(update_plans, restore_plans),
    ]
