from django.db import migrations


def normalize_products(apps, schema_editor):
    Advisory = apps.get_model("scanner", "Advisory")
    for advisory in Advisory.objects.all().iterator():
        products = []
        for value in advisory.products or []:
            label = str(value).strip()
            if label and ": " not in label and ":" in label:
                label = label.replace(":", ": ", 1)
            if label and label not in products:
                products.append(label)
        if products != advisory.products:
            advisory.products = products
            advisory.save(update_fields=["products"])


class Migration(migrations.Migration):
    dependencies = [
        ("scanner", "0003_advisory_kev_metadata"),
    ]

    operations = [
        migrations.RunPython(normalize_products, migrations.RunPython.noop),
    ]
