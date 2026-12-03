from django.db import migrations, models

# framework ids removed from the catalogue
RETIRED_FRAMEWORK_IDS = ("bog-cisd-2026",)


def pause_retired_schedules(apps, schema_editor):
    """Stop scheduled scans for programmes whose framework was retired. Rows are kept."""
    ProgrammeAsset = apps.get_model("scanner", "ProgrammeAsset")
    ScanSchedule = apps.get_model("scanner", "ScanSchedule")
    ids = (
        ProgrammeAsset.objects.filter(programme__framework__in=RETIRED_FRAMEWORK_IDS)
        .exclude(schedule=None)
        .values_list("schedule_id", flat=True)
    )
    ScanSchedule.objects.filter(pk__in=list(ids)).update(status="paused", last_error="Compliance framework retired.")


class Migration(migrations.Migration):

    dependencies = [
        ("scanner", "0041_schedule_compliance_flag"),
    ]

    operations = [
        migrations.AlterField(
            model_name="complianceprogramme",
            name="framework",
            field=models.CharField(default="", max_length=32),
        ),
        migrations.RunPython(pause_retired_schedules, migrations.RunPython.noop),
    ]
