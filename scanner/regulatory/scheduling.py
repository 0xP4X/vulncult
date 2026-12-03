"""Monthly assessments for a programme's verified assets.

Monthly meets or exceeds every tier's §116 scanning frequency. Each run is
preceded by a fresh ownership check (see scanner.scheduler.execute_schedule).
"""
from __future__ import annotations

from scanner.models import ProgrammeAsset, ScanSchedule
from scanner.scheduler import create_schedule, next_run_at


def ensure_schedule(link: ProgrammeAsset, *, actor) -> ScanSchedule:
    schedule = link.schedule
    if schedule is not None:
        if schedule.status != ScanSchedule.Status.ACTIVE:
            schedule.status = ScanSchedule.Status.ACTIVE
            schedule.last_error = ""
            schedule.next_run_at = next_run_at(schedule.frequency)
            schedule.save(update_fields=["status", "last_error", "next_run_at"])
        return schedule
    asset = link.asset
    schedule = create_schedule(
        actor,
        asset.target or f"https://{asset.hostname}",
        frequency=ScanSchedule.Frequency.MONTHLY,
        profile="full",
    )
    link.schedule = schedule
    link.save(update_fields=["schedule"])
    return schedule


def remove_schedule(link: ProgrammeAsset) -> None:
    if link.schedule_id:
        ScanSchedule.objects.filter(pk=link.schedule_id).delete()
        link.schedule = None
        link.save(update_fields=["schedule"])
