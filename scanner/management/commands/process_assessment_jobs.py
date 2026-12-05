from __future__ import annotations

import logging
import time

from django.conf import settings
from django.core.management.base import BaseCommand

from scanner.daily import run_daily_retention, run_daily_tasks
from scanner.jobs import process_queued_jobs
from scanner.scheduler import process_due_schedules

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Process queued assessment jobs and due scheduled scans."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Process one batch and exit.")
        parser.add_argument(
            "--sleep",
            type=float,
            default=2.0,
            help="Seconds to wait between polls.",
        )
        parser.add_argument(
            "--schedule-interval",
            type=int,
            default=60,
            help="Seconds between scheduled-scan polls.",
        )
        parser.add_argument(
            "--schedules-only",
            action="store_true",
            help="Run scheduled scans and daily tasks only; leave on-demand jobs to the web process.",
        )

    def handle(self, *args, **options):
        sleep = max(0.2, float(options["sleep"]))
        schedule_interval = max(5, int(options["schedule_interval"]))
        last_schedule_poll = 0.0
        while True:
            processed = 0 if options["schedules_only"] else process_queued_jobs()
            now = time.monotonic()
            if now - last_schedule_poll >= schedule_interval:
                executed = process_due_schedules()
                last_schedule_poll = now
                from scanner.ledger import maybe_checkpoint

                maybe_checkpoint()
                try:
                    # --once exits right after this poll, so run the day inline.
                    run_daily_tasks(background=not options["once"])
                    run_daily_retention()
                except Exception:  # daily maintenance must never stop the worker loop
                    logger.exception("daily tasks raised in the worker loop")
                if executed:
                    self.stdout.write(f"Executed {executed} scheduled scan(s).")
            if options["once"]:
                self.stdout.write(
                    f"Processed {processed} assessment job(s); executed scheduled scan(s)."
                )
                return
            if not processed:
                time.sleep(min(sleep, float(getattr(settings, "ASSESSMENT_POLL_INTERVAL", 2))))
            elif processed >= 4:
                time.sleep(0.25)
