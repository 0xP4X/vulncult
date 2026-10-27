from __future__ import annotations

import time

from django.conf import settings
from django.core.management.base import BaseCommand

from scanner.jobs import process_queued_jobs


class Command(BaseCommand):
    help = "Process queued assessment jobs."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Process one batch and exit.")
        parser.add_argument("--sleep", type=float, default=2.0, help="Seconds to wait between polls.")

    def handle(self, *args, **options):
        sleep = max(0.2, float(options["sleep"]))
        while True:
            processed = process_queued_jobs()
            if options["once"]:
                self.stdout.write(f"Processed {processed} assessment job(s).")
                return
            if not processed:
                time.sleep(min(sleep, float(getattr(settings, "ASSESSMENT_POLL_INTERVAL", 2))))
            elif processed >= 4:
                time.sleep(0.25)
