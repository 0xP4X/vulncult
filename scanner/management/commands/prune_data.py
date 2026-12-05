from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from scanner.retention import apply_retention, rules


class Command(BaseCommand):
    help = "Apply the data retention policy (scanner/retention.py). The worker runs this daily."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="Show what would be removed; change nothing.")
        parser.add_argument("--only", action="append", default=[], metavar="RULE",
                            help="Run one rule by name (repeatable).")

    def handle(self, *args, **options):
        names = {r.name for r in rules()}
        only = set(options["only"])
        unknown = only - names
        if unknown:
            raise CommandError(f"Unknown rule(s): {', '.join(sorted(unknown))}. Known: {', '.join(sorted(names))}")
        dry = options["dry_run"]
        outcomes = apply_retention(dry_run=dry, only=only or None)
        width = max(len(o.label) for o in outcomes)
        self.stdout.write(f"{'Rule'.ljust(width)}  Keep     Action         {'Would remove' if dry else 'Removed'}")
        for o in outcomes:
            keep = f"{o.days}d" if o.days else "off"
            count = o.matched if dry else o.removed
            note = "" if o.complete else "  (more left for the next run)"
            self.stdout.write(f"{o.label.ljust(width)}  {keep.ljust(7)}  {o.action.ljust(13)}  {count}{note}")
        total = sum(o.matched if dry else o.removed for o in outcomes)
        msg = f"{'Would remove' if dry else 'Removed'} {total} rows."
        self.stdout.write(self.style.SUCCESS(msg))
