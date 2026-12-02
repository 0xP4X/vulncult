"""Security ledger maintenance: `manage.py ledger verify` or `manage.py ledger checkpoint`."""
from django.core.management.base import BaseCommand, CommandError

from scanner import ledger
from scanner.models import LedgerEntry


class Command(BaseCommand):
    help = "Verify the whole security ledger chain, or create a checkpoint of its head."

    def add_arguments(self, parser):
        parser.add_argument("action", choices=["verify", "checkpoint"])

    def handle(self, *args, action, **options):
        if action == "checkpoint":
            cp = ledger.create_checkpoint()
            self.stdout.write(f"checkpoint at #{cp.seq} {cp.head_hash}" if cp else "ledger is empty")
            return
        last = LedgerEntry.objects.order_by("-seq").first()
        if last is None:
            self.stdout.write("ledger is empty")
            return
        ok, bad = ledger.chain_intact(1, last.seq)
        bad_sigs = [
            e.seq
            for e in LedgerEntry.objects.select_related("key").order_by("seq").iterator()
            if not ledger.verify_signature(e.key.public_key, e.body.encode("utf-8"), e.signature)
        ]
        if not ok or bad_sigs:
            raise CommandError(f"ledger damaged: first broken link at #{bad}; bad signatures at {bad_sigs[:20]}")
        self.stdout.write(self.style.SUCCESS(f"ledger intact: {last.seq} entries, head {last.entry_hash}"))
