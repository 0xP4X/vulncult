from __future__ import annotations

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from scanner.models import Run
from scanner.services import _opensearch_client, ensure_search_index, index_run


class Command(BaseCommand):
    help = "Create the OpenSearch index and index every saved run."

    def add_arguments(self, parser):
        parser.add_argument(
            "--recreate",
            action="store_true",
            help="Delete and recreate the index before indexing.",
        )

    def handle(self, *args, **options):
        if not settings.OPENSEARCH_ENABLED:
            raise CommandError("VV_OPENSEARCH_ENABLED is not set; nothing to do.")
        client = _opensearch_client()
        if client is None:
            raise CommandError(
                f"Could not connect to OpenSearch at {settings.OPENSEARCH_URL or '(unset)'}."
            )
        index = settings.OPENSEARCH_INDEX
        if options["recreate"] and client.indices.exists(index=index):
            client.indices.delete(index=index)
            self.stdout.write(f"Deleted index {index}.")
        ensure_search_index(client)
        count = 0
        for run in Run.objects.iterator():
            index_run(run)
            count += 1
        client.indices.refresh(index=index)
        self.stdout.write(self.style.SUCCESS(f"Indexed {count} run(s) into {index}."))
