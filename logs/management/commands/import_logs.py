from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from logs import store
from logs.detection.embeddings import embed
from logs.log_file import read_logs

BATCH_SIZE = 500


class Command(BaseCommand):
    help = 'Store the lines of a log file in the logs index, with their BERT vectors.'

    def add_arguments(self, parser):
        parser.add_argument('file', nargs='?', type=Path, default=settings.LOG_FILE,
                            help='the file to read (default: django_logs.log)')

    def handle(self, *args, file, **options):
        if not file.is_file():
            raise CommandError(f'{file} does not exist.')
        store.create_indices()
        logs = list(read_logs(file))
        added = 0
        for start in range(0, len(logs), BATCH_SIZE):
            batch = logs[start:start + BATCH_SIZE]
            known = store.existing_ids([log['_id'] for log in batch])
            added += store.import_logs(
                {**log, 'embedding': embed(log['message'])} for log in batch if log['_id'] not in known
            )
        self.stdout.write(f'{added} logs added, {len(logs) - added} already there.')
