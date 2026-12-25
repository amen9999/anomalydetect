from django.core.management.base import BaseCommand, CommandError

from logs import store
from logs.detection import isolation_forest


class Command(BaseCommand):
    help = 'Train the Isolation Forest on the logs stored in Elasticsearch.'

    def handle(self, *args, **options):
        # The model should learn what normal logs look like, so known anomalies are left out
        known_anomalies = store.anomalous_log_ids()
        logs = [log for log in store.newest_logs() if log['id'] not in known_anomalies]
        if len(logs) < isolation_forest.MIN_TRAINING_LOGS:
            raise CommandError(
                f'Only {len(logs)} normal logs are stored. '
                f'At least {isolation_forest.MIN_TRAINING_LOGS} are needed to train the model.'
            )
        isolation_forest.train([log['embedding'] for log in logs], trained_until=logs[0]['timestamp'])
        self.stdout.write(f'Model trained on {len(logs)} logs.')
