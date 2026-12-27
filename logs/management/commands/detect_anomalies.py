from django.core.management.base import BaseCommand, CommandError

from logs import store
from logs.detection import isolation_forest


class Command(BaseCommand):
    help = 'Check the logs stored since the last training with the Isolation Forest.'

    def handle(self, *args, **options):
        try:
            forest, trained_until = isolation_forest.load()
        except isolation_forest.ModelNotTrained:
            raise CommandError('There is no trained model yet. Run "python manage.py train_model" first.') from None

        logs = store.newest_logs(after=trained_until)
        if not logs:
            self.stdout.write('No new logs since the last training.')
            return

        found = 0
        results = isolation_forest.predict(forest, [log['embedding'] for log in logs])
        for log, (score, is_anomaly) in zip(logs, results, strict=True):
            if is_anomaly:
                found += 1
                store.add_anomaly(log['id'], log, score, 'isolation_forest')
                self.stdout.write(f'{score:.2f}  {log["message"][:100]}')
        self.stdout.write(f'{len(logs)} new logs checked, anomalies found: {found}.')
