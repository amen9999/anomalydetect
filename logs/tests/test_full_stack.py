"""Tests with the real BERT model and a real Elasticsearch.

They only run when FULL_STACK_TESTS=1. They use their own indices, so your logs are not touched.
"""

import os
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import skipUnless
from unittest.mock import patch

from django.conf import settings
from django.core.management import call_command
from django.test import SimpleTestCase

from logs import store
from logs.detection import embeddings

from . import demo_logs

TEST_LOGS = 'test-logs'
TEST_ANOMALIES = 'test-anomalies'


@skipUnless(os.environ.get('FULL_STACK_TESTS') == '1', 'needs BERT and Elasticsearch')
class FullStackTests(SimpleTestCase):
    def setUp(self):
        names = patch.multiple(
            store,
            LOGS_INDEX=TEST_LOGS,
            ANOMALIES_INDEX=TEST_ANOMALIES,
            MAPPINGS={
                TEST_LOGS: store.MAPPINGS[store.LOGS_INDEX],
                TEST_ANOMALIES: store.MAPPINGS[store.ANOMALIES_INDEX],
            },
        )
        names.start()
        self.addCleanup(names.stop)
        self.delete_indices()
        self.addCleanup(self.delete_indices)

    @staticmethod
    def delete_indices():
        for index in (TEST_LOGS, TEST_ANOMALIES):
            store.client().indices.delete(index=index, ignore_unavailable=True)

    def add(self, message, level):
        response = self.client.post('/add-log/', {'message': message, 'source': 'Test_log', 'level': level})
        return response.json()

    def test_gives_the_scores_of_the_original_demo(self):
        login = self.add(demo_logs.LOGIN, 'INFO')
        recovered = self.add(demo_logs.RECOVERED, 'ERROR')
        error = self.add(demo_logs.ERROR, 'ERROR')

        self.assertAlmostEqual(login['anomaly_score'], demo_logs.LOGIN_SCORE, places=5)
        self.assertAlmostEqual(recovered['anomaly_score'], demo_logs.RECOVERED_SCORE, places=5)
        self.assertAlmostEqual(error['anomaly_score'], demo_logs.ERROR_SCORE, places=5)
        self.assertEqual([login['is_anomaly'], recovered['is_anomaly'], error['is_anomaly']], [False, False, True])

        [anomaly] = store.recent_anomalies()
        self.assertEqual(anomaly['message'], demo_logs.ERROR.strip())
        self.assertContains(self.client.get('/'), 'Score: 0.52')

    def test_first_logs_sent_at_the_same_time(self):
        """BERT is loaded once and every log is stored, even before the indices exist."""
        from transformers import AutoModel

        embeddings._load_model.cache_clear()
        with patch.object(AutoModel, 'from_pretrained', wraps=AutoModel.from_pretrained) as load:
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda number: self.add(f'User {number} logged in', 'INFO'), range(4)))
        self.assertEqual([result['success'] for result in results], [True] * 4)
        self.assertEqual(len(store.newest_logs()), 4)
        load.assert_called_once()

    def test_import_train_and_detect(self):
        samples = settings.BASE_DIR / 'sample_data'
        output = StringIO()
        with TemporaryDirectory() as folder, self.settings(ISOLATION_FOREST_PATH=Path(folder, 'forest.joblib')):
            call_command('import_logs', samples / 'normal_logs.log', stdout=output)
            call_command('train_model', stdout=output)
            call_command('import_logs', samples / 'new_logs.log', stdout=output)
            call_command('import_logs', samples / 'new_logs.log', stdout=output)
            call_command('detect_anomalies', stdout=output)
            call_command('detect_anomalies', stdout=output)
        self.assertIn('300 logs added', output.getvalue())
        self.assertIn('0 logs added, 12 already there.', output.getvalue())

        anomalies = store.recent_anomalies(size=50)
        messages = ' '.join(anomaly['message'] for anomaly in anomalies)
        self.assertIn('OperationalError', messages)
        self.assertIn('Traceback', messages)
        # Checking the same logs twice adds no duplicate
        self.assertEqual(len(anomalies), len({anomaly['original_id'] for anomaly in anomalies}))
