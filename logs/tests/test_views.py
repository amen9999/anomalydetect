from unittest.mock import patch

from django.test import Client, SimpleTestCase
from elasticsearch import ConnectionError as ElasticsearchConnectionError

from .fakes import FakeStore, fake_embed

ERROR_LOG = {'message': '[error] mod_jk child workerEnv in error state 6', 'source': 'Test_log', 'level': 'ERROR'}
NORMAL_LOG = {'message': 'User sara logged out', 'source': 'Test_log', 'level': 'INFO'}


class ViewTests(SimpleTestCase):
    def setUp(self):
        self.store = FakeStore()
        for target, value in (('logs.views.store', self.store), ('logs.views.embed', fake_embed)):
            patcher = patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_normal_log_is_stored_without_anomaly(self):
        response = self.client.post('/add-log/', NORMAL_LOG)
        self.assertEqual(response.json(), {'success': True, 'is_anomaly': False, 'anomaly_score': 0.0})
        self.assertEqual(len(self.store.logs), 1)
        self.assertEqual(self.store.anomalies, [])

    def test_anomaly_is_stored_and_shown_on_the_page(self):
        response = self.client.post('/add-log/', ERROR_LOG)
        self.assertEqual(response.json(), {'success': True, 'is_anomaly': True, 'anomaly_score': 0.7})
        page = self.client.get('/')
        self.assertContains(page, ERROR_LOG['message'])
        self.assertContains(page, 'Score: 0.70')

    def test_log_text_is_escaped_on_the_page(self):
        self.client.post('/add-log/', {**ERROR_LOG, 'message': '<script>alert(1)</script> error'})
        page = self.client.get('/')
        self.assertNotContains(page, '<script>alert(1)')
        self.assertContains(page, '&lt;script&gt;alert(1)')

    def test_invalid_logs_are_refused(self):
        for change in ({'message': ''}, {'level': 'LOUD'}, {'source': ''}):
            with self.subTest(change):
                response = self.client.post('/add-log/', {**NORMAL_LOG, **change})
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.store.logs, [])

    def test_post_needs_the_csrf_token(self):
        response = Client(enforce_csrf_checks=True).post('/add-log/', NORMAL_LOG)
        self.assertEqual(response.status_code, 403)

    def test_elasticsearch_down(self):
        def fail(*args, **kwargs):
            raise ElasticsearchConnectionError('down')

        self.store.create_indices = self.store.recent_anomalies = fail
        with self.assertLogs('logs.views', 'ERROR'):
            self.assertEqual(self.client.post('/add-log/', NORMAL_LOG).status_code, 503)
        with self.assertLogs('logs.views', 'ERROR'):
            self.assertContains(self.client.get('/'), 'Elasticsearch is not available')
