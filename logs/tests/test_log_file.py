from pathlib import Path
from tempfile import TemporaryDirectory

from django.test import SimpleTestCase

from logs.log_file import read_level, read_logs


class LogFileTests(SimpleTestCase):
    def test_reads_the_level(self):
        self.assertEqual(read_level('[2025-04-28 09:00:00,123] [WARNING] Not Found: /x'), 'WARNING')
        self.assertEqual(read_level('[Sun Dec 04 05:04:04 2005] [notice] ready'), 'INFO')
        self.assertEqual(read_level('[Sun Dec 04 05:04:04 2005] [crit] disk full'), 'ERROR')
        self.assertEqual(read_level('no level here'), 'INFO')

    def test_reads_each_line_with_a_stable_id(self):
        with TemporaryDirectory() as folder:
            path = Path(folder, 'app.log')
            path.write_text('[info] one\n\n[error] two\n[error] two\n', encoding='utf-8')
            logs = list(read_logs(path))
            self.assertEqual([log['message'] for log in logs], ['[info] one', '[error] two', '[error] two'])
            self.assertEqual([log['level'] for log in logs], ['INFO', 'ERROR', 'ERROR'])
            self.assertEqual({log['source'] for log in logs}, {'app.log'})
            self.assertEqual(len({log['_id'] for log in logs}), 3)
            self.assertEqual(logs, list(read_logs(path)))
