"""Stand-ins for BERT and Elasticsearch, so that most tests need neither."""


def fake_embed(message):
    """A small vector that depends only on the text."""
    return [1.0, len(message) / 100, message.lower().count('e') / 10]


class FakeStore:
    """Keeps logs and anomalies in memory, with the same functions as logs.store."""

    def __init__(self):
        self.logs = []
        self.anomalies = []

    def create_indices(self):
        pass

    def recent_embeddings(self, size):
        return [log['embedding'] for log in reversed(self.logs)][:size]

    def add_log(self, **log):
        self.logs.append(log)
        return str(len(self.logs))

    def add_anomaly(self, log_id, log, score, method):
        self.anomalies.insert(
            0,
            {
                'detection_time': '2025-04-28T09:07:08+00:00',
                'detection_method': method,
                'anomaly_score': score,
                'original_id': log_id,
                'message': log['message'],
                'source': log['source'],
                'log_level': log['level'],
            },
        )

    def recent_anomalies(self, size=10):
        return self.anomalies[:size]
