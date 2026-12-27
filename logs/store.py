"""Read and write the two Elasticsearch indices: every log, and the detected anomalies."""
from datetime import datetime, timezone
from functools import lru_cache

from django.conf import settings
from elasticsearch import BadRequestError, Elasticsearch, helpers

LOGS_INDEX = 'logs'
ANOMALIES_INDEX = 'anomalies'
MAX_RESULTS = 10_000  # the most documents Elasticsearch returns in one search

MAPPINGS = {
    LOGS_INDEX: {
        'timestamp': {'type': 'date'},
        'message': {'type': 'text'},
        'source': {'type': 'keyword'},
        'level': {'type': 'keyword'},
        # Kept with the log so that it is only calculated once. It is never searched.
        'embedding': {'type': 'float', 'index': False, 'doc_values': False},
    },
    ANOMALIES_INDEX: {
        'detection_time': {'type': 'date'},
        'detection_method': {'type': 'keyword'},
        'anomaly_score': {'type': 'float'},
        'is_anomaly': {'type': 'boolean'},
        'severity': {'type': 'keyword'},
        'original_id': {'type': 'keyword'},
        'source_index': {'type': 'keyword'},
        'message': {'type': 'text'},
        'source': {'type': 'keyword'},
        'log_level': {'type': 'keyword'},
    },
}


@lru_cache(maxsize=1)
def client():
    return Elasticsearch(settings.ELASTICSEARCH_URL, request_timeout=30)


def create_indices():
    for index, properties in MAPPINGS.items():
        if not client().indices.exists(index=index):
            try:
                client().indices.create(
                    index=index,
                    mappings={'properties': properties},
                    settings={'number_of_replicas': 0},
                )
            except BadRequestError as error:
                # Another request created the index just after the check above
                if error.error != 'resource_already_exists_exception':
                    raise


def severity(score):
    if score >= 0.7:
        return 'high'
    if score >= 0.5:
        return 'medium'
    return 'low'


def _now():
    return datetime.now(timezone.utc).isoformat()


def add_log(message, source, level, embedding):
    """Store one log and return its id."""
    log = {
        'timestamp': _now(),
        'message': message,
        'source': source,
        'level': level,
        'embedding': embedding,
    }
    return client().index(index=LOGS_INDEX, document=log, refresh=True)['_id']


def import_logs(logs):
    """Store many logs. Each one has its own id, so importing a file again adds no duplicates."""
    actions = (
        {'_op_type': 'create', '_index': LOGS_INDEX, 'timestamp': _now(), **log}
        for log in logs
    )
    added = 0
    for ok, item in helpers.streaming_bulk(client(), actions, raise_on_error=False):
        if ok:
            added += 1
        elif item['create']['status'] != 409:  # 409: already imported
            raise RuntimeError(f"Elasticsearch refused a log: {item['create']['error']}")
    client().indices.refresh(index=LOGS_INDEX)
    return added


def existing_ids(ids):
    """Return the ids that are already in the logs index."""
    if not ids:
        return set()
    documents = client().mget(index=LOGS_INDEX, ids=ids, source=False)['docs']
    return {document['_id'] for document in documents if document.get('found')}


def _search(index, sort, size, query=None):
    response = client().search(
        index=index,
        query=query or {'match_all': {}},
        sort=[{sort: {'order': 'desc', 'unmapped_type': 'date'}}],
        size=size,
        ignore_unavailable=True,
    )
    return [{'id': hit['_id'], **hit['_source']} for hit in response['hits']['hits']]


def recent_embeddings(size):
    return [log['embedding'] for log in _search(LOGS_INDEX, 'timestamp', size)]


def newest_logs(after=None):
    """Return the newest logs, up to 10,000. With `after`, only those stored after that time."""
    query = {'range': {'timestamp': {'gt': after}}} if after else None
    return _search(LOGS_INDEX, 'timestamp', MAX_RESULTS, query)


def anomalous_log_ids():
    """Return the ids of the logs that were already detected as anomalies."""
    return {anomaly['original_id'] for anomaly in _search(ANOMALIES_INDEX, 'detection_time', MAX_RESULTS)}


def add_anomaly(log_id, log, score, method):
    """Store one anomaly. The id is fixed, so checking a log twice adds no duplicate."""
    anomaly = {
        'detection_time': _now(),
        'detection_method': method,
        'anomaly_score': score,
        'is_anomaly': True,
        'severity': severity(score),
        'original_id': log_id,
        'source_index': LOGS_INDEX,
        'message': log['message'],
        'source': log['source'],
        'log_level': log['level'],
    }
    client().index(index=ANOMALIES_INDEX, id=f'{log_id}-{method}', document=anomaly, refresh=True)


def recent_anomalies(size=10):
    return _search(ANOMALIES_INDEX, 'detection_time', size)
