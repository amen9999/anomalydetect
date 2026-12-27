import logging

from django.conf import settings
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET, require_POST
from elasticsearch import ApiError, TransportError

from . import store
from .detection.embeddings import embed
from .detection.live_score import score_log
from .forms import LEVELS, LogForm

logger = logging.getLogger(__name__)

ELASTICSEARCH_ERRORS = (ApiError, TransportError)


@require_GET
def dashboard(request):
    """The page: a form to add a log, and the latest anomalies."""
    context = {'levels': LEVELS, 'anomalies': [], 'elasticsearch_down': False}
    try:
        context['anomalies'] = store.recent_anomalies()
    except ELASTICSEARCH_ERRORS:
        logger.exception('Could not read the anomalies')
        context['elasticsearch_down'] = True
    return render(request, 'logs/dashboard.html', context)


@require_POST
def add_log(request):
    """Score a new log, store it, and store an anomaly too if the score is above the threshold."""
    form = LogForm(request.POST)
    if not form.is_valid():
        return JsonResponse({'success': False, 'errors': form.errors}, status=400)
    log = form.cleaned_data

    logger.info('=== Received Log Request ===')
    logger.info('Received Data:')
    logger.info('Message: %s', log['message'])
    logger.info('Source: %s', log['source'])
    logger.info('Level: %s', log['level'])
    logger.info('\n=== Processing Log Message ===')
    logger.info('Message: %s', log['message'])

    embedding = embed(log['message'])
    try:
        store.create_indices()
        recent = store.recent_embeddings(settings.RECENT_LOGS)
        result = score_log(log['message'], embedding, recent)
        log_id = store.add_log(**log, embedding=embedding)
        if result.is_anomaly:
            store.add_anomaly(log_id, log, result.score, 'live_score')
    except ELASTICSEARCH_ERRORS:
        logger.exception('Could not use Elasticsearch')
        return JsonResponse({'success': False, 'error': 'Elasticsearch is not available.'}, status=503)

    logger.info('\n=== Log Processing Complete ===\n')
    return JsonResponse(
        {
            'success': True,
            'is_anomaly': result.is_anomaly,
            'anomaly_score': result.score,
        }
    )
