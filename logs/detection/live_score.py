"""Score one log as it arrives, from its similarity with recent logs and its keywords."""

import logging
import re
from dataclasses import dataclass

import numpy as np

logger = logging.getLogger(__name__)

THRESHOLD = 0.3
SIMILARITY_WEIGHT = 0.4
KEYWORD_WEIGHT = 0.6

# The highest score among the words found in the message is kept
KEYWORD_SCORES = {
    'critical': 1.0,
    'fatal': 1.0,
    'panic': 1.0,
    'error': 0.7,
    'exception': 0.7,
    'failed': 0.7,
    'failure': 0.7,
    'denied': 0.7,
    'unauthorized': 0.7,
    'warning': 0.4,
    'warn': 0.4,
    'timeout': 0.4,
    'refused': 0.4,
}

# These words mean that the problem was handled, so the keyword score is 0
RECOVERY_WORDS = {'success', 'successful', 'successfully', 'recovered', 'resolved', 'restored'}


@dataclass(frozen=True)
class Result:
    score: float
    is_anomaly: bool


def keyword_score(message):
    words = set(re.findall(r'[a-z]+', message.lower()))
    if words & RECOVERY_WORDS:
        return 0.0
    return max((KEYWORD_SCORES[word] for word in words if word in KEYWORD_SCORES), default=0.0)


def average_similarity(embedding, recent_embeddings):
    """Average cosine similarity between a vector and each recent vector."""
    vector = np.asarray(embedding)
    recent = np.asarray(recent_embeddings)
    norms = np.linalg.norm(recent, axis=1) * np.linalg.norm(vector)
    return float(np.mean(recent @ vector / norms))


def score_log(message, embedding, recent_embeddings):
    """Combine both scores. The first log has nothing to compare with, so only keywords count."""
    keywords = keyword_score(message)

    if not recent_embeddings:
        score = keywords
        logger.info('\n=== Raw Model Output (First Log) ===')
        logger.info('No previous logs for comparison - using keyword analysis only')
        logger.info('\n=== Anomaly Score Calculation (First Log) ===')
        logger.info('Keyword-based score: %s', keywords)
    else:
        similarity = average_similarity(embedding, recent_embeddings)
        base = max(0.0, 1 - similarity)
        score = SIMILARITY_WEIGHT * base + KEYWORD_WEIGHT * keywords
        logger.info('\n=== Raw Model Output ===')
        logger.info('Average similarity with recent logs: %s', similarity)
        logger.info('Raw anomaly score (before keywords): %s', base)
        logger.info('\n=== Final Score Calculation ===')
        logger.info('Base similarity score: %s', base)
        logger.info('Keyword-based score: %s', keywords)
        logger.info('Final combined score: %s', score)

    result = Result(score=score, is_anomaly=score > THRESHOLD)
    logger.info('\n=== Final Results ===')
    logger.info('Anomaly Score: %s', result.score)
    logger.info('Threshold: %s', THRESHOLD)
    logger.info('Is Anomaly: %s', result.is_anomaly)
    logger.info('============================')
    return result
