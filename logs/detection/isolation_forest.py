"""Train an Isolation Forest on BERT vectors, then use it to check new logs."""

import joblib
import numpy as np
from django.conf import settings
from sklearn.ensemble import IsolationForest

MIN_TRAINING_LOGS = 50

# Expected share of unusual logs in the training data. It sets the limit between normal and anomaly.
CONTAMINATION = 0.02


class ModelNotTrained(Exception):
    """Raised when there is no saved model yet."""


def train(embeddings, trained_until):
    """Fit the forest and save it with the time of the newest log it has seen."""
    forest = IsolationForest(n_estimators=200, contamination=CONTAMINATION, random_state=42)
    forest.fit(np.asarray(embeddings))
    settings.ISOLATION_FOREST_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({'forest': forest, 'trained_until': trained_until}, settings.ISOLATION_FOREST_PATH)


def load():
    """Return the saved forest and the time of the newest log it was trained on."""
    if not settings.ISOLATION_FOREST_PATH.exists():
        raise ModelNotTrained
    saved = joblib.load(settings.ISOLATION_FOREST_PATH)
    return saved['forest'], saved['trained_until']


def predict(forest, embeddings):
    """Return (score, is_anomaly) for each vector. Scores go from 0 to 1, higher is stranger."""
    vectors = np.asarray(embeddings)
    scores = -forest.score_samples(vectors)
    return [(float(score), bool(label == -1)) for score, label in zip(scores, forest.predict(vectors), strict=True)]
