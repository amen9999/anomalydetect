from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from django.test import SimpleTestCase

from logs.detection import isolation_forest


class IsolationForestTests(SimpleTestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name, 'models', 'forest.joblib')
        overridden = self.settings(ISOLATION_FOREST_PATH=path)
        overridden.enable()
        self.addCleanup(overridden.disable)

    def test_needs_a_trained_model(self):
        with self.assertRaises(isolation_forest.ModelNotTrained):
            isolation_forest.load()

    def test_finds_a_vector_far_from_the_training_data(self):
        normal = np.random.default_rng(0).normal(0, 1, size=(200, 5))
        isolation_forest.train(normal, trained_until='2025-04-28T09:00:00+00:00')
        forest, trained_until = isolation_forest.load()
        self.assertEqual(trained_until, '2025-04-28T09:00:00+00:00')
        (normal_score, normal_flag), (strange_score, strange_flag) = isolation_forest.predict(
            forest, [[0.0] * 5, [9.0] * 5]
        )
        self.assertFalse(normal_flag)
        self.assertTrue(strange_flag)
        self.assertGreater(strange_score, normal_score)
