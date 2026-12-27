from django.test import SimpleTestCase

from logs.detection.live_score import average_similarity, keyword_score, score_log

from . import demo_logs


class KeywordScoreTests(SimpleTestCase):
    def test_demo_logs(self):
        self.assertEqual(keyword_score(demo_logs.LOGIN), 0.0)
        self.assertEqual(keyword_score(demo_logs.RECOVERED), 0.0)
        self.assertEqual(keyword_score(demo_logs.ERROR), 0.7)

    def test_keeps_the_highest_keyword(self):
        self.assertEqual(keyword_score('WARNING then CRITICAL'), 1.0)

    def test_matches_whole_words_only(self):
        self.assertEqual(keyword_score('GET /terrors/ 200'), 0.0)


class ScoreLogTests(SimpleTestCase):
    def test_first_log_uses_keywords_only(self):
        result = score_log('[error] disk failure', [1.0, 0.0], [])
        self.assertEqual(result.score, 0.7)
        self.assertTrue(result.is_anomaly)

    def test_combines_similarity_and_keywords(self):
        # The new vector is identical to one recent vector and unrelated to the other
        self.assertAlmostEqual(average_similarity([1.0, 0.0], [[2.0, 0.0], [0.0, 1.0]]), 0.5)
        result = score_log('[error] disk', [1.0, 0.0], [[2.0, 0.0], [0.0, 1.0]])
        self.assertAlmostEqual(result.score, 0.4 * 0.5 + 0.6 * 0.7)

    def test_normal_log_like_the_recent_ones_is_not_an_anomaly(self):
        result = score_log('User sara logged out', [1.0, 0.0], [[1.0, 0.0]])
        self.assertEqual(result.score, 0.0)
        self.assertFalse(result.is_anomaly)
