import json
import unittest

from phishdetect.analyzer import MODEL_HIGH, analyze
from phishdetect.model import MODEL_PATH, features, load_weights, phishing_probability, score
from phishdetect.url import parse_url


def probability(text):
    return phishing_probability(parse_url(text))


class ModelTest(unittest.TestCase):
    def test_model_file(self):
        data = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
        self.assertIn("CC BY 4.0", data["source"])
        self.assertGreater(data["test"]["exactitude"], 0.8)
        self.assertLess(data["test"]["faux_positifs"], 0.05)

    def test_known_domains_look_legitimate(self):
        for text in ("https://www.wikipedia.org", "https://www.lemonde.fr", "https://example.com"):
            with self.subTest(text):
                self.assertLess(probability(text), 0.5)

    def test_generated_names_look_like_phishing(self):
        for text in ("https://secure-update-account-verify.top", "https://u1903720.plsk.regruhosting.ru",
                     "https://xk7q9z2p.xyz"):
            with self.subTest(text):
                self.assertGreater(probability(text), MODEL_HIGH)

    def test_only_the_domain_name_counts(self):
        # Le schéma, « www. », le chemin et les paramètres ne changent rien (biais des données)
        self.assertEqual(probability("https://www.example.com"), probability("http://example.com/a/b?c=d"))

    def test_features(self):
        values = features("abc.com")
        self.assertEqual(values["bias"], 1.0)
        self.assertTrue(all(isinstance(v, float) for v in values.values()))
        self.assertEqual(features("abc.com"), features("abc.com"))  # stable d'un lancement à l'autre

    def test_score_is_a_probability(self):
        weights = load_weights()
        for name in ("", "a", "x" * 300, "日本語.jp"):
            with self.subTest(name):
                self.assertTrue(0 <= score(features(name), weights) <= 1)

    def test_skipped_for_official_domains_and_ips(self):
        for text in ("https://www.paypal.com", "https://185.12.4.7", "https://sites.google.com/view/x"):
            with self.subTest(text):
                self.assertNotIn("model", [f.code for f in analyze(text).findings])

    def test_finding(self):
        codes = [f.code for f in analyze("https://secure-update-account-verify.top").findings]
        self.assertIn("model", codes)


if __name__ == "__main__":
    unittest.main()
