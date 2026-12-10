import unittest

from phishdetect.analyzer import analyze
from phishdetect.lookalike import NAMES, de, distance, skeletons


def finding(text):
    """Code du premier indice d'imitation trouvé pour `text`."""
    for f in analyze(text).findings:
        if f.code in {"official", "homoglyph", "mixed-scripts", "typosquat", "other-tld", "combosquat",
                      "brand-in-path", "user-content"}:
            return f.code
    return None


class LookalikeTest(unittest.TestCase):
    def check(self, cases):
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(finding(text), expected)

    def test_official(self):
        self.check({"https://www.paypal.com/": "official", "https://amazon.fr": "official",
                    "https://espace.impots.gouv.fr/": "official", "https://mabanque.bnpparibas/": "official"})
        self.assertEqual(analyze("https://www.paypal.com/").score, 0)

    def test_user_content_is_not_official(self):
        self.check({
            "https://sites.google.com/view/paypal-verification": "user-content",
            "https://docs.google.com/forms/d/e/abc/viewform": "user-content",
            "https://paypal.me/SecuritePayPal": "user-content",
            "https://www.paypal.me/SecuritePayPal": "user-content",
            "https://script.google.com/macros/s/abc/exec": "user-content",
            "https://onedrive.live.com/view": "user-content",
            "https://monsite.free.fr/": "user-content",
            "https://mobile.free.fr/": "official",
            "https://free.fr/": "official",
        })
        report = analyze("https://sites.google.com/view/paypal-verification")
        self.assertGreater(report.score, 0)

    def test_homoglyphs(self):
        self.check({
            "https://аpple.com": "homoglyph",            # « а » cyrillique
            "https://xn--80ak6aa92e.com": "homoglyph",   # аррӏе, entièrement cyrillique
            "https://paypa1.com": "homoglyph",
            "https://rnicrosoft.com": "homoglyph",       # rn → m
            "https://g00gle.com": "homoglyph",
            "https://ΡayΡal.com": "homoglyph",            # « Ρ » grec
        })

    def test_mixed_scripts(self):
        self.check({"https://exаmple.com": "mixed-scripts"})  # « а » cyrillique, pas une marque

    def test_typosquatting(self):
        self.check({"https://pyapal.com": "typosquat", "https://facebok.com": "typosquat",
                    "https://paypall.com": "typosquat", "https://netfliix.com": "typosquat",
                    "https://micrsooft.com": "typosquat"})

    def test_other_tld(self):
        self.check({"https://google.com.br": "other-tld", "https://paypal.de": "other-tld"})

    def test_combosquatting(self):
        self.check({
            "https://paypal-securite.com": "combosquat",
            "https://paypal.com.secure-login.xyz/": "combosquat",
            "https://securepaypal.com": "combosquat",
            "https://credit-agricole-securite.com": "combosquat",
            "https://free-mobile-remboursement.com": "combosquat",
            "https://apple-support.com": "combosquat",
            "https://ameli.remboursement-sante.fr": "combosquat",
        })

    def test_brand_in_path(self):
        self.check({"https://evil.example/paypal/login": "brand-in-path"})

    def test_no_false_alarm(self):
        for text in ("https://www.wikipedia.org", "https://tree.com", "https://olive.com", "https://freedom.com",
                     "https://free-games.com", "https://orange-county.com", "https://apple-pie.com",
                     "https://applebees.com", "https://netflixtechblog.com", "https://amazon-tours.com",
                     "https://example.com/apple", "https://185.12.4.7/paypal"):
            with self.subTest(text):
                self.assertIsNone(finding(text))

    def test_lookalikes_are_dangerous_alone(self):
        for text in ("https://paypa1.com", "https://pyapal.com", "https://аpple.com"):
            with self.subTest(text):
                self.assertEqual(analyze(text).level, "dangereux")


class HelpersTest(unittest.TestCase):
    def test_distance(self):
        for a, b, expected in (("paypal", "paypal", 0), ("paypal", "paypall", 1), ("paypal", "pyapal", 1),
                               ("paypal", "paypl", 1), ("paypal", "pypl", 2), ("", "abc", 3)):
            with self.subTest(a=a, b=b):
                self.assertEqual(distance(a, b), expected)

    def test_skeletons(self):
        self.assertIn("apple", skeletons("аррӏе"))
        self.assertIn("paypal", skeletons("PAYPA1"))
        self.assertIn("micrsoft", skeletons("rnicrsoft"))  # rn → m

    def test_de(self):
        self.assertEqual((de("PayPal"), de("Amazon"), de("Engie")), ("de PayPal", "d'Amazon", "d'Engie"))

    def test_reference_names(self):
        self.assertEqual((NAMES["paypal"], NAMES["creditagricole"], NAMES["impots"]),
                         ("PayPal", "Crédit Agricole", "Impots.gouv"))


if __name__ == "__main__":
    unittest.main()
