import unittest

from phishdetect.analyzer import analyze


def codes(text):
    return {f.code for f in analyze(text).findings}


class HeuristicsTest(unittest.TestCase):
    def test_clean_url(self):
        report = analyze("https://www.wikipedia.org/")
        self.assertEqual((report.findings, report.score, report.level), ((), 0, "pas d'indice fort"))

    def test_each_rule(self):
        for text, code in (
            ("https://185.12.4.7/", "ip"),
            ("https://paypal.com@evil.example/", "at"),
            ("https://evil.example\\.paypal.com/", "backslash"),
            ("https://xn--pple-43d.com/", "punycode"),
            ("https://bit.ly/abc", "shortener"),
            ("https://example.xyz/", "tld"),
            ("https://example.com/r?u=https://evil.example", "redirect"),
            ("https://example.com/r?u=//evil.example", "redirect"),
            ("https://example.com/r?u=https%3A%2F%2Fevil.example", "redirect"),
            ("https://a.b.c.example.com/", "subdomains"),
            ("https://my-secure-bank.com/", "hyphens"),
            ("https://example.com:8443/", "port"),
            ("http://example.com/", "http"),
            ("https://example.com/" + "a" * 80, "length"),
            ("https://example.com/login", "keywords"),
        ):
            with self.subTest(text):
                self.assertIn(code, codes(text))

    def test_no_false_alarm(self):
        for text, code in (
            ("https://example.com/a//b", "redirect"),
            ("https://xn--pple-43d.com/", "hyphens"),
            ("https://www.example.com/", "subdomains"),
            ("https://example.com:443/", "port"),
        ):
            with self.subTest(text):
                self.assertNotIn(code, codes(text))

    def test_classic_phishing_is_dangerous(self):
        report = analyze("http://paypal.com@185.12.4.7/login")
        self.assertEqual(report.level, "dangereux")
        self.assertEqual(report.findings[0].weight, max(f.weight for f in report.findings))

    def test_score_is_capped(self):
        report = analyze("http://paypal.com@185.12.4.7:8080//login/verify/account?next=https://x.tk/"
                         + "a" * 60)
        self.assertEqual(report.score, 100)


if __name__ == "__main__":
    unittest.main()
