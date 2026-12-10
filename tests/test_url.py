import unittest

from phishdetect.url import InvalidURL, parse_url, split_domain


class ParseTest(unittest.TestCase):
    def test_basic(self):
        url = parse_url("https://www.PayPal.com/signin?x=1")
        self.assertEqual((url.scheme, url.host, url.registered_domain, url.subdomain, url.path, url.query),
                         ("https", "www.paypal.com", "paypal.com", "www", "/signin", "x=1"))
        self.assertFalse(url.is_ip)

    def test_without_scheme(self):
        url = parse_url("paypal.com:8080/login")
        self.assertEqual((url.scheme, url.host, url.port), ("http", "paypal.com", 8080))

    def test_userinfo(self):
        url = parse_url("http://paypal.com@evil.example/x")
        self.assertEqual((url.userinfo, url.host), ("paypal.com", "evil.example"))

    def test_ip_forms(self):
        for text in ("http://185.12.4.7", "http://[2001:db8::1]/", "http://3232235777", "http://0xC0A80101",
                     "http://0300.0250.1.1"):
            with self.subTest(text):
                self.assertTrue(parse_url(text).is_ip)
        self.assertFalse(parse_url("http://1password.com").is_ip)

    def test_unicode_and_punycode(self):
        for text in ("https://аpple.com", "https://xn--pple-43d.com"):  # « а » cyrillique
            with self.subTest(text):
                url = parse_url(text)
                self.assertEqual((url.host, url.host_unicode), ("xn--pple-43d.com", "аpple.com"))

    def test_multi_part_suffix(self):
        self.assertEqual(split_domain("a.b.paypal.co.uk"), ("a.b", "paypal.co.uk"))
        self.assertEqual(split_domain("impots.gouv.fr"), ("", "impots.gouv.fr"))
        self.assertEqual(split_domain("localhost"), ("", "localhost"))

    def test_invalid(self):
        for text in ("", "   ", "javascript:alert(1)", "data:text/html,x", "ftp://a.b", "http://",
                     "http://a.b:99999", "http://exa\x1bmple.com"):
            with self.subTest(text), self.assertRaises(InvalidURL):
                parse_url(text)


if __name__ == "__main__":
    unittest.main()
