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

    def test_read_like_a_browser(self):
        # Chaque adresse doit être lue comme le ferait un navigateur
        for text, host, is_ip in (
            ("https://paypal.com\\@evil.example/", "paypal.com", False),        # « \ » lu comme « / »
            ("https://evil.example\\.paypal.com/", "evil.example", False),
            ("http:\\\\evil.example", "evil.example", False),
            ("http://%31%38%35.12.4.7/", "185.12.4.7", True),                   # %xx décodés
            ("http://１８５．１２．４．７/", "185.12.4.7", True),                   # pleine largeur
            ("http://185。12。4。7/", "185.12.4.7", True),                        # point idéographique
            ("http://ＰａｙＰａｌ.com/", "paypal.com", False),
            ("http://pay%70al.com/", "paypal.com", False),
        ):
            with self.subTest(text):
                url = parse_url(text)
                self.assertEqual((url.host, url.is_ip), (host, is_ip))
        self.assertTrue(parse_url("https://paypal.com\\@evil.example").backslash)
        self.assertFalse(parse_url("https://paypal.com/").backslash)

    def test_same_ascii_form_as_browsers(self):
        # Python (IDNA2003) écrirait « fass.de » ; les navigateurs gardent le ß
        self.assertEqual(parse_url("https://faß.de").host, "xn--fa-hia.de")
        self.assertEqual(parse_url("https://xn--fa-hia.de").host_unicode, "faß.de")
        self.assertNotEqual(parse_url("https://paypaß.com").host, "paypass.com")
        self.assertEqual(parse_url("https://аpple.com").host, parse_url("https://xn--pple-43d.com").host)

    def test_invalid(self):
        for text in ("", "   ", "javascript:alert(1)", "data:text/html,x", "ftp://a.b", "http://",
                     "http://a.b:99999", "http://exa\x1bmple.com", "http://a%2fb.com",
                     "http://a%40b.com", "http://a\tb.com",
                     "https://paypal\u200d.com", "https://pay\u200cpal.com", "https://pay\u00adpal.com",
                     "https://pay\ufe0fpal.com", "https://paypal\u2060.com",
                     "https://xn--paypal-.com", "https://xn--zz.com", "https://xn--paypal-uf0c.com"):
            with self.subTest(text), self.assertRaises(InvalidURL):
                parse_url(text)


if __name__ == "__main__":
    unittest.main()
