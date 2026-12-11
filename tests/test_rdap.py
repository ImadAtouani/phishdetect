import io
import json
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

from phishdetect import rdap
from phishdetect.analyzer import analyze, format_age
from phishdetect.rdap import BOOTSTRAP_URL, DomainAge, RdapError, domain_age

BOOTSTRAP = {"services": [[["com", "net"], ["http://ancien.example/", "https://rdap.example/com/"]],
                          [["fr"], ["https://rdap.example/fr"]]]}


def answer(data):
    return io.BytesIO(json.dumps(data).encode())


def registered(days_ago):
    date = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return {"events": [{"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
                       {"eventAction": "registration", "eventDate": date.strftime("%Y-%m-%dT%H:%M:%SZ")}]}


def not_found(url):
    return urllib.error.HTTPError(url, 404, "Not Found", {}, None)


class RdapTest(unittest.TestCase):
    """Le réseau est simulé : aucun test ne contacte de vrai registre."""

    def setUp(self):
        rdap._bootstrap = None
        self.addCleanup(setattr, rdap, "_bootstrap", None)

    def fake(self, domain_reply):
        def open_url(request, timeout):
            url = request.full_url
            self.urls.append(url)
            if url == BOOTSTRAP_URL:
                return answer(BOOTSTRAP)
            if isinstance(domain_reply, Exception):
                raise domain_reply
            return answer(domain_reply)
        self.urls = []
        return mock.patch.object(rdap._opener, "open", side_effect=open_url)

    def test_registration_date(self):
        with self.fake({"events": [{"eventAction": "registration", "eventDate": "1999-07-15T04:00:00Z"}]}):
            age = domain_age("paypal.com")
        self.assertEqual(age.registered, datetime(1999, 7, 15, 4, tzinfo=timezone.utc))
        # Seul le nom de domaine est envoyé, au serveur HTTPS de l'extension
        self.assertEqual(self.urls, [BOOTSTRAP_URL, "https://rdap.example/com/domain/paypal.com"])

    def test_bootstrap_is_downloaded_once(self):
        with self.fake(registered(100)):
            domain_age("a.com")
            domain_age("b.fr")
        self.assertEqual(self.urls.count(BOOTSTRAP_URL), 1)
        self.assertIn("https://rdap.example/fr/domain/b.fr", self.urls)

    def test_unknown_domain(self):
        with self.fake(not_found("https://rdap.example/com/domain/x.com")):
            self.assertIsNone(domain_age("x.com").registered)

    def test_errors(self):
        for reply in ({"events": []}, {"events": [{"eventAction": "registration", "eventDate": "hier"}]},
                      urllib.error.URLError("dns"), TimeoutError(),
                      urllib.error.HTTPError("u", 503, "indisponible", {}, None)):
            with self.subTest(reply), self.fake(reply), self.assertRaises(RdapError):
                domain_age("example.com")
        with self.fake({}), self.assertRaises(RdapError):
            domain_age("example.ma")  # extension absente de la liste

    def test_days(self):
        now = datetime(2026, 12, 11, tzinfo=timezone.utc)
        self.assertEqual(DomainAge("a.com", datetime(2026, 12, 1, tzinfo=timezone.utc)).days(now), 10)
        self.assertIsNone(DomainAge("a.com", None).days(now))

    def test_https_only_redirects(self):
        handler = rdap._HttpsOnly()
        with self.assertRaises(RdapError):
            handler.redirect_request(mock.Mock(), None, 302, "Found", {}, "http://evil.example/")


class AnalyzeAgeTest(unittest.TestCase):
    def codes(self, text, age=None, error=None):
        with mock.patch("phishdetect.analyzer.domain_age", return_value=age, side_effect=error) as call:
            report = analyze(text, check_domain_age=True)
        self.call = call
        return [f.code for f in report.findings]

    def test_levels(self):
        now = datetime.now(timezone.utc)
        for days, code in ((3, "new-domain"), (90, "recent-domain"), (4000, "old-domain")):
            with self.subTest(days):
                self.assertIn(code, self.codes("https://example.com", DomainAge("example.com",
                                                                                 now - timedelta(days=days))))
        self.assertIn("unregistered", self.codes("https://example.com", DomainAge("example.com", None)))

    def test_registered_domain_is_queried(self):
        self.codes("https://a.b.example.co.uk/login?x=1", DomainAge("example.co.uk", None))
        self.call.assert_called_once_with("example.co.uk")

    def test_error_is_reported_not_raised(self):
        self.assertIn("age-unknown", self.codes("https://example.com", error=RdapError("hors ligne")))

    def test_no_network_by_default_or_for_ips(self):
        with mock.patch("phishdetect.analyzer.domain_age") as call:
            analyze("https://example.com")
            analyze("https://185.12.4.7", check_domain_age=True)
        call.assert_not_called()

    def test_format_age(self):
        self.assertEqual([format_age(d) for d in (1, 12, 400, 10011)],
                         ["1 jour", "12 jours", "1 an", "27 ans"])


if __name__ == "__main__":
    unittest.main()
