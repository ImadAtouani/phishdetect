import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

try:
    import tkinter as tk

    tk.Tk().destroy()
    HAS_DISPLAY = True
except (ImportError, tk.TclError):
    HAS_DISPLAY = False

if HAS_DISPLAY:
    from phishdetect import app
    from phishdetect.rdap import DomainAge, RdapError


@unittest.skipUnless(HAS_DISPLAY, "Tkinter ou écran absent")
class AppTest(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.app = app.App(self.root)

    def wait_for(self, condition):
        deadline = time.monotonic() + 5
        while not condition():
            self.assertLess(time.monotonic(), deadline, "délai dépassé")
            self.root.update()
            time.sleep(0.01)

    def check_age(self, **behaviour):
        with mock.patch("phishdetect.analyzer.domain_age", **behaviour) as call:
            self.app.check.invoke()
            self.wait_for(lambda: "en cours" not in self.app.status["text"])
        return call

    def test_empty(self):
        self.assertEqual(self.app.check["state"], "disabled")
        self.assertEqual(self.app.level["text"], "Collez une adresse")

    def test_updates_while_typing(self):
        self.app.url.set("https://paypa1.com/login")
        self.assertEqual(self.app.level["text"], "Dangereux")
        self.assertIn("imite PayPal", self.app.findings["text"])
        self.app.url.set("https://www.paypal.com/")
        self.assertEqual(self.app.level["text"], "Domaine officiel de PayPal")
        self.assertTrue(self.app.findings["text"].startswith("✓"))

    def test_invalid(self):
        self.app.url.set("javascript:alert(1)")
        self.assertEqual(self.app.level["text"], "Adresse invalide")
        self.assertEqual(self.app.check["state"], "disabled")

    def test_no_network_without_click(self):
        with mock.patch("phishdetect.analyzer.domain_age") as call:
            self.app.url.set("https://example.com")
            self.root.update()
        call.assert_not_called()

    def test_age_check_sends_only_the_domain(self):
        self.app.url.set("https://a.b.paypal-securite.com/connexion?x=1")
        recent = DomainAge("paypal-securite.com", datetime.now(timezone.utc) - timedelta(days=4))
        call = self.check_age(return_value=recent)
        call.assert_called_once_with("paypal-securite.com")
        self.assertIn("très récent", self.app.status["text"])
        self.assertIn("très récent", self.app.findings["text"])

    def test_age_error_can_be_retried(self):
        self.app.url.set("https://example.com")
        self.check_age(side_effect=RdapError("hors ligne"))
        self.assertIn("inconnu", self.app.status["text"])
        self.app.url.set("https://example.org")
        self.assertEqual(self.app.check["state"], "normal")

    def test_late_answer_is_ignored(self):
        self.app.url.set("https://example.com")
        self.app.answers.put((self.app.request_id - 1, "réponse pour l'ancienne adresse"))
        self.check_age(return_value=DomainAge("example.com", datetime(1995, 8, 14, tzinfo=timezone.utc)))
        self.assertIn("ancien", self.app.status["text"])

    def test_disguised_text_is_neutralised(self):
        self.app.url.set("http://pay‮pal.com@evil.example/")
        self.assertNotIn("‮", self.app.findings["text"])

    def test_everything_fits(self):
        self.app.url.set(app.WORST_CASE)
        self.root.update_idletasks()
        card = self.app.findings_card
        needed = sum(child.winfo_reqheight() for child in card.winfo_children()) + 2 * self.app.px(12)
        self.assertLessEqual(needed, card.winfo_reqheight() + self.app.px(4))


if __name__ == "__main__":
    unittest.main()
