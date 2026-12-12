import contextlib
import io
import unittest

from phishdetect.__main__ import main
from phishdetect.display import safe


class MainTest(unittest.TestCase):
    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main(list(argv))
        return code, out.getvalue()

    def test_report(self):
        code, output = self.run_main("http://paypal.com@185.12.4.7/login")
        self.assertEqual(code, 0)
        self.assertIn("dangereux", output)

    def test_invalid_url(self):
        code, output = self.run_main("https://example.com", "javascript:alert(1)")
        self.assertEqual(code, 2)
        self.assertIn("schéma non pris en charge", output)

    def test_terminal_escapes_are_neutralised(self):
        self.assertEqual(safe("a\x1b[31mb"), "a\\x1b[31mb")
        self.assertEqual(safe("abc\u202edef"), "abc\\x202edef")  # inversion du sens d'écriture


if __name__ == "__main__":
    unittest.main()
