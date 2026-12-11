"""Point d'entrée : python -m phishdetect URL [URL...]"""

from __future__ import annotations

import argparse
import sys

from .analyzer import Report, analyze
from .url import InvalidURL


def safe(text: str) -> str:
    """Neutralise les caractères de contrôle : une URL piégée ne doit pas piloter le terminal."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


def print_report(report: Report) -> None:
    url = report.url
    print(f"URL      : {safe(url.original)}")
    domain = url.host if url.host == url.host_unicode else f"{url.host_unicode} ({url.host})"
    print(f"Domaine  : {safe(domain)}")
    print(f"Verdict  : {report.level} ({report.score}/100)")
    for finding in report.findings:
        print(f"  - {safe(finding.message)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phishdetect",
                                     description="Analyse des URL sans jamais les ouvrir.")
    parser.add_argument("urls", nargs="+", metavar="URL")
    parser.add_argument("--age", action="store_true",
                        help="vérifier l'âge du domaine (envoie le nom de domaine à son registre, via RDAP)")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # consoles Windows qui ne gèrent pas l'Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    code = 0
    for i, text in enumerate(args.urls):
        if i:
            print()
        try:
            print_report(analyze(text, check_domain_age=args.age))
        except InvalidURL as exc:
            sys.stdout.flush()
            print(f"URL      : {safe(text)}\nErreur   : {exc}", file=sys.stderr)
            code = 2
    return code


if __name__ == "__main__":
    sys.exit(main())
