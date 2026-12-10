"""Règles simples qui repèrent les techniques courantes des URL de phishing.

Chaque règle déclenchée ajoute un indice avec un poids. Aucun indice ne prouve à lui seul un
phishing : c'est leur accumulation qui compte.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .url import ParsedURL

# Poids des indices
HIGH, MEDIUM, LOW = 35, 20, 8

# Extensions très utilisées pour le phishing (domaines gratuits ou très bon marché) et
# extensions qui ressemblent à des fichiers (« .zip », « .mov »)
RISKY_TLDS = frozenset("""
zip mov tk ml ga cf gq xyz top click link work rest support country cam icu sbs cfd bond
quest buzz monster loan win kim men
""".split())

SHORTENERS = frozenset("""
bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly shorturl.at tiny.cc
rb.gy t.ly s.id v.gd lnkd.in
""".split())

KEYWORDS = ("login", "signin", "logon", "verify", "verification", "account", "secure", "security",
            "update", "confirm", "password", "banking", "wallet", "unlock", "suspend", "billing",
            "connexion", "identifiant", "compte", "securite", "verifier", "paiement", "facture",
            "remboursement", "colis", "support", "refund", "delivery", "invoice", "payment", "alert",
            "assistance")

MAX_LENGTH = 75
MAX_SUBDOMAINS = 3
MAX_HYPHENS = 2


@dataclass(frozen=True)
class Finding:
    code: str
    weight: int
    message: str


def _keywords(url: ParsedURL) -> list[str]:
    text = f"{url.host} {url.path} {url.query}".lower()
    return [word for word in KEYWORDS if word in text]


def check_url(url: ParsedURL) -> list[Finding]:
    """Indices trouvés dans `url`, du plus grave au moins grave."""
    found: list[Finding] = []

    def add(code: str, weight: int, message: str) -> None:
        found.append(Finding(code, weight, message))

    if url.is_ip:
        add("ip", HIGH, "adresse IP au lieu d'un nom de domaine")
    if url.backslash:
        add("backslash", MEDIUM, "« \\ » dans l'adresse : le navigateur le lit comme « / », "
                                 "ce qui peut cacher le vrai site")
    if url.userinfo:
        add("at", HIGH, f"« @ » dans l'adresse : le vrai site est « {url.host_unicode} », "
                        f"pas « {url.userinfo} »")
    if any(label.startswith("xn--") for label in url.labels):
        add("punycode", MEDIUM, f"nom de domaine international (punycode) : {url.host_unicode}")
    if url.host in SHORTENERS or url.registered_domain in SHORTENERS:
        add("shortener", MEDIUM, "raccourcisseur d'URL : la vraie destination est cachée")
    if not url.is_ip and url.labels[-1] in RISKY_TLDS:
        add("tld", MEDIUM, f"extension souvent utilisée pour le phishing : .{url.labels[-1]}")
    if re.search(r"https?(:|%3a)|^//|=//", f"{url.path}?{url.query}", re.IGNORECASE):
        add("redirect", MEDIUM, "une autre adresse est cachée dans le chemin (redirection)")
    if url.subdomain and url.subdomain.count(".") + 1 >= MAX_SUBDOMAINS:
        add("subdomains", LOW, f"{url.subdomain.count('.') + 1} niveaux de sous-domaines")
    if url.registered_domain.replace("xn--", "").count("-") >= MAX_HYPHENS:
        add("hyphens", LOW, "nom de domaine avec plusieurs tirets")
    if url.port not in (None, 80, 443):
        add("port", LOW, f"port inhabituel : {url.port}")
    if url.scheme == "http":
        add("http", LOW, "connexion non chiffrée (http)")
    if len(url.original) > MAX_LENGTH:
        add("length", LOW, f"adresse très longue ({len(url.original)} caractères)")
    words = _keywords(url)
    if words:
        add("keywords", 4 + 4 * min(len(words), 3),  # 8, 12 puis 16 au plus
            f"mots typiques du phishing : {', '.join(words[:5])}")
    return sorted(found, key=lambda f: -f.weight)
