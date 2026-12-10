"""Découpage d'une URL en morceaux utiles, sans jamais la visiter.

On ne contacte pas l'adresse analysée : une page de phishing peut piéger le navigateur, prévenir
l'attaquant qu'un lien a été ouvert, ou servir un contenu différent aux outils d'analyse.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

# Suffixes en deux parties : dans « impots.gouv.fr », le domaine enregistré est « impots.gouv.fr »,
# pas « gouv.fr ». Liste réduite aux cas courants ; la liste complète (Public Suffix List) en
# compte plusieurs milliers.
MULTI_PART_SUFFIXES = frozenset("""
gouv.fr asso.fr com.fr co.uk org.uk ac.uk gov.uk com.au net.au org.au co.jp ne.jp co.nz
com.br com.mx com.tr co.za co.in co.kr com.cn com.tw com.sg co.ma gov.ma ac.ma net.ma
""".split())

# Schéma explicite (« https: », « javascript: »), mais pas « paypal.com:8080 » (nom de domaine et port)
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+-]*:(?![0-9])", re.IGNORECASE)


# Points que les navigateurs lisent comme « . » dans un nom de domaine
_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_FORBIDDEN_HOST_CHARS = set(" /\\@?#:%<>[]^|")


class InvalidURL(ValueError):
    """Texte qui ne peut pas être lu comme une URL web."""


@dataclass(frozen=True)
class ParsedURL:
    original: str
    backslash: bool     # « \ » dans l'adresse : le navigateur le lit comme « / »
    scheme: str
    userinfo: str       # ce qui précède un « @ » dans l'adresse (souvent un leurre)
    host: str           # en minuscules, forme ASCII (punycode « xn-- » pour les noms Unicode)
    host_unicode: str   # forme lisible, telle qu'affichée par un navigateur
    port: int | None
    path: str
    query: str
    is_ip: bool
    registered_domain: str  # « paypal.com » dans « www.paypal.com »
    subdomain: str          # « www » dans « www.paypal.com »

    @property
    def labels(self) -> list[str]:
        return self.host.split(".") if self.host else []


def _looks_like_ip(host: str) -> bool:
    """Adresse IP, y compris les formes déguisées acceptées par les navigateurs.

    http://3232235777, http://0xC0A80101 et http://0300.0250.1.1 mènent tous à 192.168.1.1.
    """
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    parts = host.split(".")
    return 1 <= len(parts) <= 4 and all(re.fullmatch(r"0x[0-9a-f]+|[0-9]+", p) for p in parts)


# Les navigateurs gardent ß et ς (norme UTS #46), alors que l'encodage « idna » de Python
# (IDNA2003) les remplace : ces parties du nom sont encodées directement en punycode.
_KEPT_BY_BROWSERS = {"ß", "ς"}


def _invisible(char: str) -> bool:
    """Caractère invisible (ZWJ, trait d'union conditionnel, sélecteur de variante...).

    Selon le cas, un navigateur l'ignore ou refuse le nom, et Python le supprime : refuser ces
    noms évite toute différence de lecture, et aucun nom légitime n'en a besoin.
    """
    return unicodedata.category(char) == "Cf" or "\ufe00" <= char <= "\ufe0f" \
        or "\U000e0100" <= char <= "\U000e01ef" or "\u180b" <= char <= "\u180f"


def _encode_label(label: str) -> str:
    if label.isascii():
        if label.startswith("xn--"):
            _decode_label(label)  # punycode invalide ou trompeur : refusé
        return label
    if any(_invisible(c) for c in label):
        raise InvalidURL("caractère invisible dans le nom de domaine")
    try:
        if _KEPT_BY_BROWSERS & set(label):
            return "xn--" + label.encode("punycode").decode("ascii")
        return label.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidURL("nom de domaine invalide") from exc


def _decode_label(label: str) -> str:
    """Partie « xn--... » du nom en clair, vérifiée : elle doit redonner exactement le même punycode."""
    try:
        decoded = label[4:].encode("ascii").decode("punycode")
    except UnicodeError as exc:
        raise InvalidURL("punycode invalide dans le nom de domaine") from exc
    if decoded.isascii() or _encode_label(decoded) != label:
        raise InvalidURL("punycode invalide dans le nom de domaine")
    return decoded


def _to_ascii(host: str) -> str:
    """Forme ASCII (punycode) du nom, la même que celle calculée par un navigateur."""
    labels = [_encode_label(label) for label in host.split(".")]
    if any(len(label) > 63 for label in labels):
        raise InvalidURL("nom de domaine invalide")
    return ".".join(labels)


def _to_unicode(host: str) -> str:
    """Forme lisible du nom (déjà validé par _to_ascii)."""
    return ".".join(_decode_label(label) if label.startswith("xn--") else label for label in host.split("."))


def split_domain(host: str) -> tuple[str, str]:
    """(sous-domaine, domaine enregistré) : « a.b.paypal.co.uk » → (« a.b », « paypal.co.uk »)."""
    labels = host.split(".")
    size = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES else 2
    return ".".join(labels[:-size]), ".".join(labels[-size:])


def _normalize_host(host: str) -> str:
    """Nom d'hôte tel que le navigateur le comprend (norme WHATWG URL) : codes %xx décodés,
    caractères « pleine largeur » ramenés à l'ASCII (« １８５ » → « 185 »), minuscules."""
    host = unicodedata.normalize("NFKC", unquote(host)).translate(_DOTS).lower().rstrip(".")
    if _FORBIDDEN_HOST_CHARS & set(host) or any(ord(c) < 32 for c in host):
        raise InvalidURL("caractères interdits dans le nom de domaine")
    return host


def parse_url(text: str) -> ParsedURL:
    """Analyse `text` comme le ferait un navigateur. « paypal.com/login » est accepté.

    Le texte est normalisé comme dans un navigateur avant d'être découpé. Sinon, une adresse
    pourrait être lue d'une façon ici et d'une autre dans le navigateur, et tromper l'analyse.
    """
    text = text.strip()
    if not text:
        raise InvalidURL("adresse vide")
    if any(ord(c) < 32 for c in text):
        raise InvalidURL("caractères de contrôle dans l'adresse")
    candidate = text if _SCHEME_RE.match(text) else "http://" + text
    # Pour http et https, un navigateur lit « \ » comme « / » : https://paypal.com\@evil.example
    # mène à paypal.com, et https://evil.example\.paypal.com à evil.example.
    backslash = "\\" in candidate
    parts = urlsplit(candidate.replace("\\", "/"))
    if parts.scheme.lower() not in ("http", "https"):
        raise InvalidURL(f"schéma non pris en charge : {parts.scheme}")
    userinfo = parts.netloc.rpartition("@")[0]
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidURL("port invalide") from exc
    if parts.netloc.rpartition("@")[2].startswith("["):
        host = parts.hostname or ""  # IPv6 entre crochets : vérifiée plus bas par ipaddress
    else:
        host = _normalize_host(parts.hostname or "")
    if not host:
        raise InvalidURL("nom de domaine absent")
    is_ip = _looks_like_ip(host)
    if not is_ip:
        host = _to_ascii(host).lower()
    subdomain, registered = ("", host) if is_ip else split_domain(host)
    return ParsedURL(
        original=text, backslash=backslash, scheme=parts.scheme.lower(), userinfo=userinfo, host=host,
        host_unicode=host if is_ip else _to_unicode(host), port=port, path=parts.path,
        query=parts.query, is_ip=is_ip, registered_domain=registered, subdomain=subdomain,
    )
