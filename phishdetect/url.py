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


# Caractères traités différemment par l'encodage « idna » de Python (norme IDNA2003, qui
# remplace ß par ss et supprime les caractères invisibles) et par les navigateurs (UTS #46).
_INVISIBLE = {"\u200c", "\u200d"}  # ZWNJ, ZWJ : refusés par les navigateurs dans ce contexte
_KEPT_BY_BROWSERS = {"ß", "ς"}


def _to_ascii(host: str) -> str:
    """Forme ASCII (punycode) du nom, la même que celle calculée par un navigateur."""
    if _INVISIBLE & set(host):
        raise InvalidURL("caractère invisible dans le nom de domaine")
    labels = []
    for label in host.split("."):
        try:
            if label.isascii():
                labels.append(label)
            elif _KEPT_BY_BROWSERS & set(label):
                labels.append("xn--" + label.encode("punycode").decode("ascii"))
            else:
                labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError as exc:
            raise InvalidURL("nom de domaine invalide") from exc
    return ".".join(labels)


def _to_unicode(host: str) -> str:
    """Forme lisible du nom, partie par partie (l'encodage « idna » refuserait « xn--fa-hia »)."""
    labels = []
    for label in host.split("."):
        try:
            labels.append(label[4:].encode("ascii").decode("punycode") if label.startswith("xn--") else label)
        except UnicodeError:
            labels.append(label)
    return ".".join(labels)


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
