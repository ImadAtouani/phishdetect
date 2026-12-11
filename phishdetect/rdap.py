"""Âge d'un domaine avec RDAP, le successeur de WHOIS.

La plupart des domaines de phishing ont quelques jours : ils sont achetés pour une campagne,
puis abandonnés dès qu'ils sont bloqués. RDAP renvoie la date d'enregistrement au format JSON.

Seul le nom de domaine (« paypal-securite.com ») est envoyé au registre, jamais l'URL complète,
et jamais la page elle-même n'est visitée. La liste des serveurs RDAP par extension est publiée
par l'IANA.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone

from . import __version__

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
MAX_RESPONSE = 2 * 1024 * 1024  # une réponse RDAP fait quelques kilo-octets


class RdapError(RuntimeError):
    """Âge introuvable : pas de réseau, extension sans serveur RDAP, réponse inattendue..."""


@dataclass(frozen=True)
class DomainAge:
    domain: str
    registered: datetime | None  # None : le domaine n'existe pas (ou plus)

    def days(self, now: datetime | None = None) -> int | None:
        if self.registered is None:
            return None
        return ((now or datetime.now(timezone.utc)) - self.registered).days


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """Les registres redirigent parfois : jamais vers une adresse non chiffrée."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise RdapError("redirection refusée vers une adresse non chiffrée")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_HttpsOnly)
_bootstrap: dict[str, str] | None = None


def _get_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={
        "Accept": "application/rdap+json, application/json",
        "User-Agent": f"phishdetect/{__version__}",
    })
    try:
        with _opener.open(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError:
        raise  # traité par l'appelant (404 : domaine inconnu)
    except (OSError, http.client.HTTPException) as exc:
        raise RdapError("serveur injoignable, vérifiez votre connexion") from exc
    if len(body) > MAX_RESPONSE:
        raise RdapError("réponse trop volumineuse")
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise RdapError("réponse illisible") from exc
    if not isinstance(data, dict):
        raise RdapError("réponse inattendue")
    return data


def _servers(timeout: float) -> dict[str, str]:
    """Extension → adresse du serveur RDAP, d'après la liste de l'IANA (téléchargée une fois)."""
    global _bootstrap
    if _bootstrap is None:
        try:
            data = _get_json(BOOTSTRAP_URL, timeout)
        except urllib.error.HTTPError as exc:
            raise RdapError(f"liste des serveurs RDAP indisponible (erreur {exc.code})") from exc
        servers = {}
        for tlds, urls in data.get("services", []):
            https = [u for u in urls if u.startswith("https://")]
            for tld in tlds if https else []:
                servers[tld.lower()] = https[0].rstrip("/") + "/"
        _bootstrap = servers
    return _bootstrap


def _parse_date(text: str) -> datetime:
    # « Z » n'est accepté par fromisoformat qu'à partir de Python 3.11
    date = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


def domain_age(domain: str, timeout: float = 10.0) -> DomainAge:
    """Date d'enregistrement de `domain` (forme ASCII, par exemple « xn--pple-43d.com »)."""
    tld = domain.rsplit(".", 1)[-1].lower()
    server = _servers(timeout).get(tld)
    if server is None:
        raise RdapError(f"pas de serveur RDAP pour l'extension .{tld}")
    try:
        data = _get_json(f"{server}domain/{domain}", timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return DomainAge(domain, None)
        raise RdapError(f"le registre a répondu avec l'erreur {exc.code}") from exc
    for event in data.get("events", []):
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            try:
                return DomainAge(domain, _parse_date(str(event.get("eventDate", ""))))
            except ValueError as exc:
                raise RdapError("date d'enregistrement illisible") from exc
    raise RdapError("date d'enregistrement absente de la réponse")
