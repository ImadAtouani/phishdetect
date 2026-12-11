"""Assemble les indices en un score de risque sur 100."""

from __future__ import annotations

from dataclasses import dataclass

from .heuristics import HIGH, MEDIUM, Finding, check_url
from .lookalike import check_lookalike
from .rdap import RdapError, domain_age
from .url import ParsedURL, parse_url

NEW_DOMAIN_DAYS = 30
RECENT_DOMAIN_DAYS = 180

# Niveaux par score minimal
LEVELS = ((60, "dangereux"), (30, "suspect"), (0, "pas d'indice fort"))


@dataclass(frozen=True)
class Report:
    url: ParsedURL
    findings: tuple[Finding, ...]
    score: int
    level: str


def format_age(days: int) -> str:
    if days >= 365:
        years = days // 365
        return f"{years} an{'s' if years > 1 else ''}"
    return f"{days} jour{'s' if days > 1 else ''}"


def check_age(url: ParsedURL) -> list[Finding]:
    """Indice tiré de l'âge du domaine. Contacte le registre du domaine (pas le site)."""
    if url.is_ip:
        return []
    try:
        age = domain_age(url.registered_domain)
    except RdapError as exc:
        return [Finding("age-unknown", 0, f"âge du domaine inconnu : {exc}")]
    days = age.days()
    if days is None:
        message = "domaine inconnu du registre (jamais enregistré, ou supprimé)"
        return [Finding("unregistered", MEDIUM, message)]
    since = f"créé le {age.registered:%d/%m/%Y}, il y a {format_age(days)}"
    if days < NEW_DOMAIN_DAYS:
        return [Finding("new-domain", HIGH, f"domaine très récent : {since}")]
    if days < RECENT_DOMAIN_DAYS:
        return [Finding("recent-domain", MEDIUM, f"domaine récent : {since}")]
    return [Finding("old-domain", 0, f"domaine ancien : {since}")]


def analyze(text: str, check_domain_age: bool = False) -> Report:
    """Analyse l'adresse `text` sans la visiter. Lève InvalidURL si ce n'est pas une URL web.

    Avec `check_domain_age`, le nom de domaine (seulement lui) est envoyé à son registre (RDAP).
    """
    url = parse_url(text)
    findings = check_lookalike(url) + check_url(url) + (check_age(url) if check_domain_age else [])
    findings = tuple(sorted(findings, key=lambda f: -f.weight))
    score = min(100, sum(f.weight for f in findings))
    level = next(name for minimum, name in LEVELS if score >= minimum)
    return Report(url, findings, score, level)
