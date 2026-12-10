"""Assemble les indices en un score de risque sur 100."""

from __future__ import annotations

from dataclasses import dataclass

from .heuristics import Finding, check_url
from .lookalike import check_lookalike
from .url import ParsedURL, parse_url

# Niveaux par score minimal
LEVELS = ((60, "dangereux"), (30, "suspect"), (0, "pas d'indice fort"))


@dataclass(frozen=True)
class Report:
    url: ParsedURL
    findings: tuple[Finding, ...]
    score: int
    level: str


def analyze(text: str) -> Report:
    """Analyse l'adresse `text` sans la visiter. Lève InvalidURL si ce n'est pas une URL web."""
    url = parse_url(text)
    findings = tuple(sorted(check_lookalike(url) + check_url(url), key=lambda f: -f.weight))
    score = min(100, sum(f.weight for f in findings))
    level = next(name for minimum, name in LEVELS if score >= minimum)
    return Report(url, findings, score, level)
