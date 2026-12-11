"""Petit modèle de machine learning : ce nom de domaine ressemble-t-il à un domaine de phishing ?

Régression logistique entraînée sur le jeu de données PhiUSIIL (voir training/train_model.py).
Elle ne regarde que le nom de domaine, sans « www. » : dans ce jeu, toutes les URL légitimes sont
des pages d'accueil en https://www., et un modèle qui verrait le reste de l'URL apprendrait
seulement « un chemin ou pas de www, c'est du phishing ».

Le modèle tient dans un fichier JSON et se calcule en Python pur : aucune bibliothèque requise.
"""

from __future__ import annotations

import json
import math
import zlib
from collections import Counter
from functools import lru_cache
from pathlib import Path

from .url import ParsedURL

MODEL_PATH = Path(__file__).with_name("model.json")
BUCKETS = 4096  # les trigrammes de caractères sont rangés dans 4096 cases (« hashing trick »)
VOWELS = set("aeiouy")


def domain_name(url: ParsedURL) -> str:
    host = url.host
    return host[4:] if host.startswith("www.") else host


def _bucket(text: str) -> str:
    # crc32 et pas hash() : le résultat doit être le même à chaque lancement de Python
    return f"h{zlib.crc32(text.encode('utf-8')) % BUCKETS}"


def features(name: str) -> dict[str, float]:
    """Caractéristiques d'un nom de domaine (sans « www. »), toutes entre 0 et quelques unités."""
    labels = name.split(".")
    registered = labels[-2] if len(labels) >= 2 else labels[0]
    letters = [c for c in name if c.isalpha()]
    counts = Counter(name)
    entropy = -sum(n / len(name) * math.log2(n / len(name)) for n in counts.values()) if name else 0.0
    longest_digits = max((len(run) for run in "".join(c if c.isdigit() else " " for c in name).split()),
                         default=0)
    result = {
        "bias": 1.0,
        "length": len(name) / 30,
        "labels": (len(labels) - 2) / 2,
        "digits": sum(c.isdigit() for c in name) / max(len(name), 1) * 5,
        "longest_digits": min(longest_digits, 10) / 5,
        "hyphens": name.count("-") / 2,
        "entropy": entropy / 4,
        "vowels": sum(c in VOWELS for c in letters) / max(len(letters), 1) * 2,
        "punycode": float("xn--" in name),
        "registered_length": len(registered) / 15,
    }
    # Trigrammes de caractères, « ^ » et « $ » marquant le début et la fin du nom
    padded = f"^{name}$"
    grams = [padded[i:i + 3] for i in range(len(padded) - 2)]
    weight = 1 / math.sqrt(len(grams)) if grams else 0.0
    for gram in grams:
        key = _bucket(gram)
        result[key] = result.get(key, 0.0) + weight
    result[_bucket("tld=" + labels[-1])] = result.get(_bucket("tld=" + labels[-1]), 0.0) + 1.0
    return result


@lru_cache(maxsize=1)
def load_weights() -> dict[str, float]:
    return json.loads(MODEL_PATH.read_text(encoding="utf-8"))["weights"]


def score(values: dict[str, float], weights: dict[str, float]) -> float:
    """Probabilité de phishing (entre 0 et 1)."""
    z = sum(weights.get(key, 0.0) * value for key, value in values.items())
    return 1 / (1 + math.exp(-max(min(z, 30), -30)))


def phishing_probability(url: ParsedURL) -> float:
    return score(features(domain_name(url)), load_weights())
