"""Entraîne le modèle de phishdetect/model.json, sans aucune bibliothèque.

Données : PhiUSIIL Phishing URL Dataset (Prasad et Chandra, 2024, licence CC BY 4.0),
https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

    python training/train_model.py PhiUSIIL_Phishing_URL_Dataset.csv

Les noms de domaine sont dédoublonnés, puis séparés en deux groupes : 80 % pour apprendre, 20 %
pour mesurer le résultat sur des noms que le modèle n'a jamais vus.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishdetect.model import MODEL_PATH, domain_name, features, score  # noqa: E402
from phishdetect.url import InvalidURL, parse_url  # noqa: E402

EPOCHS = 6
LEARNING_RATE = 0.2
L2 = 1e-6
SEED = 2024


def load(path: str) -> list[tuple[str, int]]:
    """(nom de domaine, 1 si phishing). Dans PhiUSIIL, l'étiquette 0 désigne le phishing."""
    labels: dict[str, set[int]] = {}
    with open(path, encoding="utf-8", errors="replace", newline="") as file:
        for row in csv.DictReader(file):
            try:
                url = parse_url(row["URL"])
            except InvalidURL:
                continue
            if url.is_ip:  # déjà repéré par une règle, et sans nom à apprendre
                continue
            labels.setdefault(domain_name(url), set()).add(1 if row["label"] == "0" else 0)
    # Un nom présent dans les deux classes est ambigu : on l'écarte
    return sorted((name, next(iter(y))) for name, y in labels.items() if len(y) == 1)


def train(samples: list[tuple[dict[str, float], int]]) -> dict[str, float]:
    weights: dict[str, float] = {}
    rng = random.Random(SEED)
    for epoch in range(EPOCHS):
        rng.shuffle(samples)
        rate = LEARNING_RATE / (1 + epoch)
        loss = 0.0
        for values, label in samples:
            p = score(values, weights)
            loss -= math.log(max(p if label else 1 - p, 1e-12))
            gradient = p - label
            for key, value in values.items():
                w = weights.get(key, 0.0)
                weights[key] = w - rate * (gradient * value + L2 * w)
        print(f"  époque {epoch + 1}/{EPOCHS} : perte moyenne {loss / len(samples):.4f}")
    return weights


def evaluate(samples, weights, threshold=0.5) -> dict[str, float]:
    tp = fp = tn = fn = 0
    for values, label in samples:
        predicted = score(values, weights) >= threshold
        tp += predicted and label
        fp += predicted and not label
        tn += not predicted and not label
        fn += not predicted and label
    return {
        "exactitude": (tp + tn) / len(samples),
        "precision": tp / max(tp + fp, 1),
        "rappel": tp / max(tp + fn, 1),
        "faux_positifs": fp / max(fp + tn, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("csv")
    args = parser.parse_args()

    data = load(args.csv)
    random.Random(SEED).shuffle(data)
    cut = int(len(data) * 0.8)
    train_set = [(features(name), y) for name, y in data[:cut]]
    test_set = [(features(name), y) for name, y in data[cut:]]
    print(f"{len(data)} noms de domaine uniques : {sum(y for _, y in data)} de phishing")
    weights = train(train_set)
    metrics = {"apprentissage": evaluate(train_set, weights), "test": evaluate(test_set, weights)}
    for name, values in metrics.items():
        print(f"{name:14}: " + ", ".join(f"{k} {v:.1%}" for k, v in values.items()))

    MODEL_PATH.write_text(json.dumps({
        "source": "PhiUSIIL Phishing URL Dataset (Prasad et Chandra, 2024), CC BY 4.0",
        "domaines": len(data),
        "test": {k: round(v, 4) for k, v in metrics["test"].items()},
        "weights": {k: round(v, 4) for k, v in sorted(weights.items()) if abs(v) >= 1e-4},
    }, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"modèle enregistré : {MODEL_PATH} ({MODEL_PATH.stat().st_size // 1024} Ko)")


if __name__ == "__main__":
    main()
